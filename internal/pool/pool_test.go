// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package pool

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/polyahub/gate64/internal/nat64"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newPool(t *testing.T, prefix string, reuse time.Duration) (*Pool, *clock) {
	t.Helper()
	p, err := New(netip.MustParsePrefix(prefix), []netip.Addr{netip.MustParseAddr("192.168.255.1")}, reuse)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	p.now = c.now
	return p, c
}

func v6(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("2001:db8::%x", i)) }

func TestAllocateAndLookup(t *testing.T) {
	p, _ := newPool(t, "192.168.255.0/29", time.Hour)
	// /29: .1-.6 usable, .1 reserved -> 5 addresses.
	if p.Capacity() != 5 {
		t.Fatalf("capacity %d, want 5", p.Capacity())
	}
	seen := map[netip.Addr]bool{}
	for i := 1; i <= 5; i++ {
		a, err := p.Map6(v6(i), true)
		if err != nil {
			t.Fatal(err)
		}
		if a.String() == "192.168.255.1" || a.String() == "192.168.255.0" || a.String() == "192.168.255.7" {
			t.Fatalf("allocated reserved address %s", a)
		}
		if seen[a] {
			t.Fatalf("address %s allocated twice", a)
		}
		seen[a] = true
		if back, ok := p.Map4(a); !ok || back != v6(i) {
			t.Fatalf("Map4(%s) = %s %v", a, back, ok)
		}
		if again, _ := p.Map6(v6(i), true); again != a {
			t.Fatal("mapping not stable")
		}
	}
	if _, err := p.Map6(v6(6), true); !errors.Is(err, nat64.ErrPoolExhausted) {
		t.Fatalf("expected exhaustion, got %v", err)
	}
	if _, err := p.Map6(v6(7), false); !errors.Is(err, nat64.ErrNoMapping) {
		t.Fatalf("expected ErrNoMapping, got %v", err)
	}
}

func TestReuseAfterIdle(t *testing.T) {
	p, c := newPool(t, "192.168.255.0/30", 2*time.Hour)
	// /30: .1 and .2 usable, .1 reserved -> 1 address.
	a, err := p.Map6(v6(1), true)
	if err != nil {
		t.Fatal(err)
	}
	p.Map4(a) // a reply: the kernel may hold a long-lived connection
	c.t = c.t.Add(time.Hour)
	if _, err := p.Map6(v6(2), true); err == nil {
		t.Fatal("address reused before reuseAfter")
	}
	c.t = c.t.Add(90 * time.Minute) // 2.5h idle; retryAt has passed too
	b, err := p.Map6(v6(2), true)
	if err != nil || b != a {
		t.Fatalf("expected reuse of %s, got %s %v", a, b, err)
	}
	if _, ok := p.Map4(a); !ok {
		t.Fatal("reverse mapping missing")
	}
	if got, _ := p.Map4(a); got != v6(2) {
		t.Fatalf("reverse mapping points to %s", got)
	}
	if _, err := p.Map6(v6(1), false); err == nil {
		t.Fatal("evicted client still mapped")
	}
}

// A client that never got a reply can have no long-lived connection in the
// kernel: its address is reusable after UnrepliedReuseAfter.
func TestUnrepliedReclaimedEarly(t *testing.T) {
	p, c := newPool(t, "192.168.255.0/30", 2*time.Hour)
	a, _ := p.Map6(v6(1), true)
	c.t = c.t.Add(UnrepliedReuseAfter - time.Minute)
	if _, err := p.Map6(v6(2), true); err == nil {
		t.Fatal("address reused before UnrepliedReuseAfter")
	}
	c.t = c.t.Add(2 * time.Minute)
	if b, err := p.Map6(v6(2), true); err != nil || b != a {
		t.Fatalf("unreplied mapping not reclaimed: %s %v", b, err)
	}
	// Now v6(2) gets a reply: no early reuse any more.
	p.Map4(a)
	c.t = c.t.Add(time.Hour)
	if _, err := p.Map6(v6(3), true); err == nil {
		t.Fatal("a mapping that got replies was reclaimed early")
	}
}

func TestPer64Limit(t *testing.T) {
	p, c := newPool(t, "192.168.255.0/24", 2*time.Hour)
	p.SetMaxPer64(3)
	in := func(net, host int) netip.Addr { return netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", net, host)) }
	var first netip.Addr
	for i := 1; i <= 3; i++ {
		a, err := p.Map6(in(1, i), true)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			first = a
		}
		c.t = c.t.Add(time.Second)
	}
	if _, err := p.Map6(in(1, 4), true); !errors.Is(err, nat64.ErrQuota) {
		t.Fatalf("4th address of the /64: %v, want ErrQuota", err)
	}
	if _, err := p.Map6(in(2, 1), true); err != nil {
		t.Fatalf("another /64 was refused: %v", err)
	}
	// Once its least recently used mapping is reusable, the /64 gets that
	// address, but only once a second.
	c.t = c.t.Add(UnrepliedReuseAfter)
	if a, err := p.Map6(in(1, 4), true); err != nil || a != first {
		t.Fatalf("got %s %v, want the address %s of the idle mapping", a, err, first)
	}
	if _, err := p.Map6(in(1, 5), true); !errors.Is(err, nat64.ErrQuota) {
		t.Fatalf("second reclaim in the same second: %v, want ErrQuota", err)
	}
	c.t = c.t.Add(time.Second)
	if _, err := p.Map6(in(1, 5), true); err != nil {
		t.Fatalf("reclaim a second later: %v", err)
	}
	top := p.TopPrefixes(5)
	if len(top) != 2 || top[0].Prefix.String() != "2001:db8:1::/64" || top[0].Count != 3 || top[1].Count != 1 {
		t.Fatalf("TopPrefixes = %v", top)
	}
}

func TestActivityPreventsReuse(t *testing.T) {
	p, c := newPool(t, "192.168.255.0/30", 2*time.Hour)
	a, _ := p.Map6(v6(1), true)
	for range 5 {
		c.t = c.t.Add(time.Hour)
		p.Map4(a) // return traffic keeps the mapping alive
	}
	if _, err := p.Map6(v6(2), true); err == nil {
		t.Fatal("active mapping was reclaimed")
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mappings.json")
	p, c := newPool(t, "192.168.255.0/24", time.Hour)
	var addrs []netip.Addr
	for i := 1; i <= 3; i++ {
		a, _ := p.Map6(v6(i), true)
		addrs = append(addrs, a)
	}
	if !p.Dirty() {
		t.Fatal("pool not dirty after allocations")
	}
	if err := p.Save(path, false); err != nil {
		t.Fatal(err)
	}
	if p.Dirty() {
		t.Fatal("pool dirty after save")
	}

	q, qc := newPool(t, "192.168.255.0/24", time.Hour)
	qc.t = c.t.Add(10 * time.Hour)
	n, err := q.Load(path)
	if err != nil || n != 3 {
		t.Fatalf("Load = %d, %v", n, err)
	}
	for i, a := range addrs {
		if got, err := q.Map6(v6(i+1), false); err != nil || got != a {
			t.Fatalf("restored mapping %d: %s %v", i, got, err)
		}
	}
	for _, m := range q.Mappings() {
		if m.LastSeen.Before(qc.t) {
			t.Fatalf("restored mapping not treated as fresh: %v", m.LastSeen)
		}
	}
	// A pool with a different prefix ignores the file's entries.
	r, _ := newPool(t, "10.64.0.0/16", time.Hour)
	if n, err := r.Load(path); err != nil || n != 0 {
		t.Fatalf("Load into other pool = %d, %v", n, err)
	}
	// A missing file is fine.
	if n, err := r.Load(filepath.Join(t.TempDir(), "none.json")); err != nil || n != 0 {
		t.Fatalf("Load(missing) = %d, %v", n, err)
	}
}

// After a clean shutdown, idle times continue where they stopped: the
// downtime does not count as idle. After a crash everything counts as just
// used.
func TestRestartKeepsIdleTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mappings.json")
	p, c := newPool(t, "192.168.255.0/24", 121*time.Hour)
	a, _ := p.Map6(v6(1), true)
	p.Map4(a)
	p.Map6(v6(2), true) // never replied
	c.t = c.t.Add(100 * time.Hour)
	if err := p.Save(path, true); err != nil {
		t.Fatal(err)
	}

	q, qc := newPool(t, "192.168.255.0/24", 121*time.Hour)
	qc.t = c.t.Add(48 * time.Hour) // 48 hours of downtime
	if n, err := q.Load(path); err != nil || n != 2 {
		t.Fatalf("Load = %d, %v", n, err)
	}
	for _, m := range q.Mappings() {
		if idle := qc.t.Sub(m.LastSeen); idle != 100*time.Hour {
			t.Fatalf("%s restored with %v idle, want 100h", m.IPv6, idle)
		}
	}
	// v6(1) got replies: still 21h to go. v6(2) never did: reusable.
	q.mu.Lock()
	r1, r2 := q.reusable(q.by6[v6(1)], qc.t.Unix()), q.reusable(q.by6[v6(2)], qc.t.Unix())
	q.mu.Unlock()
	if r1 || !r2 {
		t.Fatalf("reusable after restart: %v %v, want false true", r1, r2)
	}

	// The save right after Load is not clean: a crash now restores every
	// mapping as just used and replied.
	if err := q.Save(path, false); err != nil {
		t.Fatal(err)
	}
	r, rc := newPool(t, "192.168.255.0/24", 121*time.Hour)
	rc.t = qc.t.Add(time.Hour)
	if n, err := r.Load(path); err != nil || n != 2 {
		t.Fatalf("Load after a crash = %d, %v", n, err)
	}
	for _, m := range r.Mappings() {
		if !m.LastSeen.Equal(rc.t) {
			t.Fatalf("after a crash %s restored as last seen %v, want now", m.IPv6, m.LastSeen)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.by6[v6(2)].replied {
		t.Fatal("after a crash a mapping was restored as never replied")
	}
}

// A released address stays quarantined until Free, also across a restart,
// or until it has been idle for ReuseAfter.
func TestReleaseQuarantine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mappings.json")
	p, c := newPool(t, "192.168.255.0/30", 2*time.Hour)
	a, _ := p.Map6(v6(1), true)
	p.Map4(a)
	if got := p.Release([]netip.Addr{v6(1), v6(9)}, false); len(got) != 1 || got[0] != a {
		t.Fatalf("Release = %v, want [%s]", got, a)
	}
	if _, err := p.Map6(v6(1), false); err == nil {
		t.Fatal("released client still mapped")
	}
	if _, ok := p.Map4(a); ok {
		t.Fatal("return traffic translated for a released address")
	}
	if _, err := p.Map6(v6(2), true); err == nil {
		t.Fatal("quarantined address handed out before Free")
	}
	if p.Quarantined() != 1 {
		t.Fatalf("Quarantined = %d", p.Quarantined())
	}
	if err := p.Save(path, true); err != nil {
		t.Fatal(err)
	}
	q, qc := newPool(t, "192.168.255.0/30", 2*time.Hour)
	qc.t = c.t.Add(24 * time.Hour)
	q.Load(path)
	if _, err := q.Map6(v6(2), true); err == nil {
		t.Fatal("quarantine lost across a restart")
	}
	q.Free([]netip.Addr{a})
	if b, err := q.Map6(v6(2), true); err != nil || b != a {
		t.Fatalf("freed address not reused: %s %v", b, err)
	}

	// With other free addresses the quarantined one is skipped too.
	w, _ := newPool(t, "192.168.255.0/29", 2*time.Hour) // 5 addresses
	qa, _ := w.Map6(v6(1), true)
	w.Release([]netip.Addr{v6(1)}, false)
	for i := 2; i <= 5; i++ {
		if got, err := w.Map6(v6(i), true); err != nil || got == qa {
			t.Fatalf("client %d got %s %v while %s is quarantined", i, got, err, qa)
		}
	}
	if got, err := w.Map6(v6(6), true); err == nil {
		t.Fatalf("got the quarantined address %s", got)
	}
	// Free another address: the search wraps around past the quarantined
	// one and takes it.
	other := w.Release([]netip.Addr{v6(2)}, false)
	w.Free(other)
	if got, err := w.Map6(v6(7), true); err != nil || got != other[0] {
		t.Fatalf("got %s %v, want the freed %s and not the quarantined %s", got, err, other[0], qa)
	}

	// Without Free the address comes back after ReuseAfter.
	r, rc := newPool(t, "192.168.255.0/30", 2*time.Hour)
	b, _ := r.Map6(v6(3), true)
	r.Release(nil, false)
	r.Revoke(func(netip.Addr) bool { return false })
	if got := r.Release(nil, true); len(got) != 1 || got[0] != b {
		t.Fatalf("Release(revoked) = %v", got)
	}
	rc.t = rc.t.Add(2*time.Hour + time.Second)
	if c, err := r.Map6(v6(4), true); err != nil || c != b {
		t.Fatalf("quarantine did not expire: %s %v", c, err)
	}
}

func TestInvalidPools(t *testing.T) {
	for _, s := range []string{"2001:db8::/64", "10.0.0.0/31", "10.0.0.0/4"} {
		if _, err := New(netip.MustParsePrefix(s), nil, time.Hour); err == nil {
			t.Errorf("New(%s) succeeded", s)
		}
	}
	// A /30 whose only two usable addresses are reserved has no room.
	if _, err := New(netip.MustParsePrefix("10.0.0.0/30"), []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")}, time.Hour); err == nil {
		t.Error("pool without usable addresses accepted")
	}
}

func TestRevoke(t *testing.T) {
	p, c := newPool(t, "192.168.255.0/30", 2*time.Hour)
	a, _ := p.Map6(v6(1), true)
	if n := p.Revoke(func(netip.Addr) bool { return false }); n != 1 {
		t.Fatalf("Revoke = %d", n)
	}
	if _, ok := p.Map4(a); ok {
		t.Fatal("return traffic translated for a revoked client")
	}
	// A revoked address is not handed out early, even with traffic for it.
	c.t = c.t.Add(time.Hour)
	p.Map4(a)
	c.t = c.t.Add(90 * time.Minute)
	if _, err := p.Map6(v6(2), true); err == nil {
		t.Fatal("quarantined address reused")
	}
	// The client comes back through the whitelist.
	if b, err := p.Map6(v6(1), true); err != nil || b != a {
		t.Fatalf("re-allowed client got %s %v", b, err)
	}
	if got, ok := p.Map4(a); !ok || got != v6(1) {
		t.Fatal("return traffic still blocked after the client came back")
	}
	if n := p.Revoke(func(netip.Addr) bool { return true }); n != 0 {
		t.Fatalf("Revoke(all allowed) = %d", n)
	}
}

// Revoke must not hold the pool's lock while it asks the policy: with a
// large whitelist that would stop the traffic.
func TestRevokeDoesNotBlockTraffic(t *testing.T) {
	p, _ := newPool(t, "192.168.255.0/24", time.Hour)
	a, _ := p.Map6(v6(1), true)
	p.Map6(v6(2), true)
	inside := make(chan struct{})
	release := make(chan struct{})
	done := make(chan int)
	go func() {
		var once bool
		done <- p.Revoke(func(ip netip.Addr) bool {
			if !once {
				once = true
				close(inside)
				<-release
			}
			return ip != v6(2)
		})
	}()
	<-inside
	got := make(chan bool)
	go func() {
		_, ok := p.Map4(a)
		got <- ok
	}()
	select {
	case <-got:
	case <-time.After(time.Second):
		t.Fatal("Map4 waited for the policy check of Revoke")
	}
	close(release)
	if n := <-done; n != 1 {
		t.Fatalf("Revoke = %d, want 1", n)
	}
	if !p.Owned(a) || p.Owned(netip.MustParseAddr("192.168.255.200")) {
		t.Fatal("Owned is wrong")
	}
}
