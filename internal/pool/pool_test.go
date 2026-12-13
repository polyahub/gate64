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
	if err := p.Save(path); err != nil {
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

func TestRelease(t *testing.T) {
	p, _ := newPool(t, "192.168.255.0/30", 100*time.Hour)
	a, _ := p.Map6(v6(1), true)
	if !p.Release(v6(1)) {
		t.Fatal("Release returned false")
	}
	b, err := p.Map6(v6(2), true)
	if err != nil || b != a {
		t.Fatalf("released address not reused: %s %v", b, err)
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
