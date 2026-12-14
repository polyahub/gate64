// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package pool maps IPv6 clients to addresses of an IPv4 pool.
//
// Every IPv6 client that uses the gateway gets its own pool address; the
// kernel's NAT44 then shares the gateway's public address between pool
// addresses. A pool address goes to another client only when the kernel
// can no longer hold a connection of its previous owner, which would
// otherwise deliver packets to the new owner:
//
//   - after the owner has been idle for ReuseAfter, which must exceed the
//     kernel's conntrack timeouts;
//   - after 15 minutes for an owner that never got a reply: the kernel
//     forgets connections that saw no reply within minutes;
//   - right after Free, once the caller has deleted the kernel's
//     connections of a released address.
//
// The clients of one /64 together hold at most a set number of addresses,
// so that one network rotating its source addresses cannot take the pool.
package pool

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/polyahub/gate64/internal/fsutil"
	"github.com/polyahub/gate64/internal/nat64"
)

// UnrepliedReuseAfter is how long a client that never got a reply must be
// idle before its address can go to another client.
const UnrepliedReuseAfter = 15 * time.Minute

// Mapping is one IPv6 client to pool address binding.
type Mapping struct {
	IPv6     netip.Addr
	IPv4     netip.Addr
	Created  time.Time
	LastSeen time.Time
	Out      uint64 // packets from the client (IPv6 -> IPv4)
	In       uint64 // packets to the client (IPv4 -> IPv6)
	Revoked  bool   // the client lost access; return traffic is dropped
}

// PrefixUsage is the number of mappings of one /64.
type PrefixUsage struct {
	Prefix netip.Prefix
	Count  int
}

type entry struct {
	ipv6, ipv4 netip.Addr
	created    int64 // unix seconds
	lastSeen   int64
	out, in    uint64
	// replied is set once return traffic arrived for the address, possibly
	// before a restart: the kernel may then hold long-lived connections.
	replied bool
	// revoked mappings keep their address but get no return traffic; see
	// Revoke.
	revoked bool
}

// Pool is a dynamic IPv6 to IPv4 address map. It is safe for concurrent
// use.
type Pool struct {
	mu         sync.Mutex
	prefix     netip.Prefix
	first      netip.Addr
	last       netip.Addr
	reserved   map[netip.Addr]bool
	capacity   int
	by6        map[netip.Addr]*entry
	by4        map[netip.Addr]*entry
	per64      map[[8]byte]int
	quarantine map[netip.Addr]int64 // released addresses: unix time of the release
	cursor     netip.Addr
	reuseAfter time.Duration
	maxPer64   int
	retryAt    int64             // after a failed search for a reusable address, not before this time
	retry64    map[[8]byte]int64 // the same for a /64 at its limit
	dirty      bool
	now        func() time.Time
}

// New returns a pool over prefix. The addresses in reserved (such as the
// translator's own address) are never allocated. For prefixes shorter than
// /31 the network and broadcast addresses are not used either.
func New(prefix netip.Prefix, reserved []netip.Addr, reuseAfter time.Duration) (*Pool, error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("pool: %v is not an IPv4 prefix", prefix)
	}
	if prefix.Bits() < 8 || prefix.Bits() > 30 {
		return nil, fmt.Errorf("pool: prefix length of %v must be between /8 and /30", prefix)
	}
	prefix = prefix.Masked()
	first := prefix.Addr().Next()
	last := lastAddr(prefix).Prev()
	p := &Pool{
		prefix:     prefix,
		first:      first,
		last:       last,
		reserved:   map[netip.Addr]bool{},
		by6:        map[netip.Addr]*entry{},
		by4:        map[netip.Addr]*entry{},
		per64:      map[[8]byte]int{},
		quarantine: map[netip.Addr]int64{},
		retry64:    map[[8]byte]int64{},
		cursor:     first,
		reuseAfter: reuseAfter,
		now:        time.Now,
	}
	usable := 1<<(32-prefix.Bits()) - 2
	for _, a := range reserved {
		if a.Is4() && !p.reserved[a] && p.inRange(a) {
			p.reserved[a] = true
			usable--
		}
	}
	if usable < 1 {
		return nil, fmt.Errorf("pool: %v has no usable address", prefix)
	}
	p.capacity = usable
	return p, nil
}

// SetMaxPer64 limits the number of addresses that the clients of one /64
// hold together; 0 means no limit.
func (p *Pool) SetMaxPer64(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.maxPer64 = max(n, 0)
}

// MaxPer64 returns the limit set with SetMaxPer64.
func (p *Pool) MaxPer64() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.maxPer64
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func (p *Pool) inRange(a netip.Addr) bool {
	return a.Is4() && p.first.Compare(a) <= 0 && a.Compare(p.last) <= 0
}

func key64(a netip.Addr) [8]byte {
	b := a.As16()
	return [8]byte(b[:8])
}

func prefix64(k [8]byte) netip.Prefix {
	var b [16]byte
	copy(b[:], k[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

// Prefix returns the pool prefix.
func (p *Pool) Prefix() netip.Prefix { return p.prefix }

// Capacity returns the number of allocatable addresses.
func (p *Pool) Capacity() int { return p.capacity }

// Len returns the number of mappings.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.by6)
}

// Owned reports whether pool address a belongs to a mapping or is
// quarantined.
func (p *Pool) Owned(a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, q := p.quarantine[a]
	return q || p.by4[a] != nil
}

// Quarantined returns the number of released addresses that cannot be
// allocated yet.
func (p *Pool) Quarantined() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.quarantine)
}

// TopPrefixes returns the n /64s with the most mappings, largest first.
func (p *Pool) TopPrefixes(n int) []PrefixUsage {
	p.mu.Lock()
	out := make([]PrefixUsage, 0, len(p.per64))
	for k, c := range p.per64 {
		out = append(out, PrefixUsage{Prefix: prefix64(k), Count: c})
	}
	p.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Prefix.Addr().Less(out[j].Prefix.Addr())
	})
	return out[:min(n, len(out))]
}

// Map6 implements nat64.Mapper.
func (p *Pool) Map6(a netip.Addr, create bool) (netip.Addr, error) {
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.by6[a]; e != nil {
		e.lastSeen = now
		if create {
			// Only packets that passed the whitelist ask for a mapping, so
			// a revoked client is allowed again.
			e.revoked = false
			e.out++
		}
		return e.ipv4, nil
	}
	if !create {
		return netip.Addr{}, nat64.ErrNoMapping
	}
	var v4 netip.Addr
	if k := key64(a); p.maxPer64 > 0 && p.per64[k] >= p.maxPer64 {
		var ok bool
		if v4, ok = p.reclaim64(k, now); !ok {
			return netip.Addr{}, nat64.ErrQuota
		}
	} else {
		var ok bool
		if v4, ok = p.allocate(now); !ok {
			return netip.Addr{}, nat64.ErrPoolExhausted
		}
	}
	e := &entry{ipv6: a, ipv4: v4, created: now, lastSeen: now, out: 1}
	p.by6[a] = e
	p.by4[v4] = e
	p.per64[key64(a)]++
	p.dirty = true
	return v4, nil
}

// Map4 implements nat64.Mapper.
func (p *Pool) Map4(a netip.Addr) (netip.Addr, bool) {
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.by4[a]
	if e == nil {
		return netip.Addr{}, false
	}
	e.lastSeen = now // keeps a revoked address quarantined while traffic arrives
	e.replied = true // the kernel saw a reply, even if it is dropped here
	if e.revoked {
		return netip.Addr{}, false
	}
	e.in++
	return e.ipv6, true
}

// Revoke marks the mappings of clients for which allowed returns false as
// revoked: their return traffic is dropped, but their pool addresses are
// not reused before they are idle long enough (the kernel may still hold
// connections for them). A revoked client that sends a packet through the
// whitelist again gets its mapping back. Revoke returns the number of
// newly revoked mappings.
//
// allowed is called without the pool's lock, which translation needs for
// every packet: a large whitelist must not stop the traffic meanwhile.
func (p *Pool) Revoke(allowed func(ipv6 netip.Addr) bool) int {
	p.mu.Lock()
	clients := make([]*entry, 0, len(p.by6))
	for _, e := range p.by6 {
		if !e.revoked {
			clients = append(clients, e)
		}
	}
	p.mu.Unlock()
	var out []*entry
	for _, e := range clients {
		if !allowed(e.ipv6) {
			out = append(out, e)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range out {
		// Skip mappings that were removed meanwhile, or whose client came
		// back through the whitelist (Map6 cleared revoked on a newer
		// entry).
		if cur := p.by6[e.ipv6]; cur == e && !e.revoked {
			e.revoked = true
			n++
		}
	}
	return n
}

// reusable reports whether e's address may go to another client.
func (p *Pool) reusable(e *entry, now int64) bool {
	idle := time.Duration(now-e.lastSeen) * time.Second
	if e.replied {
		return idle >= p.reuseAfter
	}
	return idle >= min(p.reuseAfter, UnrepliedReuseAfter)
}

// lru returns the least recently used reusable mapping among those for
// which match returns true.
func (p *Pool) lru(now int64, match func(*entry) bool) *entry {
	var victim *entry
	for _, e := range p.by6 {
		if match(e) && p.reusable(e, now) && (victim == nil || e.lastSeen < victim.lastSeen) {
			victim = e
		}
	}
	return victim
}

func (p *Pool) remove(e *entry) {
	delete(p.by6, e.ipv6)
	delete(p.by4, e.ipv4)
	k := key64(e.ipv6)
	if p.per64[k]--; p.per64[k] <= 0 {
		delete(p.per64, k)
	}
	p.dirty = true
}

// allocate returns a free pool address. When there is none, it takes the
// address of a released client the kernel has forgotten, or of the least
// recently used reusable mapping. p.mu must be held.
func (p *Pool) allocate(now int64) (netip.Addr, bool) {
	if len(p.by4)+len(p.quarantine) < p.capacity {
		a := p.cursor
		for {
			if !p.inRange(a) {
				a = p.first
			}
			if _, q := p.quarantine[a]; !q && !p.reserved[a] && p.by4[a] == nil {
				p.cursor = a.Next()
				return a, true
			}
			a = a.Next()
		}
	}
	for a, since := range p.quarantine {
		if time.Duration(now-since)*time.Second >= p.reuseAfter {
			delete(p.quarantine, a)
			p.dirty = true
			return a, true
		}
	}
	if now < p.retryAt {
		return netip.Addr{}, false
	}
	victim := p.lru(now, func(*entry) bool { return true })
	if victim == nil {
		p.retryAt = now + 1
		return netip.Addr{}, false
	}
	p.remove(victim)
	return victim.ipv4, true
}

// reclaim64 takes the address of the least recently used reusable mapping
// of the /64 k, which holds its limit. It searches at most once a second
// for each /64, so that a client rotating its addresses costs little.
// p.mu must be held.
func (p *Pool) reclaim64(k [8]byte, now int64) (netip.Addr, bool) {
	if now < p.retry64[k] {
		return netip.Addr{}, false
	}
	p.retry64[k] = now + 1
	victim := p.lru(now, func(e *entry) bool { return key64(e.ipv6) == k })
	if victim == nil {
		return netip.Addr{}, false
	}
	p.remove(victim)
	return victim.ipv4, true
}

// Mappings returns a snapshot of all mappings sorted by IPv4 address.
func (p *Pool) Mappings() []Mapping {
	p.mu.Lock()
	out := make([]Mapping, 0, len(p.by6))
	for _, e := range p.by6 {
		out = append(out, Mapping{
			IPv6:     e.ipv6,
			IPv4:     e.ipv4,
			Created:  time.Unix(e.created, 0),
			LastSeen: time.Unix(e.lastSeen, 0),
			Out:      e.out,
			In:       e.in,
			Revoked:  e.revoked,
		})
	}
	p.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].IPv4.Less(out[j].IPv4) })
	return out
}

// Release removes the mappings of the IPv6 clients in ipv6s (or, with
// revoked set, of all revoked clients). A released client gets a new
// address with its next packet. The released pool addresses are returned
// and stay quarantined: the caller should delete the kernel's connections
// for them and then call Free; otherwise they become free after
// ReuseAfter.
func (p *Pool) Release(ipv6s []netip.Addr, revoked bool) []netip.Addr {
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	var victims []*entry
	if revoked {
		for _, e := range p.by6 {
			if e.revoked {
				victims = append(victims, e)
			}
		}
	}
	for _, a := range ipv6s {
		if e := p.by6[a]; e != nil && !(revoked && e.revoked) {
			victims = append(victims, e)
		}
	}
	out := make([]netip.Addr, 0, len(victims))
	for _, e := range victims {
		p.remove(e)
		p.quarantine[e.ipv4] = now
		out = append(out, e.ipv4)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// Free makes quarantined addresses allocatable again. Call it only once the
// kernel holds no connection for them.
func (p *Pool) Free(addrs []netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range addrs {
		if _, ok := p.quarantine[a]; ok {
			delete(p.quarantine, a)
			p.dirty = true
		}
	}
}

// File format of Save and Load. Version 2 stores idle times instead of
// absolute times, so that a restart does not count the downtime as idle
// (a remote host can keep the kernel's connections alive meanwhile); the
// idle times are only trusted when clean is set, by the Save at shutdown.
type fileEntry struct {
	IPv6      netip.Addr `json:"ipv6"`
	IPv4      netip.Addr `json:"ipv4"`
	Created   int64      `json:"created"`
	LastSeen  int64      `json:"last_seen"`
	Idle      int64      `json:"idle"`                // seconds, at the time of the save
	Unreplied bool       `json:"unreplied,omitempty"` // never got a reply
}

type quarantineEntry struct {
	IPv4 netip.Addr `json:"ipv4"`
	Age  int64      `json:"age"` // seconds since the release, at the time of the save
}

type fileFormat struct {
	Version    int               `json:"version"`
	Pool       netip.Prefix      `json:"pool"`
	Clean      bool              `json:"clean,omitempty"`
	Mappings   []fileEntry       `json:"mappings"`
	Quarantine []quarantineEntry `json:"quarantine,omitempty"`
}

// Dirty reports whether mappings were created or removed since the last
// Save.
func (p *Pool) Dirty() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dirty
}

// Save writes the mappings to path atomically. clean marks the save at
// shutdown, after the translator stopped: only then are the idle times
// exact when they are restored.
func (p *Pool) Save(path string, clean bool) error {
	now := p.now().Unix()
	p.mu.Lock()
	f := fileFormat{Version: 2, Pool: p.prefix, Clean: clean, Mappings: make([]fileEntry, 0, len(p.by6))}
	for _, e := range p.by6 {
		f.Mappings = append(f.Mappings, fileEntry{
			IPv6: e.ipv6, IPv4: e.ipv4, Created: e.created, LastSeen: e.lastSeen,
			Idle: max(now-e.lastSeen, 0), Unreplied: !e.replied,
		})
	}
	for a, since := range p.quarantine {
		f.Quarantine = append(f.Quarantine, quarantineEntry{IPv4: a, Age: max(now-since, 0)})
	}
	p.dirty = false
	p.mu.Unlock()
	sort.Slice(f.Mappings, func(i, j int) bool { return f.Mappings[i].IPv4.Less(f.Mappings[j].IPv4) })
	sort.Slice(f.Quarantine, func(i, j int) bool { return f.Quarantine[i].IPv4.Less(f.Quarantine[j].IPv4) })
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(path, data, 0o600); err != nil {
		p.mu.Lock()
		p.dirty = true
		p.mu.Unlock()
		return err
	}
	return nil
}

// Load restores mappings saved by Save. Entries that do not fit the current
// pool are skipped. After a clean shutdown the idle times continue where
// they stopped. Otherwise (a crash, or a file of an older version) every
// restored mapping counts as just used and as having got replies: the
// kernel may still hold connections for any of them. Save again right
// after Load, so that a crash later does not reuse these idle times. A
// missing file is not an error.
func (p *Pool) Load(path string) (int, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var f fileFormat
	if err := json.Unmarshal(data, &f); err != nil {
		return 0, fmt.Errorf("pool: %s: %w", path, err)
	}
	exact := f.Version >= 2 && f.Clean
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, m := range f.Mappings {
		if !m.IPv6.Is6() || !p.inRange(m.IPv4) || p.reserved[m.IPv4] || p.by6[m.IPv6] != nil || p.by4[m.IPv4] != nil {
			continue
		}
		e := &entry{ipv6: m.IPv6, ipv4: m.IPv4, created: m.Created, lastSeen: now, replied: true}
		if exact {
			e.lastSeen = now - max(m.Idle, 0)
			e.replied = !m.Unreplied
		}
		p.by6[m.IPv6] = e
		p.by4[m.IPv4] = e
		p.per64[key64(m.IPv6)]++
		n++
	}
	for _, q := range f.Quarantine {
		if !p.inRange(q.IPv4) || p.reserved[q.IPv4] || p.by4[q.IPv4] != nil {
			continue
		}
		since := now
		if exact {
			since = now - max(q.Age, 0)
		}
		p.quarantine[q.IPv4] = since
	}
	return n, nil
}
