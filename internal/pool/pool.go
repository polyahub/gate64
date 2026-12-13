// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package pool maps IPv6 clients to addresses of an IPv4 pool.
//
// Every IPv6 client that uses the gateway gets its own pool address; the
// kernel's NAT44 then shares the gateway's public address between pool
// addresses. A pool address is only handed to another client after the
// previous owner has been idle for longer than ReuseAfter, which must
// exceed the kernel's conntrack timeouts so that no stale connection can
// deliver packets to the new owner.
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

type entry struct {
	ipv6, ipv4 netip.Addr
	created    int64 // unix seconds
	lastSeen   int64
	out, in    uint64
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
	cursor     netip.Addr
	reuseAfter time.Duration
	retryAt    int64 // after an exhaustion, do not rescan before this time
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

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func (p *Pool) inRange(a netip.Addr) bool {
	return a.Is4() && p.first.Compare(a) <= 0 && a.Compare(p.last) <= 0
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
	v4, ok := p.allocate(now)
	if !ok {
		return netip.Addr{}, nat64.ErrPoolExhausted
	}
	e := &entry{ipv6: a, ipv4: v4, created: now, lastSeen: now, out: 1}
	p.by6[a] = e
	p.by4[v4] = e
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
	if e.revoked {
		return netip.Addr{}, false
	}
	e.in++
	return e.ipv6, true
}

// Revoke marks the mappings of clients for which allowed returns false as
// revoked: their return traffic is dropped, but their pool addresses are
// not reused before reuseAfter (the kernel may still hold connections for
// them). A revoked client that sends a packet through the whitelist again
// gets its mapping back. Revoke returns the number of newly revoked
// mappings.
func (p *Pool) Revoke(allowed func(ipv6 netip.Addr) bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.by6 {
		if !e.revoked && !allowed(e.ipv6) {
			e.revoked = true
			n++
		}
	}
	return n
}

// allocate returns a free pool address, reclaiming the least recently used
// mapping if it has been idle for longer than reuseAfter. p.mu must be
// held.
func (p *Pool) allocate(now int64) (netip.Addr, bool) {
	if len(p.by4) < p.capacity {
		a := p.cursor
		for {
			if !p.inRange(a) {
				a = p.first
			}
			if !p.reserved[a] && p.by4[a] == nil {
				p.cursor = a.Next()
				return a, true
			}
			a = a.Next()
		}
	}
	if now < p.retryAt {
		return netip.Addr{}, false
	}
	var victim *entry
	for _, e := range p.by6 {
		if victim == nil || e.lastSeen < victim.lastSeen {
			victim = e
		}
	}
	if victim == nil || time.Duration(now-victim.lastSeen)*time.Second < p.reuseAfter {
		p.retryAt = now + 1
		return netip.Addr{}, false
	}
	delete(p.by6, victim.ipv6)
	delete(p.by4, victim.ipv4)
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

// Release removes the mapping of IPv6 client a and makes its address
// immediately reusable. It reports whether a mapping existed. Only release
// clients whose connections are gone.
func (p *Pool) Release(a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.by6[a]
	if e == nil {
		return false
	}
	delete(p.by6, a)
	delete(p.by4, e.ipv4)
	p.dirty = true
	return true
}

type fileEntry struct {
	IPv6     netip.Addr `json:"ipv6"`
	IPv4     netip.Addr `json:"ipv4"`
	Created  int64      `json:"created"`
	LastSeen int64      `json:"last_seen"`
}

type fileFormat struct {
	Version  int          `json:"version"`
	Pool     netip.Prefix `json:"pool"`
	Mappings []fileEntry  `json:"mappings"`
}

// Dirty reports whether mappings were created or removed since the last
// Save.
func (p *Pool) Dirty() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.dirty
}

// Save writes the mappings to path atomically.
func (p *Pool) Save(path string) error {
	p.mu.Lock()
	f := fileFormat{Version: 1, Pool: p.prefix, Mappings: make([]fileEntry, 0, len(p.by6))}
	for _, e := range p.by6 {
		f.Mappings = append(f.Mappings, fileEntry{IPv6: e.ipv6, IPv4: e.ipv4, Created: e.created, LastSeen: e.lastSeen})
	}
	p.dirty = false
	p.mu.Unlock()
	sort.Slice(f.Mappings, func(i, j int) bool { return f.Mappings[i].IPv4.Less(f.Mappings[j].IPv4) })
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
// pool are skipped. Restored mappings are treated as just used: the kernel
// may still hold connections for them, so their addresses are not reused
// before reuseAfter has elapsed. A missing file is not an error.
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
	now := p.now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, m := range f.Mappings {
		if !m.IPv6.Is6() || !p.inRange(m.IPv4) || p.reserved[m.IPv4] || p.by6[m.IPv6] != nil || p.by4[m.IPv4] != nil {
			continue
		}
		e := &entry{ipv6: m.IPv6, ipv4: m.IPv4, created: m.Created, lastSeen: max(m.LastSeen, now)}
		p.by6[m.IPv6] = e
		p.by4[m.IPv4] = e
		n++
	}
	return n, nil
}
