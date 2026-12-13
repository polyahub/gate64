// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package firewall manages gate64's nftables table.
//
// The table (family inet, named "gate64" by default) holds:
//
//   - the client whitelist, enforced in the prerouting hook on every packet
//     sent to the NAT64 prefix, before it reaches the TUN device. Matching
//     there (and not in the translator) is what makes MAC addresses usable:
//     the TUN device only sees layer 3. There is no "established" shortcut,
//     so removing a client from the whitelist cuts its live connections;
//   - NAT44 masquerading of the IPv4 pool;
//   - guards that stop the IPv4 side from opening connections to IPv6
//     clients through pool addresses, and stop clients from reaching the
//     gateway's own services through NAT64;
//   - TCP MSS clamping on the TUN device.
//
// Other tables are never touched: the whole ruleset is never flushed.
package firewall

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/polyahub/gate64/internal/netcfg"
)

// Settings describe the static part of the ruleset.
type Settings struct {
	Table    string       // nftables table name (family inet)
	TunName  string       // TUN device of the translator
	Prefix   netip.Prefix // NAT64 prefix
	Pool4    netip.Prefix // IPv4 pool
	WAN      string       // optional: only masquerade out of this interface
	MSSClamp bool         // clamp TCP MSS to the route MTU on the TUN device
	DNSPort  int          // if > 0, apply the whitelist to DNS64 queries on this port
}

// Bind is a whitelist rule that requires both a MAC and an IPv6 address.
type Bind struct {
	MAC    net.HardwareAddr
	Prefix netip.Prefix
}

// Policy is the client whitelist. A client is admitted when it matches any
// rule: an IPv6 rule (source address in prefix), a MAC rule (source MAC) or
// a binding (both). With Enabled false every client is admitted.
type Policy struct {
	Enabled bool
	IPv6    []netip.Prefix
	MACs    []net.HardwareAddr
	Binds   []Bind
}

// Allows reports whether a client with source address ip and source MAC
// mac (nil when unknown) matches the policy, like the nftables rules do.
func (p Policy) Allows(ip netip.Addr, mac net.HardwareAddr) bool {
	if !p.Enabled {
		return true
	}
	for _, pf := range p.IPv6 {
		if pf.Contains(ip) {
			return true
		}
	}
	if mac == nil {
		return false
	}
	for _, m := range p.MACs {
		if bytes.Equal(m, mac) {
			return true
		}
	}
	for _, b := range p.Binds {
		if bytes.Equal(b.MAC, mac) && b.Prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// Denied is a client recently refused by the whitelist.
type Denied struct {
	MAC     string        `json:"mac,omitempty"`
	IPv6    string        `json:"ipv6"`
	Expires time.Duration `json:"-"`
}

// Firewall applies the ruleset with the nft command.
type Firewall struct {
	s   Settings
	nft string
}

// New validates the settings and locates the nft binary.
func New(s Settings) (*Firewall, error) {
	if s.Table == "" {
		s.Table = "gate64"
	}
	if !netcfg.ValidIfName(s.Table) {
		return nil, fmt.Errorf("firewall: invalid table name %q", s.Table)
	}
	if !netcfg.ValidIfName(s.TunName) {
		return nil, fmt.Errorf("firewall: invalid TUN name %q", s.TunName)
	}
	if s.WAN != "" && !netcfg.ValidIfName(s.WAN) {
		return nil, fmt.Errorf("firewall: invalid WAN interface %q", s.WAN)
	}
	if !s.Prefix.IsValid() || !s.Prefix.Addr().Is6() || !s.Pool4.IsValid() || !s.Pool4.Addr().Is4() {
		return nil, errors.New("firewall: invalid prefixes")
	}
	if s.DNSPort < 0 || s.DNSPort > 65535 {
		return nil, fmt.Errorf("firewall: invalid DNS port %d", s.DNSPort)
	}
	path, err := exec.LookPath("nft")
	if err != nil {
		return nil, errors.New("firewall: the nft command (package nftables) is required")
	}
	return &Firewall{s: s, nft: path}, nil
}

// Settings returns the firewall settings.
func (f *Firewall) Settings() Settings { return f.s }

func (f *Firewall) exec(stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command(f.nft, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Setup (re)creates the table with policy p in one transaction.
func (f *Firewall) Setup(p Policy) error {
	_, err := f.exec(RenderSetup(f.s, p), "-f", "-")
	return err
}

// Apply replaces the whitelist in one transaction, leaving the rest of the
// table (counters, recently denied clients) untouched.
func (f *Firewall) Apply(p Policy) error {
	_, err := f.exec(RenderPolicy(f.s, p), "-f", "-")
	return err
}

// Exists reports whether the table is present.
func (f *Firewall) Exists() bool {
	_, err := f.exec("", "list", "table", "inet", f.s.Table)
	return err == nil
}

// Teardown deletes the table.
func (f *Firewall) Teardown() error {
	if !f.Exists() {
		return nil
	}
	_, err := f.exec("", "delete", "table", "inet", f.s.Table)
	return err
}

// Denied returns the clients refused during the last hour.
func (f *Firewall) Denied() ([]Denied, error) {
	both, err := f.listSet("denied")
	if err != nil {
		return nil, err
	}
	only6, err := f.listSet("denied6")
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Denied
	for _, e := range both {
		if len(e.vals) == 2 {
			out = append(out, Denied{MAC: e.vals[0], IPv6: e.vals[1], Expires: e.expires})
			seen[e.vals[1]] = true
		}
	}
	// Clients without a MAC (not on an Ethernet link) only appear here.
	for _, e := range only6 {
		if len(e.vals) == 1 && !seen[e.vals[0]] {
			out = append(out, Denied{IPv6: e.vals[0], Expires: e.expires})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Expires != out[j].Expires {
			return out[i].Expires > out[j].Expires // most recent first
		}
		return out[i].IPv6 < out[j].IPv6
	})
	return out, nil
}

// DroppedPackets returns the number of packets dropped by the whitelist.
func (f *Firewall) DroppedPackets() (uint64, error) {
	out, err := f.exec("", "-j", "list", "chain", "inet", f.s.Table, "acl")
	if err != nil {
		return 0, err
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return 0, err
	}
	for _, obj := range doc.Nftables {
		raw, ok := obj["rule"]
		if !ok {
			continue
		}
		var rule struct {
			Expr []map[string]json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &rule) != nil {
			continue
		}
		for _, e := range rule.Expr {
			if c, ok := e["counter"]; ok {
				var cnt struct {
					Packets uint64 `json:"packets"`
				}
				if json.Unmarshal(c, &cnt) == nil {
					return cnt.Packets, nil
				}
			}
		}
	}
	return 0, nil
}

type setElem struct {
	vals    []string
	expires time.Duration
}

func (f *Firewall) listSet(name string) ([]setElem, error) {
	out, err := f.exec("", "-j", "list", "set", "inet", f.s.Table, name)
	if err != nil {
		return nil, err
	}
	return parseSetJSON(out)
}

func parseSetJSON(data []byte) ([]setElem, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []setElem
	for _, obj := range doc.Nftables {
		raw, ok := obj["set"]
		if !ok {
			continue
		}
		var set struct {
			Elem []json.RawMessage `json:"elem"`
		}
		if err := json.Unmarshal(raw, &set); err != nil {
			return nil, err
		}
		for _, er := range set.Elem {
			var wrapped struct {
				Elem *struct {
					Val     json.RawMessage `json:"val"`
					Expires int64           `json:"expires"`
				} `json:"elem"`
			}
			val, expires := er, int64(0) // plain element without timeout information
			if json.Unmarshal(er, &wrapped) == nil && wrapped.Elem != nil {
				val, expires = wrapped.Elem.Val, wrapped.Elem.Expires
			}
			var s string
			var c struct {
				Concat []string `json:"concat"`
			}
			switch {
			case json.Unmarshal(val, &s) == nil:
				out = append(out, setElem{vals: []string{s}, expires: time.Duration(expires) * time.Second})
			case json.Unmarshal(val, &c) == nil && len(c.Concat) > 0:
				out = append(out, setElem{vals: c.Concat, expires: time.Duration(expires) * time.Second})
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------
// Ruleset rendering
// ---------------------------------------------------------------------

func quote(s string) string { return strconv.Quote(s) }

// RenderSetup returns the nft script that (re)creates the whole table.
func RenderSetup(s Settings, p Policy) string {
	if s.Table == "" {
		s.Table = "gate64"
	}
	tun := quote(s.TunName)
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	w("# gate64 ruleset, managed automatically: do not edit.")
	w("table inet %s", s.Table)
	w("delete table inet %s", s.Table)
	w("table inet %s {", s.Table)
	w("\tset allow6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t}")
	w("\tset allowmac {\n\t\ttype ether_addr\n\t}")
	w("\tset allowbind {\n\t\ttype ether_addr . ipv6_addr\n\t\tflags interval\n\t}")
	w("\tset denied {\n\t\ttype ether_addr . ipv6_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1h\n\t}")
	w("\tset denied6 {\n\t\ttype ipv6_addr\n\t\tsize 4096\n\t\tflags dynamic,timeout\n\t\ttimeout 1h\n\t}")
	// Whitelist: any matching rule admits the packet.
	w("\tchain acl {")
	w("\t\tip6 saddr @allow6 accept")
	w("\t\tether saddr @allowmac accept")
	w("\t\tether saddr . ip6 saddr @allowbind accept")
	w("\t\tupdate @denied { ether saddr . ip6 saddr }")
	w("\t\tupdate @denied6 { ip6 saddr }")
	w("\t\tcounter drop")
	w("\t}")
	// guard jumps to acl while the whitelist is enabled (see RenderPolicy).
	w("\tchain guard {")
	w("\t}")
	w("\tchain prerouting {")
	w("\t\ttype filter hook prerouting priority filter; policy accept;")
	w("\t\tip6 daddr %s jump guard", s.Prefix.Masked())
	w("\t}")
	w("\tchain input {")
	w("\t\ttype filter hook input priority filter; policy accept;")
	// Translated traffic must not open connections to the gateway itself
	// (e.g. 64:ff9b::<gateway IPv4>), only receive replies.
	w("\t\tiifname %s ct state established,related accept", tun)
	w("\t\tiifname %s counter drop", tun)
	if s.DNSPort > 0 {
		w("\t\tmeta nfproto ipv6 meta l4proto { tcp, udp } th dport %d jump guard", s.DNSPort)
	}
	w("\t}")
	w("\tchain forward {")
	w("\t\ttype filter hook forward priority filter; policy accept;")
	// Pool addresses are reachable from the IPv4 side only for replies,
	// whoever routes packets to them.
	w("\t\toifname %s meta nfproto ipv4 ct state established,related accept", tun)
	w("\t\toifname %s meta nfproto ipv4 counter drop", tun)
	if s.MSSClamp {
		w("\t\toifname %s tcp flags syn / syn,rst tcp option maxseg size set rt mtu", tun)
		w("\t\tiifname %s tcp flags syn / syn,rst tcp option maxseg size set rt mtu", tun)
	}
	w("\t}")
	w("\tchain postrouting {")
	w("\t\ttype nat hook postrouting priority srcnat; policy accept;")
	if s.WAN != "" {
		w("\t\toifname %s ip saddr %s masquerade", quote(s.WAN), s.Pool4.Masked())
	} else {
		w("\t\toifname != %s ip saddr %s masquerade", tun, s.Pool4.Masked())
	}
	w("\t}")
	w("}")
	b.WriteString(RenderPolicy(s, p))
	return b.String()
}

// RenderPolicy returns the nft script that replaces the whitelist.
func RenderPolicy(s Settings, p Policy) string {
	if s.Table == "" {
		s.Table = "gate64"
	}
	n := Normalize(p)
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	for _, set := range []string{"allow6", "allowmac", "allowbind"} {
		w("flush set inet %s %s", s.Table, set)
	}
	if len(n.IPv6) > 0 {
		elems := make([]string, len(n.IPv6))
		for i, pf := range n.IPv6 {
			elems[i] = prefixElem(pf)
		}
		w("add element inet %s allow6 { %s }", s.Table, strings.Join(elems, ", "))
	}
	if len(n.MACs) > 0 {
		elems := make([]string, len(n.MACs))
		for i, m := range n.MACs {
			elems[i] = m.String()
		}
		w("add element inet %s allowmac { %s }", s.Table, strings.Join(elems, ", "))
	}
	if len(n.Binds) > 0 {
		elems := make([]string, len(n.Binds))
		for i, bd := range n.Binds {
			elems[i] = bd.MAC.String() + " . " + prefixElem(bd.Prefix)
		}
		w("add element inet %s allowbind { %s }", s.Table, strings.Join(elems, ", "))
	}
	w("flush chain inet %s guard", s.Table)
	if p.Enabled {
		w("add rule inet %s guard jump acl", s.Table)
	}
	return b.String()
}

func prefixElem(p netip.Prefix) string {
	if p.Bits() == 128 {
		return p.Addr().String()
	}
	return p.String()
}

// Normalize canonicalizes a policy for nftables, whose interval sets reject
// overlapping elements: prefixes are masked and deduplicated, prefixes
// covered by a larger one are dropped, and bindings already admitted by a
// MAC rule or an IPv6 rule are removed. The result admits exactly the same
// clients.
func Normalize(p Policy) Policy {
	out := Policy{Enabled: p.Enabled}
	out.IPv6 = prunePrefixes(p.IPv6)

	macSeen := map[string]bool{}
	for _, m := range p.MACs {
		if len(m) != 6 || macSeen[m.String()] {
			continue
		}
		macSeen[m.String()] = true
		out.MACs = append(out.MACs, m)
	}
	sort.Slice(out.MACs, func(i, j int) bool { return out.MACs[i].String() < out.MACs[j].String() })

	byMAC := map[string][]netip.Prefix{}
	macs := map[string]net.HardwareAddr{}
	for _, b := range p.Binds {
		if len(b.MAC) != 6 || !b.Prefix.IsValid() {
			continue
		}
		k := b.MAC.String()
		if macSeen[k] || covered(out.IPv6, b.Prefix) {
			continue
		}
		byMAC[k] = append(byMAC[k], b.Prefix)
		macs[k] = b.MAC
	}
	keys := make([]string, 0, len(byMAC))
	for k := range byMAC {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, pf := range prunePrefixes(byMAC[k]) {
			out.Binds = append(out.Binds, Bind{MAC: macs[k], Prefix: pf})
		}
	}
	return out
}

func covered(list []netip.Prefix, p netip.Prefix) bool {
	for _, q := range list {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// prunePrefixes masks, deduplicates and sorts prefixes, dropping those
// covered by another prefix of the list.
func prunePrefixes(in []netip.Prefix) []netip.Prefix {
	ps := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p.IsValid() && p.Addr().Is6() {
			ps = append(ps, p.Masked())
		}
	}
	// Larger prefixes (shorter length) first, so containment can be checked
	// against already kept ones.
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Bits() != ps[j].Bits() {
			return ps[i].Bits() < ps[j].Bits()
		}
		return ps[i].Addr().Less(ps[j].Addr())
	})
	var out []netip.Prefix
	for _, p := range ps {
		if !covered(out, p) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}
