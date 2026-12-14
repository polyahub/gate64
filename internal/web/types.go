// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"net/netip"
	"time"

	"github.com/polyahub/gate64/internal/i18n"
)

// Backend gives the admin server access to the running gateway.
type Backend interface {
	Status() Status
	Mappings() []Mapping
	Denied() ([]Denied, error)
	// ReleaseMappings releases the address mappings of the IPv6 clients
	// in ipv6s, or with revoked set of all revoked clients.
	ReleaseMappings(ipv6s []netip.Addr, revoked bool) ReleaseResult
}

// ReleaseResult reports released address mappings.
type ReleaseResult struct {
	Released int `json:"released"`
	// Warning is set when the kernel's connections could not be deleted:
	// the addresses then stay reserved until they have been idle long
	// enough.
	Warning string `json:"warning,omitempty"`
	// WarningMsg is the warning in both languages; the server answers with
	// it in the language of the request.
	WarningMsg i18n.Text `json:"-"`
}

// Status is the dashboard snapshot.
type Status struct {
	Version   string      `json:"version"`
	Copyright string      `json:"copyright"`
	License   string      `json:"license"`
	StartedAt time.Time   `json:"started_at"`
	Now       time.Time   `json:"now"`
	Config    ConfigInfo  `json:"config"`
	Traffic   TrafficInfo `json:"traffic"`
	Pool      PoolInfo    `json:"pool"`
	ACL       ACLInfo     `json:"acl"`
	Firewall  FWInfo      `json:"firewall"`
	DNS64     DNS64Info   `json:"dns64"`
}

// ConfigInfo summarizes the static configuration.
type ConfigInfo struct {
	TunName      string   `json:"tun_name"`
	TunMTU       int      `json:"tun_mtu"`
	Prefix       string   `json:"prefix"`
	Pool4        string   `json:"pool4"`
	Addr4        string   `json:"ipv4_addr"`
	Addr6        string   `json:"ipv6_addr"`
	FragMTU6     int      `json:"ipv6_frag_mtu"`
	WAN          string   `json:"wan_interface"`
	AllowPrivate bool     `json:"allow_private_ipv4"`
	DenyIPv4     []string `json:"deny_ipv4"`
	MSSClamp     bool     `json:"mss_clamp"`
	AdminListen  string   `json:"admin_listen"`
	DNS64Listen  []string `json:"dns64_listen"`
}

// TrafficInfo holds translator counters.
type TrafficInfo struct {
	In6        uint64            `json:"in6"`
	In4        uint64            `json:"in4"`
	Out4       uint64            `json:"out4"`
	Out6       uint64            `json:"out6"`
	OutBytes4  uint64            `json:"out_bytes4"`
	OutBytes6  uint64            `json:"out_bytes6"`
	ICMPErrors uint64            `json:"icmp_errors"`
	Local      uint64            `json:"local"`
	Drops      map[string]uint64 `json:"drops"`
}

// PoolInfo describes IPv4 pool usage.
type PoolInfo struct {
	Prefix      string        `json:"prefix"`
	Capacity    int           `json:"capacity"`
	Used        int           `json:"used"`
	MaxPer64    int           `json:"max_per_64"`  // 0: no limit
	Quarantined int           `json:"quarantined"` // released, not reusable yet
	Top         []PrefixUsage `json:"top_prefixes"`
}

// PrefixUsage is the number of mappings of one /64.
type PrefixUsage struct {
	Prefix string `json:"prefix"`
	Count  int    `json:"count"`
}

// ACLInfo describes the whitelist.
type ACLInfo struct {
	Enabled        bool   `json:"enabled"`
	Entries        int    `json:"entries"`
	EnabledEntries int    `json:"enabled_entries"`
	DroppedPackets uint64 `json:"dropped_packets"`
	// RateLimited counts packets from whitelisted MACs that brought new
	// source addresses faster than new_sources_per_mac allows.
	RateLimited uint64 `json:"rate_limited_packets"`
}

// FWInfo reports the state of the nftables table.
type FWInfo struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Msg, when set, is Error in both languages; the server answers with
	// it in the language of the request. Errors of the nft command have
	// none.
	Msg i18n.Text `json:"-"`
}

// DNS64Info reports DNS64 counters.
type DNS64Info struct {
	Enabled     bool     `json:"enabled"`
	Listen      []string `json:"listen,omitempty"`
	Upstream    []string `json:"upstream,omitempty"`
	Queries     uint64   `json:"queries"`
	Synthesized uint64   `json:"synthesized"`
	Failures    uint64   `json:"failures"`
}

// Mapping is an active client.
type Mapping struct {
	IPv6     string    `json:"ipv6"`
	IPv4     string    `json:"ipv4"`
	MAC      string    `json:"mac,omitempty"`
	Created  time.Time `json:"created"`
	LastSeen time.Time `json:"last_seen"`
	Out      uint64    `json:"packets_out"`
	In       uint64    `json:"packets_in"`
	Revoked  bool      `json:"revoked"`
}

// Denied is a client recently refused by the whitelist.
type Denied struct {
	IPv6     string    `json:"ipv6"`
	MAC      string    `json:"mac,omitempty"`
	LastSeen time.Time `json:"last_seen"`
}
