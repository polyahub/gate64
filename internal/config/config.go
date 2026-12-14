// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package config parses gate64's configuration file.
//
// The format is one "key = value" per line; blank lines and lines starting
// with '#' are ignored. List values are separated by spaces or commas.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/polyahub/gate64/internal/firewall"
	"github.com/polyahub/gate64/internal/nat64"
	"github.com/polyahub/gate64/internal/netcfg"
)

// Config is the gateway configuration.
type Config struct {
	// NAT64
	TunName           string
	TunMTU            int
	Prefix            netip.Prefix
	Pool4             netip.Prefix
	Addr4             netip.Addr // translator IPv4 address; default: first address of Pool4
	Addr6             netip.Addr // translator IPv6 address; default: Prefix + Addr4
	FragMTU6          int
	AllowPrivateIPv4  bool
	DenyIPv4          []netip.Prefix
	MappingReuseAfter time.Duration
	// MaxMappingsPer64 limits the pool addresses that the clients of one
	// /64 hold together: -1 (auto) for half the pool, 0 for no limit.
	MaxMappingsPer64 int
	ICMPRate         int

	// Kernel / firewall
	WANInterface string
	MSSClamp     bool
	NftTable     string
	// NewSourcesPerMAC: new source addresses per hour (and burst) for a
	// client admitted by a MAC or binding rule; 0 disables the limit.
	NewSourcesPerMAC int

	// Admin backend
	AdminListen  string
	AdminTLSCert string
	AdminTLSKey  string
	// AdminHostnames may appear in the Host header of admin requests,
	// besides IP addresses and localhost.
	AdminHostnames []string
	StateDir       string

	// DNS64
	DNS64Listen   []string
	DNS64Upstream []string
	DNS64Exclude  []netip.Prefix // AAAA records treated as absent
}

// Default returns the default configuration.
func Default() *Config {
	return &Config{
		TunName:           "nat64",
		TunMTU:            1500,
		Prefix:            nat64.WellKnownPrefix,
		Pool4:             netip.MustParsePrefix("198.18.0.0/16"),
		FragMTU6:          1280,
		MappingReuseAfter: 121 * time.Hour,
		MaxMappingsPer64:  -1,
		ICMPRate:          100,
		MSSClamp:          true,
		NftTable:          "gate64",
		NewSourcesPerMAC:  64,
		AdminListen:       "127.0.0.1:8064",
		StateDir:          "/var/lib/gate64",
	}
}

// Load reads and validates a configuration file. A missing file yields the
// defaults only if path is empty.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if err := c.parse(f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if err := c.finish(); err != nil {
		if path != "" {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return nil, err
	}
	return c, nil
}

// Parse reads configuration from r (for tests).
func Parse(r io.Reader) (*Config, error) {
	c := Default()
	if err := c.parse(r); err != nil {
		return nil, err
	}
	if err := c.finish(); err != nil {
		return nil, err
	}
	return c, nil
}

func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "1", "yes", "true", "on":
		return true, nil
	case "0", "no", "false", "off":
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean %q", v)
}

func (c *Config) parse(r io.Reader) error {
	sc := bufio.NewScanner(r)
	seen := map[string]bool{}
	for line := 1; sc.Scan(); line++ {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			return fmt.Errorf("line %d: expected key = value", line)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if seen[k] {
			return fmt.Errorf("line %d: %s set twice", line, k)
		}
		seen[k] = true
		if err := c.set(k, v); err != nil {
			return fmt.Errorf("line %d: %s: %w", line, k, err)
		}
	}
	return sc.Err()
}

func (c *Config) set(k, v string) error {
	var err error
	switch k {
	case "tun_name":
		c.TunName = v
	case "tun_mtu":
		c.TunMTU, err = strconv.Atoi(v)
	case "prefix":
		c.Prefix, err = netip.ParsePrefix(v)
	case "pool4":
		c.Pool4, err = netip.ParsePrefix(v)
	case "ipv4_addr":
		if v != "" {
			c.Addr4, err = netip.ParseAddr(v)
		}
	case "ipv6_addr":
		if v != "" {
			c.Addr6, err = netip.ParseAddr(v)
		}
	case "ipv6_frag_mtu":
		c.FragMTU6, err = strconv.Atoi(v)
	case "allow_private_ipv4":
		c.AllowPrivateIPv4, err = parseBool(v)
	case "deny_ipv4":
		c.DenyIPv4, err = parsePrefixes(v)
	case "mapping_reuse_after":
		c.MappingReuseAfter, err = time.ParseDuration(v)
	case "max_mappings_per_64":
		if v == "auto" {
			c.MaxMappingsPer64 = -1
		} else if c.MaxMappingsPer64, err = strconv.Atoi(v); err == nil && c.MaxMappingsPer64 < 0 {
			err = errors.New("must be auto, 0 (no limit) or a positive number")
		}
	case "icmp_rate":
		c.ICMPRate, err = strconv.Atoi(v)
	case "wan_interface":
		c.WANInterface = v
	case "mss_clamp":
		c.MSSClamp, err = parseBool(v)
	case "new_sources_per_mac":
		c.NewSourcesPerMAC, err = strconv.Atoi(v)
	case "nft_table":
		c.NftTable = v
	case "admin_listen":
		c.AdminListen = v
	case "admin_tls_cert":
		c.AdminTLSCert = v
	case "admin_tls_key":
		c.AdminTLSKey = v
	case "admin_hostnames":
		c.AdminHostnames = splitList(v)
		for _, h := range c.AdminHostnames {
			if !validHostname(h) {
				return fmt.Errorf("%q is not a host name", h)
			}
		}
	case "state_dir":
		c.StateDir = v
	case "dns64_listen":
		c.DNS64Listen = splitList(v)
	case "dns64_upstream":
		c.DNS64Upstream = splitList(v)
	case "dns64_exclude":
		if c.DNS64Exclude, err = parsePrefixes(v); err == nil {
			for _, p := range c.DNS64Exclude {
				if !p.Addr().Is6() {
					return fmt.Errorf("%s is not an IPv6 prefix", p)
				}
			}
		}
	default:
		return errors.New("unknown option")
	}
	return err
}

// validHostname reports whether h is a DNS host name (letters, digits and
// hyphens in dot-separated labels).
func validHostname(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// parsePrefixes parses a list of prefixes; a bare address stands for a
// /32 or /128.
func parsePrefixes(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range splitList(v) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, err
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// finish applies derived defaults and validates the configuration.
func (c *Config) finish() error {
	if !netcfg.ValidIfName(c.TunName) {
		return fmt.Errorf("tun_name: invalid interface name %q", c.TunName)
	}
	if c.TunMTU < 1280 || c.TunMTU > 65535 {
		return fmt.Errorf("tun_mtu: %d is out of range (1280-65535)", c.TunMTU)
	}
	if err := nat64.ValidatePrefix(c.Prefix); err != nil {
		return fmt.Errorf("prefix: %w", err)
	}
	if c.AllowPrivateIPv4 && c.Prefix == nat64.WellKnownPrefix {
		// RFC 6052 section 3.1: the Well-Known Prefix must not represent
		// non-global IPv4 addresses.
		return fmt.Errorf("allow_private_ipv4: needs a network-specific prefix; %v must not be used for private IPv4 addresses (RFC 6052 section 3.1)", c.Prefix)
	}
	if !c.Pool4.IsValid() || !c.Pool4.Addr().Is4() || c.Pool4.Bits() < 8 || c.Pool4.Bits() > 30 {
		return fmt.Errorf("pool4: %v must be an IPv4 prefix between /8 and /30", c.Pool4)
	}
	if c.Pool4 != c.Pool4.Masked() {
		return fmt.Errorf("pool4: %v has host bits set (use %v)", c.Pool4, c.Pool4.Masked())
	}
	if nat64.IsReserved4(c.Pool4.Addr()) {
		return fmt.Errorf("pool4: %v overlaps reserved IPv4 space", c.Pool4)
	}
	if !c.Addr4.IsValid() {
		c.Addr4 = c.Pool4.Addr().Next()
	}
	if !c.Pool4.Contains(c.Addr4) || c.Addr4 == c.Pool4.Addr() {
		return fmt.Errorf("ipv4_addr: %v must be a host address inside pool4 %v", c.Addr4, c.Pool4)
	}
	if !c.Addr6.IsValid() {
		c.Addr6 = nat64.Embed(c.Prefix, c.Addr4)
	}
	if a := c.Addr6; !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Zone() != "" {
		return fmt.Errorf("ipv6_addr: %v must be a unicast IPv6 address", c.Addr6)
	}
	if v4, ok := nat64.Extract(c.Prefix, c.Addr6); ok && v4 != c.Addr4 && !c.Pool4.Contains(v4) {
		// Inside the prefix the address stands for an IPv4 host, which the
		// translator would then answer for.
		return fmt.Errorf("ipv6_addr: %v stands for the IPv4 address %v; use an address outside the NAT64 prefix or the default", c.Addr6, v4)
	}
	if c.FragMTU6 < 1280 || c.FragMTU6 > 65535 {
		return fmt.Errorf("ipv6_frag_mtu: %d is out of range (1280-65535)", c.FragMTU6)
	}
	if c.MappingReuseAfter < time.Hour {
		// A reused address receives what the kernel still has for the
		// previous owner: keep it longer than its connection timeouts.
		return fmt.Errorf("mapping_reuse_after: %v is too short (at least 1h; the kernel keeps idle TCP connections for 5 days)", c.MappingReuseAfter)
	}
	if c.ICMPRate < 1 {
		return fmt.Errorf("icmp_rate: must be positive")
	}
	if c.WANInterface != "" && !netcfg.ValidIfName(c.WANInterface) {
		return fmt.Errorf("wan_interface: invalid interface name %q", c.WANInterface)
	}
	if !firewall.ValidTableName(c.NftTable) {
		return fmt.Errorf("nft_table: %q cannot be used: letters, digits, _ and -, starting with a letter, at most 32 characters, and not a name other software uses (filter, nat, ...)", c.NftTable)
	}
	if c.NewSourcesPerMAC < 0 || c.NewSourcesPerMAC > 1<<20 {
		return fmt.Errorf("new_sources_per_mac: %d is out of range (0 disables the limit)", c.NewSourcesPerMAC)
	}
	if c.AdminListen != "" {
		if _, _, err := net.SplitHostPort(c.AdminListen); err != nil {
			return fmt.Errorf("admin_listen: %w", err)
		}
	}
	if (c.AdminTLSCert == "") != (c.AdminTLSKey == "") {
		return errors.New("admin_tls_cert and admin_tls_key must be set together")
	}
	if c.StateDir == "" || !filepath.IsAbs(c.StateDir) {
		return fmt.Errorf("state_dir: %q must be an absolute path", c.StateDir)
	}
	port := 0
	for _, l := range c.DNS64Listen {
		host, p, err := net.SplitHostPort(l)
		if err != nil {
			return fmt.Errorf("dns64_listen: %w", err)
		}
		a, err := netip.ParseAddr(host)
		if err != nil || !a.Is6() || a.Is4In6() {
			return fmt.Errorf("dns64_listen: %q is not an IPv6 address (DNS64 serves IPv6 clients)", host)
		}
		if a.IsUnspecified() || a.Zone() != "" {
			// A wildcard socket answers from whatever address routing
			// picks, which clients drop on hosts with several addresses;
			// the firewall also guards the listen addresses only.
			return fmt.Errorf("dns64_listen: %q: listen on a specific IPv6 address of the gateway", l)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("dns64_listen: invalid port in %q", l)
		}
		if port != 0 && n != port {
			return errors.New("dns64_listen: all addresses must use the same port")
		}
		port = n
	}
	for i, u := range c.DNS64Upstream {
		if _, _, err := net.SplitHostPort(u); err != nil {
			// Accept a bare address and default to port 53.
			if a, aerr := netip.ParseAddr(u); aerr == nil {
				c.DNS64Upstream[i] = netip.AddrPortFrom(a, 53).String()
				continue
			}
			return fmt.Errorf("dns64_upstream: %w", err)
		}
	}
	return nil
}

// DNS64Addrs returns the addresses DNS64 listens on.
func (c *Config) DNS64Addrs() []netip.Addr {
	var out []netip.Addr
	for _, l := range c.DNS64Listen {
		if ap, err := netip.ParseAddrPort(l); err == nil {
			out = append(out, ap.Addr())
		}
	}
	return out
}

// DNS64Port returns the port DNS64 listens on, or 0 if it is disabled.
func (c *Config) DNS64Port() int {
	for _, l := range c.DNS64Listen {
		if _, p, err := net.SplitHostPort(l); err == nil {
			n, _ := strconv.Atoi(p)
			return n
		}
	}
	return 0
}
