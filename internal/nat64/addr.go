// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package nat64

import (
	"errors"
	"fmt"
	"net/netip"
)

// WellKnownPrefix is the RFC 6052 well-known NAT64 prefix.
var WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// v4pos returns the byte positions of the four octets of an IPv4 address
// embedded in an IPv6 address under a prefix of the given length
// (RFC 6052 section 2.2). Byte 8 (bits 64-71, the "u" octet) is never used.
func v4pos(bits int) ([4]int, bool) {
	switch bits {
	case 32:
		return [4]int{4, 5, 6, 7}, true
	case 40:
		return [4]int{5, 6, 7, 9}, true
	case 48:
		return [4]int{6, 7, 9, 10}, true
	case 56:
		return [4]int{7, 9, 10, 11}, true
	case 64:
		return [4]int{9, 10, 11, 12}, true
	case 96:
		return [4]int{12, 13, 14, 15}, true
	}
	return [4]int{}, false
}

// ValidatePrefix reports whether p can be used as an RFC 6052 NAT64 prefix.
func ValidatePrefix(p netip.Prefix) error {
	if !p.IsValid() {
		return errors.New("invalid prefix")
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return fmt.Errorf("NAT64 prefix %s is not an IPv6 prefix", p)
	}
	if _, ok := v4pos(p.Bits()); !ok {
		return fmt.Errorf("NAT64 prefix %s: length must be 32, 40, 48, 56, 64 or 96", p)
	}
	if p != p.Masked() {
		return fmt.Errorf("NAT64 prefix %s has host bits set (use %s)", p, p.Masked())
	}
	if b := p.Addr().As16(); b[8] != 0 {
		return fmt.Errorf("NAT64 prefix %s: bits 64-71 must be zero (RFC 6052)", p)
	}
	return nil
}

// Embed returns the IPv6 representation of IPv4 address a under the NAT64
// prefix p (RFC 6052 section 2.2). p must have been checked with
// ValidatePrefix.
func Embed(p netip.Prefix, a netip.Addr) netip.Addr {
	b := p.Addr().As16()
	pos, _ := v4pos(p.Bits())
	v4 := a.As4()
	for i := range 4 {
		b[pos[i]] = v4[i]
	}
	return netip.AddrFrom16(b)
}

// Extract returns the IPv4 address embedded in a, which must lie inside the
// NAT64 prefix p (RFC 6052 section 2.3). Bits 64-71 and the suffix after
// the IPv4 address must be zero: otherwise replies, which come from the
// canonical address Embed returns, would not match the client's flow.
func Extract(p netip.Prefix, a netip.Addr) (netip.Addr, bool) {
	if !p.Contains(a) {
		return netip.Addr{}, false
	}
	pos, _ := v4pos(p.Bits())
	b := a.As16()
	if b[8] != 0 {
		return netip.Addr{}, false
	}
	for _, x := range b[pos[3]+1:] {
		if x != 0 {
			return netip.Addr{}, false
		}
	}
	return netip.AddrFrom4([4]byte{b[pos[0]], b[pos[1]], b[pos[2]], b[pos[3]]}), true
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// reserved4 lists IPv4 destinations that are never translated to, whatever
// the configuration: "this network", loopback, link-local (which includes
// cloud metadata services such as 169.254.169.254), multicast and the
// reserved/broadcast block.
var reserved4 = mustPrefixes(
	"0.0.0.0/8",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
)

// private4 lists non-global IPv4 destinations that are only translated to
// when Config.AllowPrivate is set: RFC 1918 space, shared address space
// (RFC 6598), IETF protocol assignments and benchmarking space (RFC 2544).
// RFC 6052 section 3.1 forbids translating such addresses when the
// well-known prefix is used.
var private4 = mustPrefixes(
	"10.0.0.0/8",
	"100.64.0.0/10",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
)

// IsPrivate4 reports whether a belongs to the private / shared IPv4 ranges
// controlled by Config.AllowPrivate.
func IsPrivate4(a netip.Addr) bool {
	for _, p := range private4 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsReserved4 reports whether a belongs to the ranges that are never
// translated to.
func IsReserved4(a netip.Addr) bool {
	for _, p := range reserved4 {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// validSrc6 reports whether a is acceptable as the source of an IPv6 packet
// to translate.
func validSrc6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && !a.IsUnspecified() && !a.IsLoopback() &&
		!a.IsMulticast() && !a.IsLinkLocalUnicast()
}
