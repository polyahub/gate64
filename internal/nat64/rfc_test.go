// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package nat64

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// icmp6 returns an ICMPv6 message with a valid checksum for src -> dst.
func icmp6(src, dst netip.Addr, typ, code uint8, rest uint32, data []byte) []byte {
	m := icmpMsg(typ, code, rest, data)
	binary.BigEndian.PutUint16(m[2:], refChecksum(pseudoV6(src, dst, protoICMPv6, len(m)), m))
	return m
}

// RFC 7915 section 5.1.1: only an upper-layer header may follow the
// Fragment header.
func TestExtensionHeaderAfterFragment(t *testing.T) {
	tr, _ := mapped(t, nil)
	frag := []byte{protoDstOpts, 0, 0, 1, 0, 0, 0, 7} // offset 0, more fragments
	opts := []byte{protoUDP, 0, 1, 4, 0, 0, 0, 0}     // PadN
	payload := append(append(frag, opts...), udpSeg(4000, 53, []byte("x"))...)
	if out := run(tr, build6(client6, remote6, protoFragment, 64, payload)); len(out) != 0 {
		t.Fatalf("translated a fragment with an extension header after the Fragment header: %d packets", len(out))
	}
}

// RFC 6052 section 2.2: the "u" octet must be zero, and translators ignore
// the suffix.
func TestExtractUOctetAndSuffix(t *testing.T) {
	v4 := netip.MustParseAddr("192.0.2.33")
	for _, ps := range []string{"2001:db8::/32", "2001:db8:100::/40", "2001:db8:122::/48", "2001:db8:122:300::/56", "2001:db8:122:344::/64", "64:ff9b::/96"} {
		p := netip.MustParsePrefix(ps)
		a := Embed(p, v4)
		if got, ok := Extract(p, a); !ok || got != v4 {
			t.Fatalf("%s: Extract(%s) = %s %v", ps, a, got, ok)
		}
		if p.Bits() == 96 {
			continue // no u-octet or suffix outside the prefix
		}
		b := a.As16()
		b[8] = 0xff
		if _, ok := Extract(p, netip.AddrFrom16(b)); ok {
			t.Errorf("%s: accepted a non-zero u-octet", ps)
		}
		b = a.As16()
		b[15] |= 1
		if got, ok := Extract(p, netip.AddrFrom16(b)); !ok || got != v4 {
			t.Errorf("%s: Extract(%s) with a non-zero suffix = %s %v, want %s", ps, netip.AddrFrom16(b), got, ok, v4)
		}
	}
	if err := ValidatePrefix(netip.MustParsePrefix("2001:db8:0:0:ff00::/96")); err == nil {
		t.Error("a /96 prefix with a non-zero u-octet was accepted")
	}
	// Under a /64 prefix, where the address has a suffix: a packet to an
	// address with a non-zero suffix is translated, one with a non-zero
	// u-octet is not.
	p64 := netip.MustParsePrefix("2001:db8:64::/64")
	tr64, _ := mapped(t, func(c *Config) {
		c.Prefix = p64
		c.Addr6 = Embed(c.Prefix, c.Addr4)
	})
	dst := Embed(p64, remote4).As16()
	dst[15] = 9
	out := run(tr64, fill6(build6(client6, netip.AddrFrom16(dst), protoUDP, 64, udpSeg(4000, 53, []byte("x")))))
	if len(out) != 1 || netip.AddrFrom4([4]byte(out[0][16:20])) != remote4 {
		t.Fatalf("packet to %s: %d packets, want one to %s", netip.AddrFrom16(dst), len(out), remote4)
	}
	dst = Embed(p64, remote4).As16()
	dst[8] = 1
	if out := run(tr64, fill6(build6(client6, netip.AddrFrom16(dst), protoUDP, 64, udpSeg(4000, 53, []byte("x"))))); len(out) != 0 {
		t.Fatal("translated a packet to an address with a non-zero u-octet")
	}
}

// An ICMPv6 error with a Routing header that is not finished is dropped,
// without an error about it.
func TestSegmentsLeftOnICMPv6Error(t *testing.T) {
	tr, _ := mapped(t, nil)
	inner := fill6(build6(remote6, client6, protoUDP, 50, udpSeg(53, 4444, []byte("reply"))))
	icmp := icmp6(client6, remote6, 1, 4, 0, inner)
	rh := []byte{protoICMPv6, 0, 4, 1, 0, 0, 0, 0} // type 4, segments left 1
	pkt := build6(client6, remote6, protoRouting, 64, append(rh, icmp...))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatalf("an ICMPv6 error with segments left was answered or translated: %d packets", len(out))
	}
}

// RFC 7915: an ICMP error about an ICMP error is not translated.
func TestNestedICMPErrors(t *testing.T) {
	tr, pool := mapped(t, nil)
	// IPv6 -> IPv4: the client reports an error about an ICMPv6 error.
	innerErr := fill6(build6(remote6, client6, protoICMPv6, 50, icmpMsg(1, 0, 0, make([]byte, 40))))
	pkt := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(1, 4, 0, innerErr)))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatalf("an ICMPv6 error about an ICMPv6 error was translated (%d packets)", len(out))
	}
	// IPv4 -> IPv6: the remote reports an error about an ICMPv4 error.
	inner4 := fill4(build4(pool, remote4, protoICMP, 50, 1, 0, icmpMsg(3, 3, 0, make([]byte, 28))))
	pkt4 := fill4(build4(remote4, pool, protoICMP, 50, 2, 0, icmpMsg(3, 3, 0, inner4)))
	if out := run(tr, pkt4); len(out) != 0 {
		t.Fatalf("an ICMPv4 error about an ICMPv4 error was translated (%d packets)", len(out))
	}
	// An error about an echo request is still translated.
	echo := fill4(build4(pool, remote4, protoICMP, 50, 1, 0, icmpMsg(8, 0, 0x01020304, []byte("ping"))))
	if out := run(tr, fill4(build4(remote4, pool, protoICMP, 50, 3, 0, icmpMsg(3, 1, 0, echo)))); len(out) != 1 {
		t.Fatalf("an ICMPv4 error about an echo request: %d packets, want 1", len(out))
	}
}

// An IPv4 fragment that would end beyond 64 KiB cannot be expressed as an
// IPv6 fragment offset.
func TestFragmentBeyond64K(t *testing.T) {
	tr, pool := mapped(t, nil)
	pkt := build4(remote4, pool, protoUDP, 50, 9, 64800/8, make([]byte, 1400))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatalf("translated a fragment ending at %d bytes", 64800+1400)
	}
	// The last fragment that fits is translated.
	pkt = build4(remote4, pool, protoUDP, 50, 9, 64000/8, make([]byte, 1400))
	if out := run(tr, pkt); len(out) == 0 {
		t.Fatal("a fragment ending within 64 KiB was dropped")
	}
}

func TestProtocolsWithoutMeaning(t *testing.T) {
	tr, pool := mapped(t, nil)
	for _, proto := range []uint8{0, 2, 43, 44, 58, 60, 135} {
		if out := run(tr, build4(remote4, pool, proto, 50, 1, 0, make([]byte, 16))); len(out) != 0 {
			t.Errorf("IPv4 protocol %d was translated", proto)
		}
	}
	if out := run(tr, build4(remote4, pool, 47, 50, 1, 0, make([]byte, 16))); len(out) != 1 || out[0][6] != 47 {
		t.Error("GRE (47) was not passed through")
	}
	if out := run(tr, build6(client6, remote6, protoICMP, 64, icmpMsg(8, 0, 0, nil))); len(out) != 0 {
		t.Error("ICMPv4 inside IPv6 was translated")
	}
}

// Without a UDP checksum in IPv4, the IPv6 one covers the UDP length only.
func TestZeroChecksumWithTrailingBytes(t *testing.T) {
	tr, pool := mapped(t, nil)
	udp := udpSeg(53, 40000, []byte("answer"))
	payload := append(append([]byte(nil), udp...), 0xde, 0xad, 0xbe, 0xef)
	out := one(t, run(tr, build4(remote4, pool, protoUDP, 50, 1, 0, payload)))
	l4 := out[40:]
	ulen := len(udp)
	if refChecksum(pseudoV6(remote6, client6, protoUDP, ulen), l4[:ulen]) != 0 {
		t.Fatal("the synthesized UDP checksum does not verify over the UDP length")
	}
	bad := build4(remote4, pool, protoUDP, 50, 1, 0, udpSeg(53, 40000, nil))
	binary.BigEndian.PutUint16(bad[24:], 200) // UDP length beyond the packet
	binary.BigEndian.PutUint16(bad[10:], 0)
	binary.BigEndian.PutUint16(bad[10:], refChecksum(bad[:20]))
	if out := run(tr, bad); len(out) != 0 {
		t.Fatal("translated a UDP datagram whose length exceeds the packet")
	}
}
