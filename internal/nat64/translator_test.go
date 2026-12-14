// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package nat64

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"net/netip"
	"testing"
)

// ---------------------------------------------------------------------
// Test helpers. Checksums are verified with refChecksum, an implementation
// independent of the one in checksum.go.
// ---------------------------------------------------------------------

type testMapper struct {
	m6   map[netip.Addr]netip.Addr
	m4   map[netip.Addr]netip.Addr
	next netip.Addr
	full bool
}

func newTestMapper() *testMapper {
	return &testMapper{
		m6:   map[netip.Addr]netip.Addr{},
		m4:   map[netip.Addr]netip.Addr{},
		next: netip.MustParseAddr("198.18.0.2"),
	}
}

func (m *testMapper) Map6(a netip.Addr, create bool) (netip.Addr, error) {
	if v, ok := m.m6[a]; ok {
		return v, nil
	}
	if !create {
		return netip.Addr{}, ErrNoMapping
	}
	if m.full {
		return netip.Addr{}, ErrPoolExhausted
	}
	v := m.next
	m.next = m.next.Next()
	m.m6[a], m.m4[v] = v, a
	return v, nil
}

func (m *testMapper) Map4(a netip.Addr) (netip.Addr, bool) {
	v, ok := m.m4[a]
	return v, ok
}

var (
	client6 = netip.MustParseAddr("2001:db8:1::10")
	remote4 = netip.MustParseAddr("203.0.113.7")
	remote6 = netip.MustParseAddr("64:ff9b::203.0.113.7")
	trAddr4 = netip.MustParseAddr("198.18.0.1")
	trAddr6 = netip.MustParseAddr("64:ff9b::198.18.0.1")
)

func newTestTranslator(t *testing.T, mod func(*Config)) (*Translator, *testMapper) {
	t.Helper()
	cfg := Config{
		Prefix: WellKnownPrefix,
		Pool4:  netip.MustParsePrefix("198.18.0.0/16"),
		Addr4:  trAddr4,
		Addr6:  trAddr6,
	}
	if mod != nil {
		mod(&cfg)
	}
	m := newTestMapper()
	tr, err := New(cfg, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	return tr, m
}

// run translates pkt and returns copies of all emitted packets.
func run(tr *Translator, pkt []byte) [][]byte {
	var out [][]byte
	in := append([]byte(nil), pkt...)
	tr.Translate(in, func(b []byte) { out = append(out, append([]byte(nil), b...)) })
	return out
}

func refChecksum(chunks ...[]byte) uint16 {
	var buf []byte
	for _, c := range chunks {
		buf = append(buf, c...)
	}
	if len(buf)%2 == 1 {
		buf = append(buf, 0)
	}
	var s uint32
	for i := 0; i < len(buf); i += 2 {
		s += uint32(buf[i])<<8 | uint32(buf[i+1])
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

func pseudoV4(src, dst netip.Addr, proto uint8, length int) []byte {
	b := make([]byte, 12)
	s, d := src.As4(), dst.As4()
	copy(b[0:], s[:])
	copy(b[4:], d[:])
	b[9] = proto
	binary.BigEndian.PutUint16(b[10:], uint16(length))
	return b
}

func pseudoV6(src, dst netip.Addr, proto uint8, length int) []byte {
	b := make([]byte, 40)
	s, d := src.As16(), dst.As16()
	copy(b[0:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint32(b[32:], uint32(length))
	b[39] = proto
	return b
}

func build6(src, dst netip.Addr, nh, hop uint8, payload []byte) []byte {
	p := make([]byte, 40+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	p[6], p[7] = nh, hop
	s, d := src.As16(), dst.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	copy(p[40:], payload)
	return p
}

func build4(src, dst netip.Addr, proto, ttl uint8, id, ff uint16, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:], id)
	binary.BigEndian.PutUint16(p[6:], ff)
	p[8], p[9] = ttl, proto
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], refChecksum(p[:20]))
	copy(p[20:], payload)
	return p
}

func udpSeg(sport, dport uint16, data []byte) []byte {
	b := make([]byte, 8+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], data)
	return b
}

func tcpSeg(sport, dport uint16, seq uint32, flags uint8, data []byte) []byte {
	b := make([]byte, 20+len(data))
	binary.BigEndian.PutUint16(b[0:], sport)
	binary.BigEndian.PutUint16(b[2:], dport)
	binary.BigEndian.PutUint32(b[4:], seq)
	b[12] = 5 << 4
	b[13] = flags
	binary.BigEndian.PutUint16(b[14:], 65535)
	copy(b[20:], data)
	return b
}

func icmpMsg(typ, code uint8, rest uint32, data []byte) []byte {
	b := make([]byte, 8+len(data))
	b[0], b[1] = typ, code
	binary.BigEndian.PutUint32(b[4:], rest)
	copy(b[8:], data)
	return b
}

// csumOffset returns the offset of the checksum field in an upper-layer
// header.
func csumOffset(proto uint8) int {
	switch proto {
	case protoTCP:
		return 16
	case protoUDP:
		return 6
	}
	return 2 // ICMP, ICMPv6
}

// fill6 computes the upper-layer checksum of an IPv6 packet without
// extension headers.
func fill6(p []byte) []byte {
	src := netip.AddrFrom16([16]byte(p[8:24]))
	dst := netip.AddrFrom16([16]byte(p[24:40]))
	l4 := p[40:]
	o := csumOffset(p[6])
	l4[o], l4[o+1] = 0, 0
	binary.BigEndian.PutUint16(l4[o:], refChecksum(pseudoV6(src, dst, p[6], len(l4)), l4))
	return p
}

// fill4 computes the upper-layer checksum of an IPv4 packet.
func fill4(p []byte) []byte {
	src := netip.AddrFrom4([4]byte(p[12:16]))
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	l4 := p[20:]
	o := csumOffset(p[9])
	l4[o], l4[o+1] = 0, 0
	if p[9] == protoICMP {
		binary.BigEndian.PutUint16(l4[o:], refChecksum(l4))
	} else {
		binary.BigEndian.PutUint16(l4[o:], refChecksum(pseudoV4(src, dst, p[9], len(l4)), l4))
	}
	return p
}

func check4(t *testing.T, p []byte) {
	t.Helper()
	if len(p) < 20 || p[0] != 0x45 {
		t.Fatalf("not an IPv4 packet without options: % x", p[:min(len(p), 20)])
	}
	if int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		t.Fatalf("total length %d != packet length %d", binary.BigEndian.Uint16(p[2:]), len(p))
	}
	if refChecksum(p[:20]) != 0 {
		t.Fatalf("bad IPv4 header checksum")
	}
}

func check6(t *testing.T, p []byte) {
	t.Helper()
	if len(p) < 40 || p[0]>>4 != 6 {
		t.Fatalf("not an IPv6 packet")
	}
	if int(binary.BigEndian.Uint16(p[4:]))+40 != len(p) {
		t.Fatalf("payload length %d != %d", binary.BigEndian.Uint16(p[4:]), len(p)-40)
	}
}

// valid4 verifies the upper-layer checksum of an unfragmented IPv4 packet.
func valid4(t *testing.T, p []byte) {
	t.Helper()
	check4(t, p)
	src := netip.AddrFrom4([4]byte(p[12:16]))
	dst := netip.AddrFrom4([4]byte(p[16:20]))
	l4 := p[20:]
	var c uint16
	if p[9] == protoICMP {
		c = refChecksum(l4)
	} else {
		c = refChecksum(pseudoV4(src, dst, p[9], len(l4)), l4)
	}
	if c != 0 {
		t.Fatalf("bad upper-layer checksum in IPv4 packet (proto %d)", p[9])
	}
}

// valid6 verifies the upper-layer checksum of an IPv6 packet without
// extension headers.
func valid6(t *testing.T, p []byte) {
	t.Helper()
	check6(t, p)
	src := netip.AddrFrom16([16]byte(p[8:24]))
	dst := netip.AddrFrom16([16]byte(p[24:40]))
	l4 := p[40:]
	if c := refChecksum(pseudoV6(src, dst, p[6], len(l4)), l4); c != 0 {
		t.Fatalf("bad upper-layer checksum in IPv6 packet (next header %d)", p[6])
	}
}

func addr4(p []byte, off int) netip.Addr { return netip.AddrFrom4([4]byte(p[off : off+4])) }
func addr6(p []byte, off int) netip.Addr { return netip.AddrFrom16([16]byte(p[off : off+16])) }
func one(t *testing.T, out [][]byte) []byte {
	t.Helper()
	if len(out) != 1 {
		t.Fatalf("got %d packets, want 1", len(out))
	}
	return out[0]
}

// ---------------------------------------------------------------------
// Address mapping
// ---------------------------------------------------------------------

func TestEmbedExtractRFC6052(t *testing.T) {
	// RFC 6052 section 2.4 examples for 192.0.2.33.
	v4 := netip.MustParseAddr("192.0.2.33")
	cases := []struct{ prefix, want string }{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::192.0.2.33"},
		{"64:ff9b::/96", "64:ff9b::192.0.2.33"},
	}
	for _, c := range cases {
		p := netip.MustParsePrefix(c.prefix)
		if err := ValidatePrefix(p); err != nil {
			t.Fatalf("%s: %v", c.prefix, err)
		}
		got := Embed(p, v4)
		if got != netip.MustParseAddr(c.want) {
			t.Errorf("Embed(%s) = %s, want %s", c.prefix, got, c.want)
		}
		back, ok := Extract(p, got)
		if !ok || back != v4 {
			t.Errorf("Extract(%s, %s) = %s %v", c.prefix, got, back, ok)
		}
	}
	if _, ok := Extract(WellKnownPrefix, netip.MustParseAddr("2001:db8::1")); ok {
		t.Error("Extract accepted an address outside the prefix")
	}
}

func TestValidatePrefix(t *testing.T) {
	for _, s := range []string{"64:ff9b::/95", "64:ff9b::1/96", "10.0.0.0/8", "2001:db8:0:0:100::/64"} {
		if err := ValidatePrefix(netip.MustParsePrefix(s)); err == nil {
			t.Errorf("ValidatePrefix(%s) succeeded", s)
		}
	}
}

// ---------------------------------------------------------------------
// IPv6 -> IPv4
// ---------------------------------------------------------------------

func TestTCP6to4(t *testing.T) {
	tr, m := newTestTranslator(t, nil)
	data := bytes.Repeat([]byte("gate64"), 100)
	pkt := fill6(build6(client6, remote6, protoTCP, 64, tcpSeg(40000, 80, 1, 0x02, data)))
	pkt[0] |= 0x0b // traffic class 0xb8 split over bytes 0 and 1
	pkt[1] = 0x80
	out := one(t, run(tr, pkt))
	valid4(t, out)
	src4, _ := m.Map6(client6, false)
	if addr4(out, 12) != src4 || addr4(out, 16) != remote4 {
		t.Fatalf("addresses %s -> %s", addr4(out, 12), addr4(out, 16))
	}
	if out[8] != 63 {
		t.Errorf("TTL %d, want 63", out[8])
	}
	if out[1] != 0xb8 {
		t.Errorf("TOS %#x, want 0xb8", out[1])
	}
	if out[9] != protoTCP {
		t.Errorf("protocol %d", out[9])
	}
	if ff := binary.BigEndian.Uint16(out[6:]); ff != 0 {
		t.Errorf("flags/offset %#x, want DF=0 for a %d-byte packet", ff, len(out))
	}
	if !bytes.Equal(out[40:], data) {
		t.Error("payload changed")
	}
}

func TestDFOnLargePackets(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoTCP, 64, tcpSeg(40000, 80, 1, 0x10, make([]byte, 1400))))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if ff := binary.BigEndian.Uint16(out[6:]); ff != 0x4000 {
		t.Errorf("flags/offset %#x, want DF", ff)
	}
}

func TestUDP6to4(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoUDP, 64, udpSeg(5353, 53, []byte("hello"))))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if out[9] != protoUDP || !bytes.Equal(out[28:], []byte("hello")) {
		t.Fatal("bad UDP translation")
	}
}

func TestEcho6to4(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(128, 0, 0x12340001, []byte("ping"))))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if out[9] != protoICMP || out[20] != 8 || out[21] != 0 {
		t.Fatalf("got proto %d type %d code %d", out[9], out[20], out[21])
	}
	if binary.BigEndian.Uint32(out[24:]) != 0x12340001 {
		t.Error("identifier/sequence changed")
	}
}

func TestEcho6to4BadChecksum(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(128, 0, 1, []byte("ping"))))
	pkt[len(pkt)-1] ^= 0xff
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatal("translated a packet with a bad checksum")
	}
	if tr.Stats().Dropped(DropChecksum) != 1 {
		t.Error("checksum drop not counted")
	}
}

func TestNeighborDiscoveryNotTranslated(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoICMPv6, 255, icmpMsg(135, 0, 0, make([]byte, 16))))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatal("translated a neighbor solicitation")
	}
}

func TestHopLimitExceeded(t *testing.T) {
	tr, m := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoUDP, 1, udpSeg(1, 2, []byte("x"))))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if addr6(out, 8) != trAddr6 || addr6(out, 24) != client6 {
		t.Fatalf("ICMPv6 error %s -> %s", addr6(out, 8), addr6(out, 24))
	}
	if out[40] != 3 || out[41] != 0 {
		t.Fatalf("type %d code %d, want time exceeded", out[40], out[41])
	}
	if !bytes.Equal(out[48:], pkt) {
		t.Error("error does not quote the original packet")
	}
	if _, err := m.Map6(client6, false); err == nil {
		t.Error("a mapping was allocated for a dropped packet")
	}
}

func TestDestinationPolicy(t *testing.T) {
	tr, _ := newTestTranslator(t, func(c *Config) {
		c.Deny4 = []netip.Prefix{netip.MustParsePrefix("203.0.113.128/25")}
	})
	for _, dst := range []string{
		"127.0.0.1", "169.254.169.254", "224.0.0.1", "255.255.255.255", "0.1.2.3",
		"10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1",
		"198.18.5.5", // inside the pool
		"203.0.113.200",
	} {
		d := netip.MustParseAddr(dst)
		pkt := fill6(build6(client6, Embed(WellKnownPrefix, d), protoUDP, 64, udpSeg(1, 2, []byte("x"))))
		out := run(tr, pkt)
		if len(out) != 1 || out[0][0]>>4 != 6 {
			t.Fatalf("%s: expected an ICMPv6 error, got %d packets", dst, len(out))
		}
		e := out[0]
		valid6(t, e)
		if e[40] != 1 || e[41] != 1 {
			t.Errorf("%s: ICMPv6 type %d code %d, want 1/1", dst, e[40], e[41])
		}
	}
}

func TestAllowPrivate(t *testing.T) {
	tr, _ := newTestTranslator(t, func(c *Config) { c.AllowPrivate = true })
	pkt := fill6(build6(client6, Embed(WellKnownPrefix, netip.MustParseAddr("10.1.2.3")), protoUDP, 64, udpSeg(1, 2, []byte("x"))))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	// Reserved ranges stay blocked.
	pkt = fill6(build6(client6, Embed(WellKnownPrefix, netip.MustParseAddr("127.0.0.1")), protoUDP, 64, udpSeg(1, 2, []byte("x"))))
	if out := one(t, run(tr, pkt)); out[0]>>4 != 6 {
		t.Fatal("loopback destination was translated")
	}
}

func TestPoolExhausted(t *testing.T) {
	tr, m := newTestTranslator(t, nil)
	m.full = true
	pkt := fill6(build6(client6, remote6, protoUDP, 64, udpSeg(1, 2, []byte("x"))))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if out[40] != 1 || out[41] != 3 {
		t.Fatalf("type %d code %d, want address unreachable", out[40], out[41])
	}
}

func TestLoopPrevention(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(remote6, Embed(WellKnownPrefix, netip.MustParseAddr("192.0.2.1")), protoUDP, 64, udpSeg(1, 2, nil)))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatal("translated a packet sourced from the NAT64 prefix")
	}
}

func TestRoutingHeaderSegmentsLeft(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	rh := make([]byte, 24) // type 0 routing header with one address
	rh[0], rh[1], rh[2], rh[3] = protoUDP, 2, 0, 1
	payload := append(rh, udpSeg(1, 2, []byte("x"))...)
	pkt := build6(client6, remote6, protoRouting, 64, payload)
	out := one(t, run(tr, pkt))
	if out[0]>>4 != 6 || out[40] != 4 || out[41] != 0 || binary.BigEndian.Uint32(out[44:]) != 43 {
		t.Fatalf("expected parameter problem with pointer 43")
	}
}

func TestExtensionHeadersSkipped(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	seg := udpSeg(1000, 2000, []byte("through options"))
	// Compute the UDP checksum on the plain packet, then insert a
	// destination options header (it is not covered by the checksum).
	plain := fill6(build6(client6, remote6, protoUDP, 64, seg))
	opts := []byte{protoUDP, 0, 1, 4, 0, 0, 0, 0} // PadN
	pkt := build6(client6, remote6, protoDstOpts, 64, append(opts, plain[40:]...))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if !bytes.Equal(out[28:], []byte("through options")) {
		t.Fatal("payload mismatch")
	}
}

func TestFragments6to4(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	data := make([]byte, 3000)
	rand.New(rand.NewSource(1)).Read(data)
	full := fill6(build6(client6, remote6, protoUDP, 64, udpSeg(4000, 5000, data)))
	dgram := full[40:]
	// Split into IPv6 fragments of 1232 data bytes.
	var frags [][]byte
	const chunk = 1232
	for off := 0; off < len(dgram); off += chunk {
		end := min(off+chunk, len(dgram))
		fh := make([]byte, 8)
		fh[0] = protoUDP
		fo := uint16(off/8) << 3
		if end < len(dgram) {
			fo |= 1
		}
		binary.BigEndian.PutUint16(fh[2:], fo)
		binary.BigEndian.PutUint32(fh[4:], 0xdeadbeef)
		frags = append(frags, build6(client6, remote6, protoFragment, 64, append(fh, dgram[off:end]...)))
	}
	var reassembled []byte
	for i, f := range frags {
		out := one(t, run(tr, f))
		check4(t, out)
		ff := binary.BigEndian.Uint16(out[6:])
		if binary.BigEndian.Uint16(out[4:]) != 0xbeef {
			t.Fatalf("fragment %d: ID %#x, want 0xbeef", i, binary.BigEndian.Uint16(out[4:]))
		}
		if ff&0x4000 != 0 {
			t.Fatalf("fragment %d has DF set", i)
		}
		if int(ff&0x1fff)*8 != len(reassembled) {
			t.Fatalf("fragment %d: offset %d, want %d", i, int(ff&0x1fff)*8, len(reassembled))
		}
		if last := i == len(frags)-1; (ff&0x2000 != 0) == last {
			t.Fatalf("fragment %d: wrong MF flag", i)
		}
		reassembled = append(reassembled, out[20:]...)
	}
	src4 := netip.AddrFrom4([4]byte(run(tr, frags[0])[0][12:16]))
	if c := refChecksum(pseudoV4(src4, remote4, protoUDP, len(reassembled)), reassembled); c != 0 {
		t.Fatal("bad UDP checksum after reassembly")
	}
	if !bytes.Equal(reassembled[8:], data) {
		t.Fatal("reassembled payload mismatch")
	}
}

func TestFragmentedICMPv6Dropped(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	fh := []byte{protoICMPv6, 0, 0, 1, 0, 0, 0, 1} // offset 0, M=1
	pkt := build6(client6, remote6, protoFragment, 64, append(fh, icmpMsg(128, 0, 0, make([]byte, 64))...))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatal("translated a fragmented ICMPv6 message")
	}
	if tr.Stats().Dropped(DropFragment) != 1 {
		t.Error("fragment drop not counted")
	}
}

func TestLocalEcho6(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, trAddr6, protoICMPv6, 64, icmpMsg(128, 0, 7, []byte("hi"))))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if out[40] != 129 || addr6(out, 8) != trAddr6 || addr6(out, 24) != client6 {
		t.Fatal("bad echo reply")
	}
}

func TestMalformed(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill6(build6(client6, remote6, protoUDP, 64, udpSeg(1, 2, []byte("abc"))))
	for _, p := range [][]byte{pkt[:30], pkt[:len(pkt)-2], {0x50}, {}} {
		if out := run(tr, p); len(out) != 0 {
			t.Fatalf("translated a malformed packet of %d bytes", len(p))
		}
	}
}

// ---------------------------------------------------------------------
// IPv4 -> IPv6
// ---------------------------------------------------------------------

// mapped returns a translator with client6 already mapped, and its pool
// address.
func mapped(t *testing.T, mod func(*Config)) (*Translator, netip.Addr) {
	tr, m := newTestTranslator(t, mod)
	a, err := m.Map6(client6, true)
	if err != nil {
		t.Fatal(err)
	}
	return tr, a
}

func TestTCP4to6(t *testing.T) {
	tr, pool := mapped(t, nil)
	data := []byte("HTTP/1.1 200 OK\r\n\r\n")
	pkt := fill4(build4(remote4, pool, protoTCP, 50, 1234, 0x4000, tcpSeg(80, 40000, 9, 0x18, data)))
	pkt[1] = 0x28
	binary.BigEndian.PutUint16(pkt[10:], 0)
	binary.BigEndian.PutUint16(pkt[10:], refChecksum(pkt[:20]))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if addr6(out, 8) != remote6 || addr6(out, 24) != client6 {
		t.Fatalf("addresses %s -> %s", addr6(out, 8), addr6(out, 24))
	}
	if out[7] != 49 || out[6] != protoTCP {
		t.Errorf("hop limit %d next header %d", out[7], out[6])
	}
	if tc := out[0]<<4 | out[1]>>4; tc != 0x28 {
		t.Errorf("traffic class %#x, want 0x28", tc)
	}
}

func TestUDPZeroChecksum4to6(t *testing.T) {
	tr, pool := mapped(t, nil)
	pkt := build4(remote4, pool, protoUDP, 64, 1, 0, udpSeg(53, 5353, []byte("answer")))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if binary.BigEndian.Uint16(out[46:]) == 0 {
		t.Fatal("UDP checksum left at zero")
	}
}

func TestUDPZeroChecksumFragmentDropped(t *testing.T) {
	tr, pool := mapped(t, nil)
	pkt := build4(remote4, pool, protoUDP, 64, 1, 0x2000, udpSeg(53, 5353, make([]byte, 64)))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatal("translated a zero-checksum UDP fragment")
	}
}

func TestEcho4to6(t *testing.T) {
	tr, pool := mapped(t, nil)
	pkt := fill4(build4(remote4, pool, protoICMP, 64, 1, 0, icmpMsg(0, 0, 0x00010002, []byte("pong"))))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if out[6] != protoICMPv6 || out[40] != 129 {
		t.Fatalf("next header %d type %d", out[6], out[40])
	}
}

func TestNoMapping4(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill4(build4(remote4, netip.MustParseAddr("198.18.9.9"), protoUDP, 64, 1, 0, udpSeg(1, 2, []byte("x"))))
	if out := run(tr, pkt); len(out) != 0 {
		t.Fatal("translated a packet for an unmapped pool address")
	}
	if tr.Stats().Dropped(DropNoMapping) != 1 {
		t.Error("no-mapping drop not counted")
	}
}

func TestTTLExceeded4(t *testing.T) {
	tr, pool := mapped(t, nil)
	pkt := fill4(build4(remote4, pool, protoUDP, 1, 1, 0, udpSeg(1, 2, []byte("x"))))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if addr4(out, 12) != trAddr4 || addr4(out, 16) != remote4 || out[20] != 11 {
		t.Fatal("bad time exceeded message")
	}
}

func TestSourceRoute4(t *testing.T) {
	tr, pool := mapped(t, nil)
	pl := udpSeg(1, 2, []byte("x"))
	p := make([]byte, 28+len(pl))
	p[0] = 0x47 // IHL 7
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, protoUDP
	s, d := remote4.As4(), pool.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	copy(p[20:], []byte{131, 7, 4, 192, 0, 2, 1, 0}) // LSRR, unexpired
	copy(p[28:], pl)
	binary.BigEndian.PutUint16(p[10:], refChecksum(p[:28]))
	out := one(t, run(tr, p))
	if out[0]>>4 != 4 || out[20] != 3 || out[21] != 5 {
		t.Fatal("expected source route failed")
	}
}

func TestLocalEcho4(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	pkt := fill4(build4(netip.MustParseAddr("192.0.2.1"), trAddr4, protoICMP, 64, 1, 0, icmpMsg(8, 0, 1, []byte("hi"))))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if out[20] != 0 || addr4(out, 12) != trAddr4 {
		t.Fatal("bad echo reply")
	}
}

func TestFragmentDF0(t *testing.T) {
	tr, pool := mapped(t, nil)
	data := make([]byte, 2972)
	rand.New(rand.NewSource(2)).Read(data)
	pkt := fill4(build4(remote4, pool, protoUDP, 64, 0x4242, 0, udpSeg(9, 10, data)))
	out := run(tr, pkt)
	if len(out) != 3 {
		t.Fatalf("got %d fragments, want 3", len(out))
	}
	var dgram []byte
	for i, f := range out {
		check6(t, f)
		if len(f) > 1280 {
			t.Fatalf("fragment %d is %d bytes", i, len(f))
		}
		if f[6] != protoFragment || f[40] != protoUDP {
			t.Fatalf("fragment %d: bad headers", i)
		}
		fo := binary.BigEndian.Uint16(f[42:])
		if int(fo>>3)*8 != len(dgram) || (fo&1 == 1) == (i == len(out)-1) {
			t.Fatalf("fragment %d: offset/M %#x", i, fo)
		}
		if binary.BigEndian.Uint32(f[44:]) != 0x4242 {
			t.Fatalf("fragment %d: identification %#x", i, binary.BigEndian.Uint32(f[44:]))
		}
		dgram = append(dgram, f[48:]...)
	}
	if c := refChecksum(pseudoV6(remote6, client6, protoUDP, len(dgram)), dgram); c != 0 {
		t.Fatal("bad UDP checksum after reassembly")
	}
	if !bytes.Equal(dgram[8:], data) {
		t.Fatal("payload mismatch")
	}
}

func TestDF1NotFragmented(t *testing.T) {
	tr, pool := mapped(t, nil)
	pkt := fill4(build4(remote4, pool, protoTCP, 64, 1, 0x4000, tcpSeg(80, 4000, 1, 0x10, make([]byte, 1440))))
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if len(out) != 1500 {
		t.Fatalf("length %d, want 1500", len(out))
	}
}

func TestIPv4FragmentTranslated(t *testing.T) {
	tr, pool := mapped(t, nil)
	// A non-first fragment (offset 1480, MF=0) carrying 520 bytes.
	pkt := build4(remote4, pool, protoUDP, 64, 0x77, 185, make([]byte, 520))
	out := one(t, run(tr, pkt))
	check6(t, out)
	fo := binary.BigEndian.Uint16(out[42:])
	if out[6] != protoFragment || fo>>3 != 185 || fo&1 != 0 || binary.BigEndian.Uint32(out[44:]) != 0x77 {
		t.Fatalf("bad fragment header: offset %d M %d", fo>>3, fo&1)
	}
}

// ---------------------------------------------------------------------
// ICMP errors
// ---------------------------------------------------------------------

func TestPortUnreachable4to6(t *testing.T) {
	tr, pool := mapped(t, nil)
	// What the client sent after translation and NAT44 reversal.
	orig := fill4(build4(pool, remote4, protoUDP, 63, 99, 0, udpSeg(33333, 9, []byte("probe"))))
	icmp := icmpMsg(3, 3, 0, orig)
	binary.BigEndian.PutUint16(icmp[2:], refChecksum(icmp))
	pkt := build4(remote4, pool, protoICMP, 64, 5, 0, icmp)
	out := one(t, run(tr, pkt))
	valid6(t, out)
	if out[40] != 1 || out[41] != 4 {
		t.Fatalf("type %d code %d, want 1/4", out[40], out[41])
	}
	if addr6(out, 8) != remote6 || addr6(out, 24) != client6 {
		t.Fatal("bad outer addresses")
	}
	inner := out[48:]
	check6(t, inner)
	if addr6(inner, 8) != client6 || addr6(inner, 24) != remote6 || inner[6] != protoUDP || inner[7] != 63 {
		t.Fatal("bad inner header")
	}
	valid6(t, inner) // the quoted datagram is complete, so its checksum must be valid
}

func TestFragNeeded4to6(t *testing.T) {
	cases := []struct {
		mtu  uint16
		want uint32
	}{
		{1400, 1420},
		{0, 1512},   // plateau below the inner total length of 1500 is 1492
		{576, 1280}, // never below the IPv6 minimum MTU
	}
	for _, c := range cases {
		tr, pool := mapped(t, nil)
		orig := fill4(build4(pool, remote4, protoTCP, 63, 1, 0x4000, tcpSeg(4000, 80, 1, 0x10, make([]byte, 1460))))
		icmp := icmpMsg(3, 4, uint32(c.mtu), orig[:28+8])
		binary.BigEndian.PutUint16(icmp[2:], refChecksum(icmp))
		out := one(t, run(tr, build4(netip.MustParseAddr("192.0.2.254"), pool, protoICMP, 64, 1, 0, icmp)))
		valid6(t, out)
		if out[40] != 2 || out[41] != 0 {
			t.Fatalf("type %d code %d, want packet too big", out[40], out[41])
		}
		if got := binary.BigEndian.Uint32(out[44:]); got != c.want {
			t.Errorf("MTU %d -> %d, want %d", c.mtu, got, c.want)
		}
		if binary.BigEndian.Uint16(out[48+4:]) != 1460+20 {
			t.Errorf("inner payload length %d", binary.BigEndian.Uint16(out[48+4:]))
		}
	}
}

func TestParameterProblem4to6(t *testing.T) {
	tr, pool := mapped(t, nil)
	orig := fill4(build4(pool, remote4, protoUDP, 63, 1, 0, udpSeg(1, 2, nil)))
	icmp := icmpMsg(12, 0, 9<<24, orig) // pointer 9 = protocol
	binary.BigEndian.PutUint16(icmp[2:], refChecksum(icmp))
	out := one(t, run(tr, build4(remote4, pool, protoICMP, 64, 1, 0, icmp)))
	valid6(t, out)
	if out[40] != 4 || out[41] != 0 || binary.BigEndian.Uint32(out[44:]) != 6 {
		t.Fatalf("got type %d code %d pointer %d", out[40], out[41], binary.BigEndian.Uint32(out[44:]))
	}
}

func TestICMP4ErrorForUnknownClientDropped(t *testing.T) {
	tr, pool := mapped(t, nil)
	other := netip.MustParseAddr("198.18.7.7") // not mapped
	orig := fill4(build4(other, remote4, protoUDP, 63, 1, 0, udpSeg(1, 2, nil)))
	icmp := icmpMsg(3, 3, 0, orig)
	binary.BigEndian.PutUint16(icmp[2:], refChecksum(icmp))
	if out := run(tr, build4(remote4, pool, protoICMP, 64, 1, 0, icmp)); len(out) != 0 {
		t.Fatal("translated an error about an unknown inner source")
	}
}

func TestPacketTooBig6to4(t *testing.T) {
	tr, pool := mapped(t, nil)
	// The packet in error was sent by the IPv4 host to the client.
	orig := fill6(build6(remote6, client6, protoTCP, 50, tcpSeg(80, 4000, 1, 0x10, make([]byte, 1440))))
	router := netip.MustParseAddr("2001:db8:1::1") // no mapping
	icmp := icmpMsg(2, 0, 1400, orig[:1232])
	pkt := fill6(build6(router, remote6, protoICMPv6, 64, icmp))
	out := one(t, run(tr, pkt))
	valid4(t, out)
	if len(out) > 576 {
		t.Fatalf("ICMPv4 error is %d bytes", len(out))
	}
	if addr4(out, 12) != trAddr4 || addr4(out, 16) != remote4 {
		t.Fatalf("outer %s -> %s", addr4(out, 12), addr4(out, 16))
	}
	if out[20] != 3 || out[21] != 4 || binary.BigEndian.Uint16(out[26:]) != 1380 {
		t.Fatalf("type %d code %d mtu %d", out[20], out[21], binary.BigEndian.Uint16(out[26:]))
	}
	inner := out[28:]
	if addr4(inner, 12) != remote4 || addr4(inner, 16) != pool || inner[9] != protoTCP {
		t.Fatal("bad inner header")
	}
	if refChecksum(inner[:20]) != 0 || binary.BigEndian.Uint16(inner[2:]) != 1460+20 {
		t.Fatal("bad inner IPv4 header")
	}
}

func TestPortUnreachable6to4(t *testing.T) {
	tr, pool := mapped(t, nil)
	orig := fill6(build6(remote6, client6, protoUDP, 50, udpSeg(53, 4444, []byte("late reply"))))
	icmp := icmpMsg(1, 4, 0, orig)
	out := one(t, run(tr, fill6(build6(client6, remote6, protoICMPv6, 64, icmp))))
	valid4(t, out)
	if addr4(out, 12) != pool || out[20] != 3 || out[21] != 3 {
		t.Fatal("bad port unreachable translation")
	}
	inner := out[28:]
	valid4(t, inner) // complete quoted datagram: checksum must verify
}

// A client can only report port unreachable about traffic addressed to
// itself. Errors that routers send, such as Packet Too Big, are accepted
// from any address, with the MTU raised to the IPv6 minimum.
func TestErrorsAboutOtherClients(t *testing.T) {
	tr, m := newTestTranslator(t, nil)
	other := netip.MustParseAddr("2001:db8:1::99")
	for _, a := range []netip.Addr{client6, other} {
		if _, err := m.Map6(a, true); err != nil {
			t.Fatal(err)
		}
	}
	orig := fill6(build6(remote6, other, protoUDP, 50, udpSeg(53, 4444, []byte("reply"))))
	forged := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(1, 4, 0, orig)))
	if out := run(tr, forged); len(out) != 0 {
		t.Fatalf("a port unreachable about another client's traffic was translated (%d packets)", len(out))
	}
	if n := tr.stats.Dropped(DropSpoofed); n != 1 {
		t.Fatalf("spoofed_error counter %d, want 1", n)
	}
	proto := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(4, 1, 6, orig)))
	if out := run(tr, proto); len(out) != 0 {
		t.Fatal("a protocol unreachable about another client's traffic was translated")
	}

	// client6 may be a router in front of other: Packet Too Big passes.
	for _, c := range []struct{ mtu, want uint32 }{{1400, 1380}, {1280, 1260}, {600, 1260}, {0, 1260}} {
		ptb := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(2, 0, c.mtu, orig)))
		out := one(t, run(tr, ptb))
		valid4(t, out)
		if got := binary.BigEndian.Uint16(out[26:]); uint32(got) != c.want {
			t.Errorf("Packet Too Big with MTU %d became MTU %d, want %d", c.mtu, got, c.want)
		}
	}
}

// Packets that are dropped as malformed must not take a pool address.
func TestShortSegmentsGetNoMapping(t *testing.T) {
	tr, m := newTestTranslator(t, nil)
	for _, pkt := range [][]byte{
		build6(client6, remote6, protoTCP, 64, make([]byte, 19)),
		build6(client6, remote6, protoUDP, 64, make([]byte, 7)),
	} {
		if out := run(tr, pkt); len(out) != 0 {
			t.Fatal("a truncated segment was translated")
		}
	}
	if _, err := m.Map6(client6, false); err == nil {
		t.Fatal("a truncated segment allocated a pool address")
	}
	if n := tr.stats.Dropped(DropMalformed); n != 2 {
		t.Fatalf("malformed counter %d, want 2", n)
	}
}

func TestTimeExceeded6to4Pointer(t *testing.T) {
	tr, _ := mapped(t, nil)
	orig := fill6(build6(remote6, client6, protoUDP, 50, udpSeg(53, 4444, nil)))
	icmp := icmpMsg(4, 0, 7, orig) // pointer at hop limit
	out := one(t, run(tr, fill6(build6(client6, remote6, protoICMPv6, 64, icmp))))
	valid4(t, out)
	if out[20] != 12 || out[24] != 8 {
		t.Fatalf("type %d pointer %d, want 12/8", out[20], out[24])
	}
}

func TestEchoRoundTrip(t *testing.T) {
	tr, m := newTestTranslator(t, nil)
	req := fill6(build6(client6, remote6, protoICMPv6, 64, icmpMsg(128, 0, 0xabcd0001, []byte("roundtrip"))))
	v4 := one(t, run(tr, req))
	valid4(t, v4)
	// The remote host answers.
	pool, _ := m.Map6(client6, false)
	rep := fill4(build4(remote4, pool, protoICMP, 60, 1, 0, icmpMsg(0, 0, 0xabcd0001, []byte("roundtrip"))))
	v6 := one(t, run(tr, rep))
	valid6(t, v6)
	if v6[40] != 129 || !bytes.Equal(v6[48:], []byte("roundtrip")) {
		t.Fatal("bad echo reply")
	}
}

func TestICMPRateLimit(t *testing.T) {
	tr, _ := newTestTranslator(t, func(c *Config) { c.ICMPRate = 5 })
	pkt := fill6(build6(client6, remote6, protoUDP, 1, udpSeg(1, 2, nil)))
	n := 0
	for range 20 {
		n += len(run(tr, pkt))
	}
	if n != 5 {
		t.Fatalf("generated %d ICMP errors, want 5", n)
	}
}

func TestChecksumAdjust(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	for range 1000 {
		data := make([]byte, 2+r.Intn(64)*2)
		r.Read(data)
		old := refChecksum(data)
		i := r.Intn(len(data)/2) * 2
		before := uint64(binary.BigEndian.Uint16(data[i:]))
		r.Read(data[i : i+2])
		after := uint64(binary.BigEndian.Uint16(data[i:]))
		if got, want := adjust(old, before, after), refChecksum(data); got != want && !(got == 0xffff && want == 0) && !(got == 0 && want == 0xffff) {
			t.Fatalf("adjust = %#x, want %#x", got, want)
		}
	}
}

func TestKernelMulticastIgnored(t *testing.T) {
	tr, _ := newTestTranslator(t, nil)
	// MLDv2 report from the unspecified address, as the kernel sends when
	// the TUN device comes up.
	report := build6(netip.IPv6Unspecified(), netip.MustParseAddr("ff02::16"), protoICMPv6, 1,
		icmpMsg(143, 0, 0, make([]byte, 20)))
	if out := run(tr, report); len(out) != 0 {
		t.Fatalf("multicast packet translated: %x", out)
	}
	for r, n := range tr.stats.Drops() {
		if n != 0 {
			t.Errorf("drop counter %s = %d, want no drops", r, n)
		}
	}
}
