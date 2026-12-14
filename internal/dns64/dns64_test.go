// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package dns64

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

var prefix = netip.MustParsePrefix("64:ff9b::/96")

// ---------------------------------------------------------------------
// independent DNS helpers for the tests
// ---------------------------------------------------------------------

// buildQuery returns a query for name (without compression). With edns > 0
// an OPT record announcing that UDP payload size is added.
func buildQuery(id uint16, name string, qtype uint16, edns int) []byte {
	q := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, byte(qtype>>8), byte(qtype), 0, 1)
	if edns > 0 {
		q[11] = 1
		q = append(q, 0, 0, 41, byte(edns>>8), byte(edns), 0, 0, 0, 0, 0, 0)
	}
	return q
}

type record struct {
	name string
	typ  uint16
	ttl  uint32
	data string // address, or target name for CNAME
}

type message struct {
	id       uint16
	flags    uint16
	rcode    int
	question []byte
	answers  []record
}

func (m message) has(flag uint16) bool { return m.flags&flag != 0 }

const (
	fAA = 0x0400
	fTC = 0x0200
	fRD = 0x0100
	fRA = 0x0080
	fAD = 0x0020
)

func name(m []byte, off int) (string, int) {
	var labels []string
	end := -1
	for hops := 0; hops < 256; hops++ {
		l := int(m[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, ".") + ".", end
		case l&0xc0 == 0xc0:
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(m[off:]) & 0x3fff)
		default:
			labels = append(labels, string(m[off+1:off+1+l]))
			off += 1 + l
		}
	}
	panic("name loop")
}

func parse(t *testing.T, m []byte) message {
	t.Helper()
	if len(m) < 12 {
		t.Fatalf("short message: %x", m)
	}
	var r message
	r.id = binary.BigEndian.Uint16(m)
	r.flags = binary.BigEndian.Uint16(m[2:])
	r.rcode = int(m[3] & 0xf)
	qd := int(binary.BigEndian.Uint16(m[4:]))
	an := int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	for range qd {
		_, end := name(m, off)
		r.question = append(r.question, m[off:end+4]...)
		off = end + 4
	}
	for range an {
		var rec record
		rec.name, off = name(m, off)
		rec.typ = binary.BigEndian.Uint16(m[off:])
		rec.ttl = binary.BigEndian.Uint32(m[off+4:])
		rdl := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		rd := m[off : off+rdl]
		switch rec.typ {
		case 1, 28:
			a, _ := netip.AddrFromSlice(rd)
			rec.data = a.String()
		case 5:
			rec.data, _ = name(m, off)
		}
		off += rdl
		r.answers = append(r.answers, rec)
	}
	return r
}

func answerList(m message) string {
	var parts []string
	for _, a := range m.answers {
		typ := map[uint16]string{1: "A", 5: "CNAME", 28: "AAAA"}[a.typ]
		parts = append(parts, fmt.Sprintf("%s %s %s", a.name, typ, a.data))
	}
	return strings.Join(parts, "; ")
}

// ---------------------------------------------------------------------
// fake upstream resolver
// ---------------------------------------------------------------------

type upstream struct {
	addr string
	mu   sync.Mutex
	udpQ map[string]int
	tcpQ map[string]int
}

func startUpstream(t *testing.T) *upstream {
	t.Helper()
	var pc net.PacketConn
	var ln net.Listener
	for i := 0; ; i++ {
		var err error
		if pc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if ln, err = net.Listen("tcp4", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
		if i == 10 {
			t.Fatal(err)
		}
	}
	u := &upstream{addr: pc.LocalAddr().String(), udpQ: map[string]int{}, tcpQ: map[string]int{}}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, resp := range u.answer(buf[:n], false) {
				pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					resps := u.answer(q, true)
					resp := resps[len(resps)-1]
					c.Write(append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...))
				}
			}()
		}
	}()
	return u
}

func (u *upstream) count(tcp bool, name string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	if tcp {
		return u.tcpQ[name]
	}
	return u.udpQ[name]
}

// answer returns the responses to send for q (more than one only to test
// that stray responses are ignored).
func (u *upstream) answer(q []byte, tcp bool) [][]byte {
	qname, qend := name(q, 12)
	qtype := binary.BigEndian.Uint16(q[qend:])
	lname := strings.ToLower(qname)
	u.mu.Lock()
	if tcp {
		u.tcpQ[lname]++
	} else {
		u.udpQ[lname]++
	}
	u.mu.Unlock()

	question := append([]byte(nil), q[12:qend+4]...)
	if lname == "mixed.example." { // answer with the question in another case
		question = []byte(strings.ToLower(string(question)))
	}
	resp := append([]byte{q[0], q[1], 0x80 | 0x04 | q[2]&0x01, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
	ancount := 0
	rr := func(owner []byte, typ uint16, ttl uint32, rdata []byte) {
		resp = append(resp, owner...)
		resp = binary.BigEndian.AppendUint16(resp, typ)
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, ttl)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
		ancount++
	}
	qptr := []byte{0xc0, 12} // the question name
	a := func(owner []byte, addr string) {
		b := netip.MustParseAddr(addr).AsSlice()
		typ := uint16(1)
		if len(b) == 16 {
			typ = 28
		}
		rr(owner, typ, 300, b)
	}
	const A, AAAA = 1, 28
	var extra [][]byte
	switch lname {
	case "v4only.example.", "mixed.example.", "wrongid.example.":
		if qtype == A {
			a(qptr, "192.0.2.1")
		}
		if lname == "wrongid.example." {
			stray := append([]byte(nil), resp...)
			stray[0] ^= 0xff
			extra = append(extra, stray)
		}
	case "dual.example.":
		if qtype == A {
			a(qptr, "192.0.2.2")
		} else if qtype == AAAA {
			a(qptr, "2001:db8::2")
		}
	case "mapped.example.":
		if qtype == A {
			a(qptr, "192.0.2.3")
		} else if qtype == AAAA {
			a(qptr, "::ffff:192.0.2.3")
		}
	case "alias.example.":
		// CNAME to v4only.example, compressed against the question name
		// ("example." starts 6 bytes into it).
		target := len(resp) + 12 // where the CNAME rdata will start
		rr(qptr, 5, 600, []byte{6, 'v', '4', 'o', 'n', 'l', 'y', 0xc0, 12 + 6})
		if qtype == A {
			a([]byte{0xc0 | byte(target>>8), byte(target)}, "192.0.2.1")
		}
	case "filtered.example.":
		if qtype == A {
			a(qptr, "10.0.0.1")
			a(qptr, "192.0.2.4")
		}
	case "onlyprivate.example.":
		if qtype == A {
			a(qptr, "10.0.0.1")
		}
	case "v6only.example.":
		if qtype == AAAA {
			a(qptr, "2001:db8::6")
		}
	case "ipv4only.arpa.", "wka.example.":
		if qtype == A {
			a(qptr, "192.0.0.170")
			a(qptr, "192.0.0.171")
			a(qptr, "10.0.0.1")
		}
	case "servfail.example.":
		if qtype == AAAA {
			resp[3] |= 2
		} else {
			a(qptr, "192.0.2.5")
		}
	case "tc.example.":
		if !tcp {
			resp[2] |= 0x02
		} else if qtype == A {
			a(qptr, "192.0.2.6")
		}
	case "soa.example.": // negative answer with an SOA: MINIMUM 60, TTL 3600
		if qtype == A {
			a(qptr, "192.0.2.7")
		} else if qtype == AAAA {
			soa := []byte{2, 'n', 's', 0xc0, 12, 2, 'h', 'm', 0xc0, 12}
			for _, v := range []uint32{1, 7200, 900, 1209600, 60} {
				soa = binary.BigEndian.AppendUint32(soa, v)
			}
			resp = append(resp, qptr...)
			resp = binary.BigEndian.AppendUint16(resp, 6)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 3600)
			resp = binary.BigEndian.AppendUint16(resp, uint16(len(soa)))
			resp = append(resp, soa...)
			binary.BigEndian.PutUint16(resp[8:], 1)
		}
	case "longttl.example.":
		if qtype == A {
			rr(qptr, A, 86400, netip.MustParseAddr("192.0.2.9").AsSlice())
		}
	case "ad.example.": // validated by the upstream
		resp[3] |= 0x20
		if qtype == A {
			a(qptr, "192.0.2.8")
		}
	case "refused.example.": // an error without the question
		return [][]byte{{q[0], q[1], 0x80 | q[2]&0x79, 0x85, 0, 0, 0, 0, 0, 0, 0, 0}}
	case "noqr.example.": // not a response
		resp[2] &^= 0x80
	case "huge.example.":
		if !tcp {
			resp[2] |= 0x02
		} else if qtype == A {
			for i := range 2400 {
				a(qptr, fmt.Sprintf("10.%d.%d.%d", 100+i/65536, i/256%256, i%256))
			}
		}
	case "big.example.":
		if qtype == A {
			for i := 1; i <= 40; i++ {
				a(qptr, fmt.Sprintf("198.51.100.%d", i))
			}
		}
	default:
		resp[3] |= 3 // NXDOMAIN
	}
	binary.BigEndian.PutUint16(resp[6:], uint16(ancount))
	return append(extra, resp)
}

func newServer(t *testing.T, upstreams ...string) *Server {
	t.Helper()
	s, err := New(Config{
		Listen:    []string{"[::1]:0"},
		Upstreams: upstreams,
		Prefix:    prefix,
		Allowed: func(a netip.Addr) bool {
			return !netip.MustParsePrefix("10.0.0.0/8").Contains(a) && !netip.MustParsePrefix("192.0.0.0/24").Contains(a)
		},
		Timeout: 500 * time.Millisecond,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// ---------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------

func TestExclude(t *testing.T) {
	u := startUpstream(t)
	for _, c := range []struct {
		exclude, name, want string
	}{
		{"", "dual.example", "dual.example. AAAA 2001:db8::2"},
		{"2001:db9::/32", "dual.example", "dual.example. AAAA 2001:db8::2"},
		{"2001:db8::/32", "dual.example", "dual.example. AAAA 64:ff9b::c000:202"},
		{"::/0", "dual.example", "dual.example. AAAA 64:ff9b::c000:202"},
		{"::/0", "v4only.example", "v4only.example. AAAA 64:ff9b::c000:201"},
		// Without A records the real AAAA answer is returned.
		{"::/0", "v6only.example", "v6only.example. AAAA 2001:db8::6"},
	} {
		s := newServer(t, u.addr)
		if c.exclude != "" {
			s.cfg.Exclude = []netip.Prefix{netip.MustParsePrefix(c.exclude)}
		}
		r := parse(t, s.handle(buildQuery(1, c.name, 28, 0), false))
		if got := answerList(r); got != c.want || r.rcode != 0 {
			t.Errorf("exclude %q, %s: rcode %d answers %q, want %q", c.exclude, c.name, r.rcode, got, c.want)
		}
	}
}

func TestHandle(t *testing.T) {
	u := startUpstream(t)
	s := newServer(t, u.addr)
	for _, c := range []struct {
		name  string
		qtype uint16
		rcode int
		want  string // answers
	}{
		{"v4only.example", 28, 0, "v4only.example. AAAA 64:ff9b::c000:201"},
		{"dual.example", 28, 0, "dual.example. AAAA 2001:db8::2"},
		{"mapped.example", 28, 0, "mapped.example. AAAA 64:ff9b::c000:203"},
		{"alias.example", 28, 0, "alias.example. CNAME v4only.example.; v4only.example. AAAA 64:ff9b::c000:201"},
		{"filtered.example", 28, 0, "filtered.example. AAAA 64:ff9b::c000:204"},
		{"onlyprivate.example", 28, 0, ""},
		{"nx.example", 28, 3, ""},
		// SERVFAIL for AAAA counts as no AAAA (RFC 6147 section 5.1.2).
		{"servfail.example", 28, 0, "servfail.example. AAAA 64:ff9b::c000:205"},
		{"v4only.example", 1, 0, "v4only.example. A 192.0.2.1"},
		{"tc.example", 28, 0, "tc.example. AAAA 64:ff9b::c000:206"},
		// The upstream answers in lower case; the question, and the names
		// compressed against it, get the client's spelling back.
		{"MiXeD.example", 28, 0, "MiXeD.example. AAAA 64:ff9b::c000:201"},
		{"wrongid.example", 28, 0, "wrongid.example. AAAA 64:ff9b::c000:201"},
		// RFC 7050 prefix discovery: the well-known addresses of
		// ipv4only.arpa are synthesized although the filter rejects them,
		// for that name only.
		{"ipv4only.arpa", 28, 0, "ipv4only.arpa. AAAA 64:ff9b::c000:aa; ipv4only.arpa. AAAA 64:ff9b::c000:ab"},
		{"IPv4Only.ARPA", 28, 0, "IPv4Only.ARPA. AAAA 64:ff9b::c000:aa; IPv4Only.ARPA. AAAA 64:ff9b::c000:ab"},
		{"wka.example", 28, 0, ""},
	} {
		t.Run(c.name+fmt.Sprint(c.qtype), func(t *testing.T) {
			q := buildQuery(0xbeef, c.name, c.qtype, 0)
			r := parse(t, s.handle(q, false))
			if r.id != 0xbeef {
				t.Errorf("ID %#x, want the client's 0xbeef", r.id)
			}
			if !r.has(fRD) || !r.has(fRA) || r.flags&0x8000 == 0 {
				t.Errorf("flags %#x lack QR/RD/RA", r.flags)
			}
			if string(r.question) != string(q[12:]) {
				t.Errorf("question %q, want the client's %q", r.question, q[12:])
			}
			if r.rcode != c.rcode {
				t.Errorf("rcode %d, want %d", r.rcode, c.rcode)
			}
			if got := answerList(r); got != c.want {
				t.Errorf("answers %q, want %q", got, c.want)
			}
			if c.qtype == 28 && strings.Contains(c.want, "64:ff9b") {
				if r.has(fAA) {
					t.Error("synthesized answers must not be authoritative")
				}
				for _, a := range r.answers {
					if a.typ == 28 && a.ttl != 300 {
						t.Errorf("TTL %d, want the A record's 300", a.ttl)
					}
				}
			}
		})
	}
	if n := u.count(true, "tc.example."); n == 0 {
		t.Error("a truncated upstream answer must be retried over TCP")
	}
	st := s.Stats()
	if st.Synthesized != 10 || st.Failures != 0 || st.Queries != 15 {
		t.Errorf("stats %+v", st)
	}
}

// RFC 6147 details of synthesized answers.
func TestSynthesisDetails(t *testing.T) {
	u := startUpstream(t)
	s := newServer(t, u.addr)
	s.cfg.Allowed = nil // huge.example uses 10/8
	ttls := func(r message) []uint32 {
		var out []uint32
		for _, a := range r.answers {
			out = append(out, a.ttl)
		}
		return out
	}
	// TTL: the SOA of the negative AAAA answer bounds it, else 600 seconds.
	if r := parse(t, s.handle(buildQuery(1, "soa.example", 28, 0), false)); fmt.Sprint(ttls(r)) != "[60]" {
		t.Errorf("TTL with an SOA of MINIMUM 60: %v", ttls(r))
	}
	if r := parse(t, s.handle(buildQuery(2, "longttl.example", 28, 0), false)); fmt.Sprint(ttls(r)) != "[600]" {
		t.Errorf("TTL of an A record of 86400 s without SOA: %v", ttls(r))
	}
	// Synthesized data is not validated: AD is cleared.
	if r := parse(t, s.handle(buildQuery(3, "ad.example", 28, 0), false)); r.has(fAD) || answerList(r) != "ad.example. AAAA 64:ff9b::c000:208" {
		t.Errorf("AD %v, answers %q", r.has(fAD), answerList(r))
	}
	// A validating client (DO and CD) gets the upstream answer unchanged.
	q := buildQuery(4, "v4only.example", 28, 1232)
	q[3] |= 0x10        // CD
	q[len(q)-4] |= 0x80 // DO, in the TTL field of the OPT record
	if r := parse(t, s.handle(q, false)); len(r.answers) != 0 {
		t.Errorf("synthesized for a client with DO and CD: %q", answerList(r))
	}
	// EDNS queries get an OPT record back, and the owner name is a
	// pointer to the question.
	syn := s.handle(buildQuery(5, "v4only.example", 28, 1232), false)
	if binary.BigEndian.Uint16(syn[10:]) != 1 || !strings.HasSuffix(string(syn), string(optRR)) {
		t.Errorf("no OPT record in the answer to an EDNS query: %x", syn)
	}
	qEnd := 12 + len("v4only.example") + 2 + 4
	if syn[qEnd] != 0xc0 || syn[qEnd+1] != 12 {
		t.Errorf("owner name not compressed: %x", syn[qEnd:qEnd+2])
	}
	// More records than fit in a message: cut, with TC set, never longer
	// than 65535 bytes.
	big := s.handle(buildQuery(6, "huge.example", 28, 0), true)
	if r := parse(t, big); len(big) > 0xffff || !r.has(fTC) || len(r.answers) < 2000 {
		t.Errorf("huge answer: %d bytes, TC %v, %d records", len(big), r.has(fTC), len(r.answers))
	}
	if writeTCPMsg(io.Discard, make([]byte, 0x10000)) == nil {
		t.Error("a message longer than 65535 bytes was framed for TCP")
	}
}

func TestOpcodesAndUpstreamReplies(t *testing.T) {
	u := startUpstream(t)
	s := newServer(t, u.addr)
	// NOTIFY (and UPDATE...) are not forwarded.
	q := buildQuery(1, "v4only.example", 6, 0)
	q[2] = 4<<3 | q[2]&0x01
	if r := parse(t, s.handle(q, false)); r.rcode != 4 {
		t.Errorf("NOTIFY: rcode %d, want NOTIMP", r.rcode)
	}
	if u.count(false, "v4only.example.") != 0 {
		t.Error("NOTIFY was forwarded upstream")
	}
	// An upstream error without the question is passed on, not dropped.
	start := time.Now()
	if r := parse(t, s.handle(buildQuery(2, "refused.example", 1, 0), false)); r.rcode != 5 || r.id != 2 {
		t.Errorf("question-less REFUSED: rcode %d id %d", r.rcode, r.id)
	}
	if time.Since(start) > 400*time.Millisecond {
		t.Error("question-less REFUSED only arrived after the timeout")
	}
	// A reply that is not a response (QR clear) is not accepted.
	if r := parse(t, s.handle(buildQuery(3, "noqr.example", 1, 0), false)); r.rcode != 2 {
		t.Errorf("reply without QR: rcode %d, want SERVFAIL", r.rcode)
	}
	// Names may have up to 127 labels.
	long := strings.Repeat("a.", 100) + "example"
	if r := parse(t, s.handle(buildQuery(4, long, 1, 0), false)); r.rcode != 3 {
		t.Errorf("name with 101 labels: rcode %d, want the upstream's NXDOMAIN", r.rcode)
	}
}

// Start can be retried after a listen address could not be bound.
func TestStartRetry(t *testing.T) {
	busy, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := busy.LocalAddr().String()
	s, err := New(Config{Listen: []string{addr}, Upstreams: []string{"127.0.0.1:1"}, Prefix: prefix}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Start(); err == nil {
		t.Fatal("Start on a busy port succeeded")
	}
	busy.Close()
	if err := s.Start(); err != nil {
		t.Fatalf("Start after the port was freed: %v", err)
	}
	if len(s.Addrs()) != 1 {
		t.Fatalf("listening on %v", s.Addrs())
	}
}

// One client network cannot take all the forwarder's capacity.
func TestClientLimits(t *testing.T) {
	// An upstream that never answers keeps every query in flight.
	hole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	s, err := New(Config{Listen: []string{"127.0.0.1:0"}, Upstreams: []string{hole.LocalAddr().String()},
		Prefix: prefix, Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	srv := s.Addrs()[0].String()

	c, err := net.Dial("udp4", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := range maxUDPPerClient + 8 {
		c.Write(buildQuery(uint16(i), "v4only.example", 28, 0))
	}
	got := 0
	c.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	buf := make([]byte, 512)
	for {
		if _, err := c.Read(buf); err != nil {
			break
		}
		got++
	}
	if got != maxUDPPerClient {
		t.Errorf("%d answers to %d queries in flight from one client, want %d", got, maxUDPPerClient+8, maxUDPPerClient)
	}

	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for range maxTCPPerClient + 1 {
		c, err := net.Dial("tcp4", srv)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	last := conns[len(conns)-1]
	last.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := last.Read(buf); err != io.EOF {
		t.Errorf("TCP connection %d of one client: %v, want it closed", len(conns), err)
	}
}

// Responses are never answered: a forged response with the server's own
// address as source would otherwise make it answer itself forever.
func TestIgnoresResponses(t *testing.T) {
	u := startUpstream(t)
	s := newServer(t, u.addr)
	resp := buildQuery(9, "v4only.example", 28, 0)
	resp[2] |= 0x80 // QR
	header := make([]byte, 12)
	header[2] = 0x80
	for _, m := range [][]byte{resp, header} {
		if got := s.handle(m, false); got != nil {
			t.Errorf("response %x answered with %x", m, got)
		}
	}
	if n := s.Stats().Queries; n != 0 {
		t.Errorf("responses counted as %d queries", n)
	}
	// A malformed query still gets FORMERR.
	q := make([]byte, 12)
	if r := parse(t, s.handle(q, false)); r.rcode != 1 {
		t.Errorf("malformed query: rcode %d, want FORMERR", r.rcode)
	}
}

func TestUpstreamFailures(t *testing.T) {
	// Nothing listens on this port: UDP gets "connection refused".
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := pc.LocalAddr().String()
	pc.Close()

	s := newServer(t, dead)
	r := parse(t, s.handle(buildQuery(7, "v4only.example", 28, 0), false))
	if r.rcode != 2 || len(r.answers) != 0 || r.id != 7 {
		t.Errorf("dead upstream: rcode %d, %d answers, id %d; want SERVFAIL", r.rcode, len(r.answers), r.id)
	}
	if s.Stats().Failures != 1 {
		t.Errorf("failures %d, want 1", s.Stats().Failures)
	}

	// The next upstream is tried after a failing one.
	u := startUpstream(t)
	s = newServer(t, dead, u.addr)
	r = parse(t, s.handle(buildQuery(8, "v4only.example", 28, 0), false))
	if answerList(r) != "v4only.example. AAAA 64:ff9b::c000:201" {
		t.Errorf("fallback upstream: %q", answerList(r))
	}

	// Malformed queries.
	if got := s.handle([]byte{1, 2, 3}, false); got != nil {
		t.Errorf("short garbage answered with %x", got)
	}
	bad := buildQuery(9, "x.example", 28, 0)
	binary.BigEndian.PutUint16(bad[4:], 2) // QDCOUNT 2
	if r := parse(t, s.handle(bad, false)); r.rcode != 1 {
		t.Errorf("two questions: rcode %d, want FORMERR", r.rcode)
	}
	resp := buildQuery(10, "x.example", 28, 0)
	resp[2] |= 0x80 // a response, not a query
	if got := s.handle(resp, false); got != nil {
		t.Errorf("response answered with %x, want no answer", got)
	}
}

func TestUDPLimitAndTruncate(t *testing.T) {
	for _, c := range []struct{ edns, want int }{{0, 512}, {1232, 1232}, {100, 512}, {65000, 4096}} {
		if got := udpLimit(buildQuery(1, "big.example", 28, c.edns)); got != c.want {
			t.Errorf("EDNS %d: limit %d, want %d", c.edns, got, c.want)
		}
	}
	u := startUpstream(t)
	s := newServer(t, u.addr)
	q := buildQuery(2, "big.example", 28, 0)
	full := s.handle(q, false)
	if r := parse(t, full); len(r.answers) != 40 || len(full) <= 512 {
		t.Fatalf("expected 40 answers in more than 512 bytes, got %d in %d", len(r.answers), len(full))
	}
	tr := parse(t, truncate(full))
	if !tr.has(fTC) || len(tr.answers) != 0 || string(tr.question) != string(q[12:]) || tr.id != 2 {
		t.Errorf("truncated: %+v", tr)
	}
}

func TestSystemResolvers(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/resolv.conf"
	conf := "# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver bogus\nsearch example\n"
	if err := os.WriteFile(path, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(systemResolvers(path), ",")
	if got != "192.0.2.53:53,[2001:db8::53]:53" {
		t.Errorf("resolvers %q", got)
	}
	if got := strings.Join(systemResolvers(dir+"/missing"), ","); got != "8.8.8.8:53,1.1.1.1:53" {
		t.Errorf("fallback resolvers %q", got)
	}
}

// TestServe runs the listeners; it needs IPv6 on the loopback interface.
func TestServe(t *testing.T) {
	probe, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	probe.Close()
	u := startUpstream(t)
	s := newServer(t, u.addr)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.Addrs()[0].String()

	c, err := net.Dial("udp6", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	exchangeUDP := func(q []byte) message {
		t.Helper()
		if _, err := c.Write(q); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return parse(t, buf[:n])
	}
	if r := exchangeUDP(buildQuery(1, "v4only.example", 28, 0)); answerList(r) != "v4only.example. AAAA 64:ff9b::c000:201" {
		t.Errorf("UDP: %q", answerList(r))
	}
	if r := exchangeUDP(buildQuery(2, "big.example", 28, 0)); !r.has(fTC) || len(r.answers) != 0 {
		t.Errorf("large UDP answer without EDNS should be truncated: %+v", r)
	}
	if r := exchangeUDP(buildQuery(3, "big.example", 28, 4096)); r.has(fTC) || len(r.answers) != 40 {
		t.Errorf("large UDP answer with EDNS 4096: TC=%v, %d answers", r.has(fTC), len(r.answers))
	}

	tc, err := net.Dial("tcp6", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	for i := range 2 { // two queries on one connection
		q := buildQuery(uint16(10+i), "big.example", 28, 0)
		if _, err := tc.Write(append([]byte{0, byte(len(q))}, q...)); err != nil {
			t.Fatal(err)
		}
		var l [2]byte
		if _, err := io.ReadFull(tc, l[:]); err != nil {
			t.Fatal(err)
		}
		resp := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(tc, resp); err != nil {
			t.Fatal(err)
		}
		if r := parse(t, resp); len(r.answers) != 40 || r.id != uint16(10+i) {
			t.Errorf("TCP query %d: %d answers, id %d", i, len(r.answers), r.id)
		}
	}
}
