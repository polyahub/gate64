// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package dns64 implements a small DNS64 forwarder (RFC 6147).
//
// Queries are forwarded to upstream resolvers. When an AAAA query has no
// usable AAAA answer, the forwarder asks for A records and synthesizes AAAA
// records by embedding the IPv4 addresses in the NAT64 prefix, so that
// IPv6-only clients can reach IPv4-only names through the gateway.
//
// The forwarder answers IPv6 clients only. Who may query it is decided by
// the gateway's whitelist (nftables), like the NAT64 data path.
package dns64

import (
	"bufio"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/polyahub/gate64/internal/nat64"
)

// Config configures the forwarder.
type Config struct {
	Listen    []string     // listen addresses, "[2001:db8::1]:53"
	Upstreams []string     // upstream resolvers "host:port"; default: /etc/resolv.conf
	Prefix    netip.Prefix // NAT64 prefix
	// Allowed reports whether an IPv4 address may be synthesized (the
	// translator's destination policy). Nil allows everything.
	Allowed func(netip.Addr) bool
	// Exclude lists AAAA addresses that are treated as absent, so that
	// the name is synthesized from its A records instead (RFC 6147
	// section 5.1.4); ::/0 synthesizes every name that has A records.
	// ::ffff:0:0/96 is always excluded.
	Exclude []netip.Prefix
	Timeout time.Duration // per upstream attempt; default 2s
}

// Stats are the forwarder counters.
type Stats struct {
	Queries     uint64
	Synthesized uint64
	Failures    uint64
}

// Server is a DNS64 forwarder.
type Server struct {
	cfg Config
	log *slog.Logger

	mu  sync.Mutex // guards udp and tcp against Start and Close racing
	udp []net.PacketConn
	tcp []net.Listener
	wg  sync.WaitGroup

	udpClients, tcpClients *perClient
	tcpConns               chan struct{} // bounds open TCP connections

	queries, synthesized, failures atomic.Uint64
	closed                         atomic.Bool
}

// New returns a forwarder.
func New(cfg Config, log *slog.Logger) (*Server, error) {
	if err := nat64.ValidatePrefix(cfg.Prefix); err != nil {
		return nil, err
	}
	if len(cfg.Listen) == 0 {
		return nil, errors.New("dns64: no listen address")
	}
	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = systemResolvers("/etc/resolv.conf")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		cfg: cfg, log: log,
		udpClients: newPerClient(maxUDPPerClient),
		tcpClients: newPerClient(maxTCPPerClient),
		tcpConns:   make(chan struct{}, maxTCPConns),
	}, nil
}

// Resource limits: concurrent UDP queries in all, and per client network
// (/64), open TCP connections in all and per client network. One network
// may hold half of each, like a /64 of the address pool: where all clients
// share one /64, they share its half. A query over the limit is not
// answered (the client asks again), a connection over it is closed.
const (
	maxUDPQueries   = 256
	maxUDPPerClient = maxUDPQueries / 2
	maxTCPConns     = 64
	maxTCPPerClient = maxTCPConns / 2
)

// perClient counts what each client network (an IPv6 /64, or an IPv4
// address) holds.
type perClient struct {
	mu  sync.Mutex
	n   map[[8]byte]int
	max int
}

func newPerClient(max int) *perClient { return &perClient{n: map[[8]byte]int{}, max: max} }

func clientKey(a net.Addr) [8]byte {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	}
	var k [8]byte
	if ip4 := ip.To4(); ip4 != nil {
		copy(k[:], ip4)
	} else if len(ip) == 16 {
		copy(k[:], ip[:8])
	}
	return k
}

func (p *perClient) acquire(k [8]byte) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n[k] >= p.max {
		return false
	}
	p.n[k]++
	return true
}

func (p *perClient) release(k [8]byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n[k]--; p.n[k] <= 0 {
		delete(p.n, k)
	}
}

// backoff returns the pause after a failed accept or read, doubling from
// 5 ms up to a second, so that persistent errors (out of file descriptors)
// do not spin a CPU.
func backoff(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	return min(2*d, time.Second)
}

// systemResolvers reads nameservers from a resolv.conf file.
func systemResolvers(path string) []string {
	var out []string
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if a, err := netip.ParseAddr(fields[1]); err == nil {
					out = append(out, netip.AddrPortFrom(a, 53).String())
				}
			}
		}
		f.Close()
	}
	if len(out) == 0 {
		out = []string{"8.8.8.8:53", "1.1.1.1:53"}
	}
	return out
}

// Upstreams returns the upstream resolvers.
func (s *Server) Upstreams() []string { return s.cfg.Upstreams }

// Stats returns the counters.
func (s *Server) Stats() Stats {
	return Stats{Queries: s.queries.Load(), Synthesized: s.synthesized.Load(), Failures: s.failures.Load()}
}

// network returns "udp6"/"tcp6" for IPv6 listen addresses (which sets
// IPV6_V6ONLY, so the forwarder never answers IPv4 clients) and the plain
// network otherwise (tests).
func network(base, addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if a, err := netip.ParseAddr(host); host == "" || (err == nil && a.Is6()) {
			return base + "6"
		}
	}
	return base
}

// Start opens the listeners. If one cannot be opened (its address is not
// configured yet, say), none is kept and Start can be called again.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return errors.New("dns64: closed")
	}
	if len(s.udp) > 0 {
		return nil // already started
	}
	var pcs []net.PacketConn
	var lns []net.Listener
	for _, addr := range s.cfg.Listen {
		pc, ln, err := listen(addr)
		if err != nil {
			for i := range pcs {
				pcs[i].Close()
				lns[i].Close()
			}
			return err
		}
		pcs = append(pcs, pc)
		lns = append(lns, ln)
	}
	s.udp, s.tcp = pcs, lns
	for i := range pcs {
		s.wg.Add(2)
		go s.serveUDP(pcs[i])
		go s.serveTCP(lns[i])
	}
	return nil
}

// listen opens UDP and TCP on addr, with TCP on the same port as UDP also
// when the port is chosen by the kernel (port 0).
func listen(addr string) (net.PacketConn, net.Listener, error) {
	for attempt := 1; ; attempt++ {
		pc, err := net.ListenPacket(network("udp", addr), addr)
		if err != nil {
			return nil, nil, err
		}
		ln, err := net.Listen(network("tcp", addr), pc.LocalAddr().String())
		if err == nil {
			return pc, ln, nil
		}
		pc.Close()
		if _, port, _ := net.SplitHostPort(addr); port != "0" || attempt == 5 {
			return nil, nil, err
		}
	}
}

// Addrs returns the bound UDP addresses (useful with port 0).
func (s *Server) Addrs() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []net.Addr
	for _, pc := range s.udp {
		out = append(out, pc.LocalAddr())
	}
	return out
}

// Close stops the forwarder.
func (s *Server) Close() {
	if s.closed.Swap(true) {
		return
	}
	s.mu.Lock()
	for _, pc := range s.udp {
		pc.Close()
	}
	for _, ln := range s.tcp {
		ln.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func clientIsIPv6(a net.Addr) bool {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	}
	return ip != nil && ip.To4() == nil
}

func (s *Server) serveUDP(pc net.PacketConn) {
	defer s.wg.Done()
	sem := make(chan struct{}, maxUDPQueries)
	buf := make([]byte, 65535)
	var delay time.Duration
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			delay = backoff(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if isV6Listener(pc.LocalAddr()) && !clientIsIPv6(from) {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		k := clientKey(from)
		if !s.udpClients.acquire(k) {
			s.failures.Add(1) // this client already has its share in flight
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			s.udpClients.release(k)
			s.failures.Add(1)
			continue
		}
		go func() {
			defer func() { <-sem; s.udpClients.release(k) }()
			resp := s.handle(q, false)
			if resp == nil {
				return
			}
			if limit := udpLimit(q); len(resp) > limit {
				resp = truncate(resp)
			}
			pc.WriteTo(resp, from)
		}()
	}
}

func isV6Listener(a net.Addr) bool {
	if u, ok := a.(*net.UDPAddr); ok {
		return u.IP == nil || u.IP.To4() == nil
	}
	return false
}

func (s *Server) serveTCP(ln net.Listener) {
	defer s.wg.Done()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			delay = backoff(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		k := clientKey(c.RemoteAddr())
		if !s.tcpClients.acquire(k) {
			c.Close()
			continue
		}
		select {
		case s.tcpConns <- struct{}{}:
		default:
			s.tcpClients.release(k)
			c.Close()
			continue
		}
		go func() {
			defer func() { <-s.tcpConns; s.tcpClients.release(k) }()
			defer c.Close()
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				q, err := readTCPMsg(c)
				if err != nil {
					return
				}
				resp := s.handle(q, true)
				if resp == nil {
					return
				}
				if writeTCPMsg(c, resp) != nil {
					return
				}
			}
		}()
	}
}

func readTCPMsg(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < headerLen {
		return nil, errors.New("short message")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeTCPMsg(w io.Writer, m []byte) error {
	if len(m) > 0xffff {
		return errors.New("message too long for TCP framing")
	}
	b := make([]byte, 2+len(m))
	binary.BigEndian.PutUint16(b, uint16(len(m)))
	copy(b[2:], m)
	_, err := w.Write(b)
	return err
}

// handle answers one query; nil means no answer.
func (s *Server) handle(q []byte, overTCP bool) []byte {
	if len(q) > 2 && q[2]&0x80 != 0 {
		// A response, not a query. Answering it would let one forged
		// response make two servers, or a server and itself, answer each
		// other forever.
		return nil
	}
	s.queries.Add(1)
	m, err := parseQuery(q)
	if err != nil {
		if len(q) >= headerLen {
			return errorResponse(q, rcodeFormErr)
		}
		return nil
	}
	if m.opcode != 0 {
		// NOTIFY, UPDATE and the rest are not forwarded: the upstream
		// would see them come from the gateway.
		return errorResponse(q, rcodeNotImp)
	}
	resp, err := s.exchange(q, overTCP)
	if err != nil {
		s.failures.Add(1)
		s.log.Debug("dns64 upstream failed", "err", err)
		return errorResponse(q, rcodeServFail)
	}
	if m.qtype != typeAAAA || m.qclass != classIN {
		return resp
	}
	if q[3]&flagCD != 0 && ednsDO(q) {
		// A validating client: synthesized records would fail its
		// validation, it synthesizes itself (RFC 6147 section 5.5).
		return resp
	}
	switch rcode(resp) {
	case rcodeNoError:
		if hasUsableAAAA(resp, s.cfg.Exclude) {
			return resp
		}
	case rcodeFormErr, rcodeServFail, rcodeNotImp, rcodeRefused:
		// Treated as an empty answer (RFC 6147 section 5.1.2).
	default:
		return resp // NXDOMAIN and the rest
	}
	// No AAAA: look up A records and synthesize.
	aq := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(aq[m.qtypeOff:], typeA)
	aresp, err := s.exchange(aq, overTCP)
	if err != nil || rcode(aresp) != rcodeNoError {
		return resp
	}
	allowed := s.cfg.Allowed
	if allowed != nil && isIPv4OnlyArpa(q[headerLen:m.qtypeOff]) {
		// Clients such as 464XLAT CLATs learn the NAT64 prefix from the
		// AAAA records synthesized for ipv4only.arpa (RFC 7050). Its A
		// records are special-purpose addresses that the destination
		// filter would otherwise drop.
		allowed = func(a netip.Addr) bool { return ipv4OnlyAddr(a) || s.cfg.Allowed(a) }
	}
	syn, n, err := synthesize(q, m, resp, aresp, s.cfg.Prefix, allowed)
	if err != nil || n == 0 {
		return resp
	}
	s.synthesized.Add(1)
	return syn
}

// exchange sends q to the upstreams in turn. TCP is used when preferTCP is
// set or a UDP answer was truncated.
func (s *Server) exchange(q []byte, preferTCP bool) ([]byte, error) {
	var lastErr error
	for _, up := range s.cfg.Upstreams {
		resp, err := s.exchangeOne(up, q, preferTCP)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (s *Server) exchangeOne(up string, q []byte, useTCP bool) ([]byte, error) {
	// Use a random ID upstream; restore the client's ID afterwards.
	var idb [2]byte
	rand.Read(idb[:])
	oq := append([]byte(nil), q...)
	clientID := binary.BigEndian.Uint16(oq)
	copy(oq, idb[:])
	id := binary.BigEndian.Uint16(idb[:])

	var resp []byte
	if !useTCP {
		c, err := net.DialTimeout("udp", up, s.cfg.Timeout)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(s.cfg.Timeout))
		if _, err := c.Write(oq); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return nil, err
			}
			if binary.BigEndian.Uint16(buf) == id && isAnswerTo(oq, buf[:n]) {
				resp = append([]byte(nil), buf[:n]...)
				break
			}
		}
		if resp[2]&flagTC != 0 {
			return s.exchangeOne(up, q, true)
		}
	} else {
		c, err := net.DialTimeout("tcp", up, s.cfg.Timeout)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(s.cfg.Timeout))
		if err := writeTCPMsg(c, oq); err != nil {
			return nil, err
		}
		r, err := readTCPMsg(c)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint16(r) != id || !isAnswerTo(oq, r) {
			return nil, errors.New("mismatched upstream response")
		}
		resp = r
	}
	if binary.BigEndian.Uint16(resp[4:]) == 0 {
		// An error without the question (isAnswerTo): answer the client
		// with that error and its own question.
		return errorResponse(q, rcode(resp)), nil
	}
	binary.BigEndian.PutUint16(resp, clientID)
	// Give the question back in the client's spelling: upstreams may change
	// the case of names, and clients using 0x20 randomization check it. The
	// question names matched, and a question name cannot be compressed, so
	// both occupy the same bytes.
	if m, err := parseQuery(q); err == nil {
		if end, err := skipName(resp, headerLen); err == nil && end+4 == m.qEnd {
			copy(resp[headerLen:m.qEnd], q[headerLen:m.qEnd])
		}
	}
	return resp, nil
}

// ---------------------------------------------------------------------
// DNS message handling
// ---------------------------------------------------------------------

const (
	headerLen     = 12
	typeA         = 1
	typeCNAME     = 5
	typeAAAA      = 28
	typeOPT       = 41
	classIN       = 1
	typeSOA       = 6
	flagTC        = 0x02 // in byte 2
	flagAA        = 0x04 // in byte 2
	flagAD        = 0x20 // in byte 3
	flagCD        = 0x10 // in byte 3
	rcodeNoError  = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNotImp   = 4
	rcodeRefused  = 5
	// noSOATTL caps synthesized TTLs when the AAAA answer carried no SOA
	// (RFC 6147 section 5.1.7).
	noSOATTL = 600
)

type query struct {
	opcode   int
	qtype    uint16
	qclass   uint16
	qtypeOff int // offset of QTYPE in the message
	qEnd     int // end of the question section
}

var errFormat = errors.New("malformed DNS message")

func parseQuery(q []byte) (query, error) {
	var m query
	if len(q) < headerLen || q[2]&0x80 != 0 { // must be a query
		return m, errFormat
	}
	m.opcode = int(q[2]>>3) & 0xf
	if binary.BigEndian.Uint16(q[4:]) != 1 {
		return m, errFormat
	}
	off, err := skipName(q, headerLen)
	if err != nil || off+4 > len(q) {
		return m, errFormat
	}
	m.qtypeOff = off
	m.qtype = binary.BigEndian.Uint16(q[off:])
	m.qclass = binary.BigEndian.Uint16(q[off+2:])
	m.qEnd = off + 4
	return m, nil
}

func rcode(m []byte) int { return int(m[3] & 0x0f) }

// skipName returns the offset after the (possibly compressed) name at off.
func skipName(m []byte, off int) (int, error) {
	for {
		if off >= len(m) {
			return 0, errFormat
		}
		l := int(m[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xc0 == 0xc0:
			if off+2 > len(m) {
				return 0, errFormat
			}
			return off + 2, nil
		case l&0xc0 != 0:
			return 0, errFormat
		default:
			off += 1 + l
		}
	}
}

// readName decodes the name at off into uncompressed wire format.
func readName(m []byte, off int) ([]byte, int, error) {
	var name []byte
	next := -1
	for hops := 0; ; hops++ {
		// A name has at most 127 labels; pointers add hops, loops do not end.
		if off >= len(m) || hops > 255 {
			return nil, 0, errFormat
		}
		l := int(m[off])
		switch {
		case l == 0:
			name = append(name, 0)
			if next < 0 {
				next = off + 1
			}
			if len(name) > 255 {
				return nil, 0, errFormat
			}
			return name, next, nil
		case l&0xc0 == 0xc0:
			if off+2 > len(m) {
				return nil, 0, errFormat
			}
			if next < 0 {
				next = off + 2
			}
			off = int(binary.BigEndian.Uint16(m[off:]) & 0x3fff)
		case l&0xc0 != 0:
			return nil, 0, errFormat
		default:
			if off+1+l > len(m) {
				return nil, 0, errFormat
			}
			name = append(name, m[off:off+1+l]...)
			off += 1 + l
		}
	}
}

type rr struct {
	name  []byte // uncompressed
	typ   uint16
	class uint16
	ttl   uint32
	rdata []byte
	rdOff int // offset of rdata in the message
}

// answers parses the answer section of a response.
func answers(m []byte) ([]rr, error) {
	if len(m) < headerLen {
		return nil, errFormat
	}
	qd := int(binary.BigEndian.Uint16(m[4:]))
	an := int(binary.BigEndian.Uint16(m[6:]))
	off := headerLen
	var err error
	for range qd {
		if off, err = skipName(m, off); err != nil {
			return nil, err
		}
		off += 4
	}
	out := make([]rr, 0, an)
	for range an {
		var r rr
		if r.name, off, err = readName(m, off); err != nil {
			return nil, err
		}
		if off+10 > len(m) {
			return nil, errFormat
		}
		r.typ = binary.BigEndian.Uint16(m[off:])
		r.class = binary.BigEndian.Uint16(m[off+2:])
		r.ttl = binary.BigEndian.Uint32(m[off+4:])
		rdl := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdl > len(m) {
			return nil, errFormat
		}
		r.rdOff = off
		r.rdata = m[off : off+rdl]
		off += rdl
		out = append(out, r)
	}
	return out, nil
}

var mapped6 = netip.MustParsePrefix("::ffff:0:0/96")

// ipv4OnlyArpa is the name ipv4only.arpa in wire format (RFC 7050).
var ipv4OnlyArpa = []byte("\x08ipv4only\x04arpa\x00")

// isIPv4OnlyArpa reports whether the wire-format name is ipv4only.arpa,
// ignoring ASCII case.
func isIPv4OnlyArpa(name []byte) bool {
	if len(name) != len(ipv4OnlyArpa) {
		return false
	}
	for i, c := range name {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != ipv4OnlyArpa[i] {
			return false
		}
	}
	return true
}

// ipv4OnlyAddr reports whether a is one of the well-known addresses of
// ipv4only.arpa, 192.0.0.170 and 192.0.0.171.
func ipv4OnlyAddr(a netip.Addr) bool {
	return a == netip.AddrFrom4([4]byte{192, 0, 0, 170}) || a == netip.AddrFrom4([4]byte{192, 0, 0, 171})
}

// hasUsableAAAA reports whether a response carries an AAAA record outside
// the exclusion set: the IPv4-mapped range and the configured prefixes
// (RFC 6147 section 5.1.4).
func hasUsableAAAA(resp []byte, exclude []netip.Prefix) bool {
	rrs, err := answers(resp)
	if err != nil {
		return true // do not synthesize from something we cannot parse
	}
	for _, r := range rrs {
		if r.typ == typeAAAA && len(r.rdata) == 16 && !excluded(netip.AddrFrom16([16]byte(r.rdata)), exclude) {
			return true
		}
	}
	return false
}

func excluded(a netip.Addr, exclude []netip.Prefix) bool {
	if mapped6.Contains(a) {
		return true
	}
	for _, p := range exclude {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// synthesize builds the answer to AAAA query q from the A response aresp;
// aaaa is the response to the AAAA query, whose SOA bounds the TTL. It
// returns the message and the number of synthesized AAAA records.
func synthesize(q []byte, m query, aaaa, aresp []byte, prefix netip.Prefix, allowed func(netip.Addr) bool) ([]byte, int, error) {
	rrs, err := answers(aresp)
	if err != nil {
		return nil, 0, err
	}
	maxTTL := negativeTTL(aaaa)
	out := make([]byte, headerLen, 512)
	copy(out, aresp[:4])                                            // ID and flags of the A answer
	binary.BigEndian.PutUint16(out[0:], binary.BigEndian.Uint16(q)) // client ID
	out[2] &^= flagAA                                               // the data is synthesized,
	out[3] &^= flagAD                                               // and not validated
	binary.BigEndian.PutUint16(out[4:], 1)
	qname := q[headerLen:m.qtypeOff]
	out = append(out, q[headerLen:m.qEnd]...) // original question
	opt := hasOPT(q)
	limit := 0xffff
	if opt {
		limit -= len(optRR)
	}
	count, synth := 0, 0
	for _, r := range rrs {
		owner := r.name
		if equalFoldName(owner, qname) {
			owner = []byte{0xc0, headerLen} // compressed: a pointer to the question
		}
		var rec []byte
		switch {
		case r.typ == typeCNAME:
			target, _, err := readName(aresp, r.rdOff)
			if err != nil {
				return nil, 0, err
			}
			rec = appendRR(nil, owner, typeCNAME, r.class, r.ttl, target)
		case r.typ == typeA && r.class == classIN && len(r.rdata) == 4:
			a := netip.AddrFrom4([4]byte(r.rdata))
			if allowed != nil && !allowed(a) {
				continue
			}
			v6 := nat64.Embed(prefix, a).As16()
			rec = appendRR(nil, owner, typeAAAA, classIN, min(r.ttl, maxTTL), v6[:])
			synth++
		default:
			continue
		}
		if len(out)+len(rec) > limit {
			out[2] |= flagTC // no more fits in a DNS message
			if r.typ == typeA {
				synth--
			}
			break
		}
		out = append(out, rec...)
		count++
	}
	binary.BigEndian.PutUint16(out[6:], uint16(count))
	if opt {
		out = append(out, optRR...)
		binary.BigEndian.PutUint16(out[10:], 1)
	}
	return out, synth, nil
}

// optRR is the OPT record of synthesized answers to EDNS queries: UDP
// payload size 1232, no flags, no options.
var optRR = []byte{0, 0, typeOPT, 0x04, 0xd0, 0, 0, 0, 0, 0, 0}

// equalFoldName compares two uncompressed wire-format names, ignoring
// ASCII case.
func equalFoldName(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

// sections walks the records of m after the question, calling fn with the
// section (0 answer, 1 authority, 2 additional) of each. It stops at
// malformed data.
func sections(m []byte, fn func(section int, typ, class uint16, ttl uint32, rdata []byte)) {
	if len(m) < headerLen {
		return
	}
	off := headerLen
	for range int(binary.BigEndian.Uint16(m[4:])) {
		var err error
		if off, err = skipName(m, off); err != nil {
			return
		}
		off += 4
	}
	counts := [3]int{int(binary.BigEndian.Uint16(m[6:])), int(binary.BigEndian.Uint16(m[8:])), int(binary.BigEndian.Uint16(m[10:]))}
	for sec, n := range counts {
		for range n {
			var err error
			if off, err = skipName(m, off); err != nil || off+10 > len(m) {
				return
			}
			rdl := int(binary.BigEndian.Uint16(m[off+8:]))
			if off+10+rdl > len(m) {
				return
			}
			fn(sec, binary.BigEndian.Uint16(m[off:]), binary.BigEndian.Uint16(m[off+2:]), binary.BigEndian.Uint32(m[off+4:]), m[off+10:off+10+rdl])
			off += 10 + rdl
		}
	}
}

// negativeTTL returns how long the absence of AAAA records may be cached:
// the SOA in the authority section of the AAAA answer (the smaller of its
// TTL and MINIMUM, RFC 2308), or 600 seconds without one (RFC 6147
// section 5.1.7).
func negativeTTL(aaaa []byte) uint32 {
	ttl := uint32(noSOATTL)
	sections(aaaa, func(sec int, typ, _ uint16, rrTTL uint32, rdata []byte) {
		if sec == 1 && typ == typeSOA && len(rdata) >= 22 {
			ttl = min(rrTTL, binary.BigEndian.Uint32(rdata[len(rdata)-4:]))
		}
	})
	return ttl
}

// hasOPT reports whether message m carries an EDNS OPT record.
func hasOPT(m []byte) bool {
	found := false
	sections(m, func(sec int, typ, _ uint16, _ uint32, _ []byte) {
		found = found || sec == 2 && typ == typeOPT
	})
	return found
}

// ednsDO reports whether query q sets the EDNS DO (DNSSEC OK) flag.
func ednsDO(q []byte) bool {
	do := false
	sections(q, func(sec int, typ, _ uint16, ttl uint32, _ []byte) {
		if sec == 2 && typ == typeOPT && ttl&0x8000 != 0 {
			do = true
		}
	})
	return do
}

func appendRR(b, name []byte, typ, class uint16, ttl uint32, rdata []byte) []byte {
	b = append(b, name...)
	var h [10]byte
	binary.BigEndian.PutUint16(h[0:], typ)
	binary.BigEndian.PutUint16(h[2:], class)
	binary.BigEndian.PutUint32(h[4:], ttl)
	binary.BigEndian.PutUint16(h[8:], uint16(len(rdata)))
	b = append(b, h[:]...)
	return append(b, rdata...)
}

// isAnswerTo reports whether reply answers query q: a response (QR) with
// the same opcode, and the same question, or none for an error (some
// servers send FORMERR, NOTIMP or REFUSED without the question).
func isAnswerTo(q, reply []byte) bool {
	if len(reply) < headerLen || reply[2]&0x80 == 0 || (reply[2]>>3)&0xf != (q[2]>>3)&0xf {
		return false
	}
	if binary.BigEndian.Uint16(reply[4:]) == 0 {
		return rcode(reply) != rcodeNoError
	}
	return sameQuestion(q, reply)
}

// sameQuestion reports whether two messages carry the same question.
func sameQuestion(a, b []byte) bool {
	qa, err1 := questionBytes(a)
	qb, err2 := questionBytes(b)
	if err1 != nil || err2 != nil || len(qa) != len(qb) {
		return false
	}
	for i := range qa {
		if lower(qa[i]) != lower(qb[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func questionBytes(m []byte) ([]byte, error) {
	if len(m) < headerLen || binary.BigEndian.Uint16(m[4:]) != 1 {
		return nil, errFormat
	}
	name, off, err := readName(m, headerLen)
	if err != nil || off+4 > len(m) {
		return nil, errFormat
	}
	return append(name, m[off:off+4]...), nil
}

// errorResponse returns a response to q with the given rcode.
func errorResponse(q []byte, rc int) []byte {
	m, err := parseQuery(q)
	end := headerLen
	qd := uint16(0)
	if err == nil {
		end, qd = m.qEnd, 1
	}
	out := append([]byte(nil), q[:end]...)
	out[2] = 0x80 | (q[2] & 0x79) // QR, keep opcode and RD
	out[3] = 0x80 | byte(rc)      // RA
	binary.BigEndian.PutUint16(out[4:], qd)
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

// udpLimit returns the largest UDP response the client accepts: 512 bytes,
// or the EDNS0 payload size of its OPT record.
func udpLimit(q []byte) int {
	m, err := parseQuery(q)
	if err != nil {
		return 512
	}
	an := int(binary.BigEndian.Uint16(q[6:]))
	ns := int(binary.BigEndian.Uint16(q[8:]))
	ar := int(binary.BigEndian.Uint16(q[10:]))
	off := m.qEnd
	for i := 0; i < an+ns+ar; i++ {
		var err error
		if off, err = skipName(q, off); err != nil || off+10 > len(q) {
			return 512
		}
		typ := binary.BigEndian.Uint16(q[off:])
		size := int(binary.BigEndian.Uint16(q[off+2:]))
		rdl := int(binary.BigEndian.Uint16(q[off+8:]))
		if typ == typeOPT && i >= an+ns {
			return min(max(size, 512), 4096)
		}
		off += 10 + rdl
	}
	return 512
}

// truncate returns the header and question of resp with TC set, telling
// the client to retry over TCP.
func truncate(resp []byte) []byte {
	if len(resp) < headerLen {
		return resp
	}
	end := headerLen
	if off, err := skipName(resp, headerLen); err == nil && binary.BigEndian.Uint16(resp[4:]) == 1 && off+4 <= len(resp) {
		end = off + 4
	}
	out := append([]byte(nil), resp[:end]...)
	out[2] |= flagTC
	if end == headerLen {
		binary.BigEndian.PutUint16(out[4:], 0)
	}
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

// String describes the server (for logs).
func (s *Server) String() string {
	return fmt.Sprintf("dns64 %v -> %v", s.cfg.Listen, s.cfg.Upstreams)
}
