// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package conntrack deletes entries of the kernel's connection tracking
// table over netlink (ctnetlink).
//
// gate64 needs this before it gives a released pool address to another
// client: while the kernel still tracks a connection of the previous owner,
// a reply to it would be translated for the new owner.
package conntrack

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
)

const (
	nfnlSubsysCtnetlink = 1
	msgCtNew            = 0 // dump replies
	msgCtGet            = 1
	msgCtDelete         = 2

	ctaTupleOrig = 1
	ctaZone      = 18
	ctaTupleIP   = 1
	ctaIPv4Src   = 1

	nlaTypeMask = 0x3fff
	nlmsgHdrLen = 16
	nfgenHdrLen = 4
)

// entry is a connection found by a dump: its original source and the raw
// attributes that identify it for a delete request.
type entry struct {
	src   netip.Addr
	tuple []byte // CTA_TUPLE_ORIG attribute, header included
	zone  []byte // CTA_ZONE attribute, header included; may be nil
}

// DeleteBySource deletes the IPv4 connections whose original source address
// is one of addrs. It returns the number of connections deleted.
func DeleteBySource(addrs []netip.Addr) (int, error) {
	want := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		if a.Is4() {
			want[a] = true
		}
	}
	if len(want) == 0 {
		return 0, nil
	}
	return DeleteMatching(func(src netip.Addr) bool { return want[src] })
}

// DeleteMatching deletes the IPv4 connections whose original source address
// match accepts. It returns the number of connections deleted.
func DeleteMatching(match func(src netip.Addr) bool) (int, error) {
	c, err := dial()
	if err != nil {
		return 0, err
	}
	defer c.close()
	var victims []entry
	if err := c.dump(func(e entry) {
		if match(e.src) {
			victims = append(victims, e)
		}
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, e := range victims {
		switch err := c.delete(e); {
		case err == nil:
			n++
		case errors.Is(err, syscall.ENOENT): // ended meanwhile
		default:
			return n, err
		}
	}
	return n, nil
}

type conn struct {
	fd  int
	seq uint32
}

func dial() (*conn, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("conntrack: netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("conntrack: netlink bind: %w", err)
	}
	// Dumps of large tables arrive in bursts.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<20)
	return &conn{fd: fd}, nil
}

func (c *conn) close() { syscall.Close(c.fd) }

// request builds a ctnetlink message for IPv4 with the given attributes.
func (c *conn) request(msg uint16, flags uint16, attrs ...[]byte) ([]byte, uint32) {
	c.seq++
	n := nlmsgHdrLen + nfgenHdrLen
	for _, a := range attrs {
		n += align(len(a))
	}
	b := make([]byte, n)
	binary.NativeEndian.PutUint32(b[0:], uint32(n))
	binary.NativeEndian.PutUint16(b[4:], nfnlSubsysCtnetlink<<8|msg)
	binary.NativeEndian.PutUint16(b[6:], syscall.NLM_F_REQUEST|flags)
	binary.NativeEndian.PutUint32(b[8:], c.seq)
	b[16] = syscall.AF_INET // nfgenmsg: family, version 0, resource id 0
	off := nlmsgHdrLen + nfgenHdrLen
	for _, a := range attrs {
		copy(b[off:], a)
		off += align(len(a))
	}
	return b, c.seq
}

func (c *conn) send(b []byte) error {
	return syscall.Sendto(c.fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

// receive reads messages answering seq and calls fn for each data message.
// It returns at NLMSG_DONE or after the acknowledgement of a request.
func (c *conn) receive(seq uint32, fn func(typ uint16, payload []byte) error) error {
	buf := make([]byte, 1<<16)
	for {
		n, _, err := syscall.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("conntrack: netlink receive: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return fmt.Errorf("conntrack: %w", err)
		}
		for _, m := range msgs {
			if m.Header.Seq != seq {
				continue
			}
			switch m.Header.Type {
			case syscall.NLMSG_DONE:
				return nil
			case syscall.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return errors.New("conntrack: short netlink error")
				}
				if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
					return syscall.Errno(-code)
				}
				return nil // acknowledgement
			default:
				if err := fn(m.Header.Type, m.Data); err != nil {
					return err
				}
			}
		}
	}
}

// dump calls fn for every IPv4 connection.
func (c *conn) dump(fn func(entry)) error {
	b, seq := c.request(msgCtGet, syscall.NLM_F_DUMP)
	if err := c.send(b); err != nil {
		return fmt.Errorf("conntrack: dump: %w", err)
	}
	return c.receive(seq, func(typ uint16, payload []byte) error {
		if typ != nfnlSubsysCtnetlink<<8|msgCtNew || len(payload) < nfgenHdrLen {
			return nil
		}
		if e, ok := parseEntry(payload[nfgenHdrLen:]); ok {
			fn(e)
		}
		return nil
	})
}

// delete removes one connection.
func (c *conn) delete(e entry) error {
	attrs := [][]byte{e.tuple}
	if e.zone != nil {
		attrs = append(attrs, e.zone)
	}
	b, seq := c.request(msgCtDelete, syscall.NLM_F_ACK, attrs...)
	if err := c.send(b); err != nil {
		return fmt.Errorf("conntrack: delete: %w", err)
	}
	return c.receive(seq, func(uint16, []byte) error { return nil })
}

// parseEntry extracts the original source and the identifying attributes
// of a connection from the attributes of a dump message. The attributes are
// copied: attrs is part of a receive buffer that the next read overwrites.
func parseEntry(attrs []byte) (entry, bool) {
	var e entry
	for _, a := range splitAttrs(attrs) {
		switch a.typ {
		case ctaTupleOrig:
			e.tuple = append([]byte(nil), a.raw...)
			for _, t := range splitAttrs(a.data) {
				if t.typ != ctaTupleIP {
					continue
				}
				for _, ip := range splitAttrs(t.data) {
					if ip.typ == ctaIPv4Src && len(ip.data) == 4 {
						e.src = netip.AddrFrom4([4]byte(ip.data))
					}
				}
			}
		case ctaZone:
			e.zone = append([]byte(nil), a.raw...)
		}
	}
	return e, e.tuple != nil && e.src.IsValid()
}

type attr struct {
	typ  uint16
	data []byte // payload
	raw  []byte // header and payload, without padding
}

// splitAttrs splits a sequence of netlink attributes. A malformed tail is
// ignored.
func splitAttrs(b []byte) []attr {
	var out []attr
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			break
		}
		out = append(out, attr{typ: binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask, data: b[4:l], raw: b[:l]})
		b = b[min(align(l), len(b)):]
	}
	return out
}

func align(n int) int { return (n + 3) &^ 3 }
