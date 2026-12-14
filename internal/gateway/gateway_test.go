// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"testing"

	"github.com/polyahub/gate64/internal/nat64"
)

// fakeDevice hands out queued packets, then reports the device as closed.
type fakeDevice struct {
	in, out [][]byte
}

func (d *fakeDevice) Read(p []byte) (int, error) {
	if len(d.in) == 0 {
		return 0, os.ErrClosed
	}
	n := copy(p, d.in[0])
	d.in = d.in[1:]
	return n, nil
}

func (d *fakeDevice) Write(p []byte) (int, error) {
	d.out = append(d.out, append([]byte(nil), p...))
	return len(p), nil
}

var (
	boom   = netip.MustParseAddr("2001:db8:1::66")
	client = netip.MustParseAddr("2001:db8:1::10")
	remote = netip.MustParseAddr("64:ff9b::203.0.113.7")
)

// panicMapper stands for a bug in the translation path: it panics for one
// client.
type panicMapper struct{}

func (panicMapper) Map6(a netip.Addr, create bool) (netip.Addr, error) {
	if a == boom {
		panic("boom")
	}
	return netip.MustParseAddr("198.18.0.2"), nil
}

func (panicMapper) Map4(netip.Addr) (netip.Addr, bool) { return netip.Addr{}, false }

// udp6 builds an IPv6 UDP datagram from src to remote.
func udp6(src netip.Addr) []byte {
	p := make([]byte, 40+8+4)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], 12)
	p[6], p[7] = 17, 64
	s, d := src.As16(), remote.As16()
	copy(p[8:], s[:])
	copy(p[24:], d[:])
	binary.BigEndian.PutUint16(p[40:], 40000)
	binary.BigEndian.PutUint16(p[42:], 53)
	binary.BigEndian.PutUint16(p[44:], 12)
	copy(p[48:], "ping")
	return p
}

func TestForwardSurvivesPanics(t *testing.T) {
	stats := new(nat64.Stats)
	tr, err := nat64.New(nat64.Config{
		Prefix: nat64.WellKnownPrefix,
		Pool4:  netip.MustParsePrefix("198.18.0.0/16"),
		Addr4:  netip.MustParseAddr("198.18.0.1"),
		Addr6:  netip.MustParseAddr("64:ff9b::198.18.0.1"),
	}, panicMapper{}, stats)
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{log: slog.New(slog.NewTextHandler(io.Discard, nil)), stats: stats, tr: tr}
	g.fwReady.Store(true)
	dev := &fakeDevice{in: [][]byte{udp6(boom), udp6(boom), udp6(client)}}
	if err := g.forward(dev); err != nil {
		t.Fatal(err)
	}
	if n := stats.Dropped(nat64.DropInternal); n != 2 {
		t.Fatalf("internal_error counter %d, want 2", n)
	}
	if len(dev.out) != 1 || len(dev.out[0]) < 20 || dev.out[0][0]>>4 != 4 {
		t.Fatalf("the packet after the panics was not translated: %d packets out", len(dev.out))
	}
}

// Without the firewall table there is no whitelist and no masquerading:
// nothing is translated.
func TestForwardFailsClosed(t *testing.T) {
	stats := new(nat64.Stats)
	tr, err := nat64.New(nat64.Config{
		Prefix: nat64.WellKnownPrefix,
		Pool4:  netip.MustParsePrefix("198.18.0.0/16"),
		Addr4:  netip.MustParseAddr("198.18.0.1"),
		Addr6:  netip.MustParseAddr("64:ff9b::198.18.0.1"),
	}, panicMapper{}, stats)
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{log: slog.New(slog.NewTextHandler(io.Discard, nil)), stats: stats, tr: tr}
	dev := &fakeDevice{in: [][]byte{udp6(client), udp6(client)}}
	if err := g.forward(dev); err != nil {
		t.Fatal(err)
	}
	if len(dev.out) != 0 || stats.Dropped(nat64.DropNoFirewall) != 2 {
		t.Fatalf("%d packets translated, %d counted as firewall_missing; want 0 and 2", len(dev.out), stats.Dropped(nat64.DropNoFirewall))
	}
}
