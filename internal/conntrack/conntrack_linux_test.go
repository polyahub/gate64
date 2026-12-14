// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package conntrack

import (
	"encoding/binary"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestDeleteBySource creates connections in a throwaway network namespace
// and deletes those of one source address. It needs root.
func TestDeleteBySource(t *testing.T) {
	if os.Getenv("GATE64_TEST_NETNS") == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		for _, c := range []string{"nft", "unshare", "ip"} {
			if _, err := exec.LookPath(c); err != nil {
				t.Skip(c + " not installed")
			}
		}
		cmd := exec.Command("unshare", "--net", os.Args[0], "-test.run=^TestDeleteBySource$", "-test.v")
		cmd.Env = append(os.Environ(), "GATE64_TEST_NETNS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader("table inet t {\n\tchain out {\n\t\ttype filter hook output priority 0; policy accept;\n\t\tct state new counter\n\t}\n}\n")
	if out, err := nft.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
	// Fixed source ports: ephemeral ones repeat, and a repeated 5-tuple is
	// one connection.
	send := func(src string, port int) {
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(src), Port: port}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9})
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("x"))
		c.Close()
	}
	// Enough connections for the dump to take several reads.
	for i := range 2000 {
		send("127.0.0.2", 20000+i)
	}
	for i := range 1000 {
		send("127.0.0.3", 30000+i)
	}

	count := func(src string) int {
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		n := 0
		if err := c.dump(func(e entry) {
			if e.src == netip.MustParseAddr(src) {
				n++
			}
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if a, b := count("127.0.0.2"), count("127.0.0.3"); a != 2000 || b != 1000 {
		t.Fatalf("connections before: %d from 127.0.0.2, %d from 127.0.0.3; want 2000 and 1000", a, b)
	}
	n, err := DeleteBySource([]netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("2001:db8::1")})
	if err != nil || n != 2000 {
		t.Fatalf("DeleteBySource: %d, %v; want 2000", n, err)
	}
	if a, b := count("127.0.0.2"), count("127.0.0.3"); a != 0 || b != 1000 {
		t.Fatalf("connections after: %d from 127.0.0.2, %d from 127.0.0.3; want 0 and 1000", a, b)
	}
	if n, err := DeleteBySource(nil); n != 0 || err != nil {
		t.Fatalf("DeleteBySource(nil): %d, %v", n, err)
	}
}

// Malformed netlink data must not crash the parser.
func TestParseGarbage(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for range 20000 {
		b := make([]byte, r.Intn(64))
		r.Read(b)
		if len(b) >= 4 && r.Intn(2) == 0 {
			binary.NativeEndian.PutUint16(b, uint16(r.Intn(len(b)+8)))
			binary.NativeEndian.PutUint16(b[2:], uint16(r.Intn(4)))
		}
		parseEntry(b)
	}
}
