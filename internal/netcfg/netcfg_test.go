// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package netcfg

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestRouteConflicts runs in a throwaway network namespace. It needs root.
func TestRouteConflicts(t *testing.T) {
	if os.Getenv("GATE64_TEST_NETNS") == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		for _, c := range []string{"ip", "unshare"} {
			if _, err := exec.LookPath(c); err != nil {
				t.Skip(c + " not installed")
			}
		}
		cmd := exec.Command("unshare", "--net", os.Args[0], "-test.run=^TestRouteConflicts$", "-test.v")
		cmd.Env = append(os.Environ(), "GATE64_TEST_NETNS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	for _, args := range [][]string{
		{"link", "add", "d0", "type", "veth", "peer", "name", "d1"},
		{"link", "set", "d0", "up"},
		{"addr", "add", "198.18.5.1/24", "dev", "d0"},
		{"route", "add", "10.96.0.0/11", "dev", "d0"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	got, err := RouteConflicts(netip.MustParsePrefix("198.18.0.0/16"), "nat64")
	if err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(got, ", "); !strings.Contains(all, "198.18.5.0/24 dev d0") || !strings.Contains(all, "local 198.18.5.1 dev d0") {
		t.Errorf("conflicts of 198.18.0.0/16: %q", all)
	}
	// A broader route is no conflict, nor are routes on the device itself.
	for _, c := range []struct{ p, dev string }{{"10.96.0.0/16", "nat64"}, {"198.18.5.0/24", "d0"}} {
		if got, err := RouteConflicts(netip.MustParsePrefix(c.p), c.dev); err != nil || len(got) != 0 {
			t.Errorf("conflicts of %s for %s: %q %v", c.p, c.dev, got, err)
		}
	}
}
