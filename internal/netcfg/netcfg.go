// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package netcfg configures links, routes and sysctls with iproute2.
// Only canonical values produced by the netip package and validated
// interface names are ever passed to commands, and no shell is involved.
package netcfg

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var ifNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

// ValidIfName reports whether s is an acceptable Linux interface name.
func ValidIfName(s string) bool { return ifNameRE.MatchString(s) && s != "." && s != ".." }

func run(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// LinkUp sets the MTU of dev and brings it up.
func LinkUp(dev string, mtu int) error {
	if !ValidIfName(dev) {
		return fmt.Errorf("invalid interface name %q", dev)
	}
	// No IPv6 link-local address on the device: the kernel would otherwise
	// send router solicitations and MLD reports into the translator. Fails
	// harmlessly when IPv6 is disabled.
	_, _ = run("ip", "link", "set", "dev", dev, "addrgenmode", "none")
	_, err := run("ip", "link", "set", "dev", dev, "mtu", strconv.Itoa(mtu), "up")
	return err
}

func family(p netip.Prefix) string {
	if p.Addr().Is4() {
		return "-4"
	}
	return "-6"
}

// ReplaceRoute routes prefix p to dev.
func ReplaceRoute(dev string, p netip.Prefix) error {
	if !ValidIfName(dev) {
		return fmt.Errorf("invalid interface name %q", dev)
	}
	_, err := run("ip", family(p), "route", "replace", p.Masked().String(), "dev", dev)
	return err
}

// RouteConflicts lists the routes of the main and local tables that lie
// inside prefix p (or equal it) on another device than dev: gate64's route
// for p would replace them, or they would take part of p away from dev.
// Broader routes, such as a default route, are no conflict.
func RouteConflicts(p netip.Prefix, dev string) ([]string, error) {
	out, err := run("ip", "-j", family(p), "route", "show", "table", "all")
	if err != nil {
		return nil, err
	}
	var routes []struct {
		Dst   string `json:"dst"`
		Dev   string `json:"dev"`
		Type  string `json:"type"`
		Table string `json:"table"`
	}
	if err := json.Unmarshal(out, &routes); err != nil {
		return nil, fmt.Errorf("ip route: %w", err)
	}
	p = p.Masked()
	var conflicts []string
	for _, r := range routes {
		if r.Dst == "default" || r.Dev == dev || (r.Table != "" && r.Table != "main" && r.Table != "local") {
			continue
		}
		rp, err := netip.ParsePrefix(r.Dst)
		if err != nil {
			a, aerr := netip.ParseAddr(r.Dst)
			if aerr != nil {
				continue
			}
			rp = netip.PrefixFrom(a, a.BitLen())
		}
		if rp.Bits() >= p.Bits() && p.Contains(rp.Addr()) {
			desc := r.Dst
			if r.Type != "" && r.Type != "unicast" {
				desc = r.Type + " " + desc
			}
			if r.Dev != "" {
				desc += " dev " + r.Dev
			}
			conflicts = append(conflicts, desc)
		}
	}
	return conflicts, nil
}

// DeleteRoute removes the route of prefix p via dev.
func DeleteRoute(dev string, p netip.Prefix) error {
	if !ValidIfName(dev) {
		return fmt.Errorf("invalid interface name %q", dev)
	}
	_, err := run("ip", family(p), "route", "del", p.Masked().String(), "dev", dev)
	return err
}

// Sysctl paths for IP forwarding.
const (
	ForwardIPv4 = "/proc/sys/net/ipv4/ip_forward"
	ForwardIPv6 = "/proc/sys/net/ipv6/conf/all/forwarding"
)

// EnableSysctl writes "1" to a sysctl file unless it is already set. It
// reports whether the value was changed.
func EnableSysctl(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(b)) == "1" {
		return false, nil
	}
	return true, os.WriteFile(path, []byte("1\n"), 0o644)
}

// Neighbors returns the link-layer addresses of IPv6 neighbors known to
// the kernel, keyed by IPv6 address.
func Neighbors() (map[netip.Addr]string, error) {
	out, err := run("ip", "-6", "-j", "neigh", "show")
	if err != nil {
		return nil, err
	}
	var list []struct {
		Dst    string `json:"dst"`
		LLAddr string `json:"lladdr"`
	}
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, err
	}
	m := make(map[netip.Addr]string, len(list))
	for _, n := range list {
		a, err := netip.ParseAddr(n.Dst)
		if err != nil || n.LLAddr == "" {
			continue
		}
		m[a] = strings.ToLower(n.LLAddr)
	}
	return m, nil
}

// LinkMTU returns the MTU of dev.
func LinkMTU(dev string) (int, error) {
	if !ValidIfName(dev) {
		return 0, fmt.Errorf("invalid interface name %q", dev)
	}
	b, err := os.ReadFile("/sys/class/net/" + dev + "/mtu")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}
