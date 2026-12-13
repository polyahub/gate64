// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

var testSettings = Settings{
	Table:    "gate64",
	TunName:  "nat64",
	Prefix:   pfx("64:ff9b::/96"),
	Pool4:    pfx("198.18.0.0/16"),
	MSSClamp: true,
	DNSPort:  53,
}

func TestNormalize(t *testing.T) {
	p := Policy{
		Enabled: true,
		IPv6: []netip.Prefix{
			pfx("2001:db8:1::/64"),
			pfx("2001:db8:1::5/128"), // covered by the /64
			pfx("2001:db8:2::1/128"),
			pfx("2001:db8:2::1/128"), // duplicate
			pfx("2001:db8:3::77/48"), // host bits set
		},
		MACs: []net.HardwareAddr{mac("52:54:00:00:00:01"), mac("52:54:00:00:00:01")},
		Binds: []Bind{
			{mac("52:54:00:00:00:01"), pfx("2001:db8:9::/64")},   // MAC already admitted
			{mac("52:54:00:00:00:02"), pfx("2001:db8:1::9/128")}, // IPv6 already admitted
			{mac("52:54:00:00:00:03"), pfx("2001:db8:a::/64")},
			{mac("52:54:00:00:00:03"), pfx("2001:db8:a::1/128")}, // covered
			{mac("52:54:00:00:00:04"), pfx("2001:db8:a::1/128")},
		},
	}
	n := Normalize(p)
	got := func(ps []netip.Prefix) string {
		var s []string
		for _, p := range ps {
			s = append(s, p.String())
		}
		return strings.Join(s, " ")
	}
	if g := got(n.IPv6); g != "2001:db8:1::/64 2001:db8:2::1/128 2001:db8:3::/48" {
		t.Errorf("IPv6 = %s", g)
	}
	if len(n.MACs) != 1 {
		t.Errorf("MACs = %v", n.MACs)
	}
	var binds []string
	for _, b := range n.Binds {
		binds = append(binds, b.MAC.String()+"."+b.Prefix.String())
	}
	if g := strings.Join(binds, " "); g != "52:54:00:00:00:03.2001:db8:a::/64 52:54:00:00:00:04.2001:db8:a::1/128" {
		t.Errorf("Binds = %s", g)
	}
}

func TestRenderPolicy(t *testing.T) {
	s := RenderPolicy(testSettings, Policy{
		Enabled: true,
		IPv6:    []netip.Prefix{pfx("2001:db8::1/128"), pfx("2001:db8:1::/64")},
		MACs:    []net.HardwareAddr{mac("52:54:00:AA:BB:CC")},
		Binds:   []Bind{{mac("02:00:00:00:00:01"), pfx("2001:db8:2::/64")}},
	})
	want := `flush set inet gate64 allow6
flush set inet gate64 allowmac
flush set inet gate64 allowbind
add element inet gate64 allow6 { 2001:db8::1, 2001:db8:1::/64 }
add element inet gate64 allowmac { 52:54:00:aa:bb:cc }
add element inet gate64 allowbind { 02:00:00:00:00:01 . 2001:db8:2::/64 }
flush chain inet gate64 guard
add rule inet gate64 guard jump acl
`
	if s != want {
		t.Errorf("RenderPolicy:\n%s\nwant:\n%s", s, want)
	}
	disabled := RenderPolicy(testSettings, Policy{})
	if strings.Contains(disabled, "jump acl") || strings.Contains(disabled, "add element") {
		t.Errorf("disabled empty policy rendered rules:\n%s", disabled)
	}
}

func TestRenderSetup(t *testing.T) {
	s := RenderSetup(testSettings, Policy{Enabled: true})
	for _, want := range []string{
		"delete table inet gate64",
		"ip6 daddr 64:ff9b::/96 jump guard",
		`iifname "nat64" ct state established,related accept`,
		`oifname "nat64" meta nfproto ipv4 counter drop`,
		`oifname != "nat64" ip saddr 198.18.0.0/16 masquerade`,
		"th dport 53 jump guard",
		"tcp option maxseg size set rt mtu",
		"add rule inet gate64 guard jump acl",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("setup script lacks %q", want)
		}
	}
	ws := testSettings
	ws.WAN = "eth0"
	ws.MSSClamp = false
	ws.DNSPort = 0
	s = RenderSetup(ws, Policy{})
	if !strings.Contains(s, `oifname "eth0" ip saddr 198.18.0.0/16 masquerade`) || strings.Contains(s, "maxseg") || strings.Contains(s, "dport") {
		t.Errorf("WAN/no-clamp/no-DNS setup wrong:\n%s", s)
	}
}

func TestParseSetJSON(t *testing.T) {
	data := `{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {"family": "inet", "name": "denied", "table": "gate64",
"type": ["ether_addr", "ipv6_addr"], "elem": [{"elem": {"val": {"concat": ["52:54:00:aa:bb:cc", "2001:db8::5"]}, "timeout": 1800, "expires": 1799}}]}}]}`
	els, err := parseSetJSON([]byte(data))
	if err != nil || len(els) != 1 || len(els[0].vals) != 2 || els[0].vals[1] != "2001:db8::5" || els[0].expires != 1799*time.Second {
		t.Fatalf("parse = %+v, %v", els, err)
	}
	data = `{"nftables": [{"set": {"name": "denied6", "elem": [{"elem": {"val": "2001:db8::6", "expires": 10}}, "2001:db8::7"]}}]}`
	els, err = parseSetJSON([]byte(data))
	if err != nil || len(els) != 2 || els[0].vals[0] != "2001:db8::6" || els[1].vals[0] != "2001:db8::7" {
		t.Fatalf("parse = %+v, %v", els, err)
	}
}

// TestNftLoads checks the generated scripts with the real nft binary in a
// throwaway network namespace. It needs root and is skipped otherwise.
func TestNftLoads(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not installed")
	}
	p := Policy{
		Enabled: true,
		IPv6:    []netip.Prefix{pfx("2001:db8:1::/64"), pfx("2001:db8:1::5/128")},
		MACs:    []net.HardwareAddr{mac("52:54:00:00:00:01")},
		Binds: []Bind{
			{mac("52:54:00:00:00:03"), pfx("2001:db8:a::/64")},
			{mac("52:54:00:00:00:03"), pfx("2001:db8:a::1/128")},
		},
	}
	script := RenderSetup(testSettings, p) + RenderPolicy(testSettings, p)
	cmd := exec.Command("unshare", "--net", "sh", "-c", "nft -f - && nft list table inet gate64")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("nft rejected the ruleset: %v\n%s\n--- script:\n%s", err, out, script)
	}
	if !strings.Contains(string(out), "52:54:00:00:00:03 . 2001:db8:a::/64") {
		t.Errorf("binding missing from loaded table:\n%s", out)
	}
}

func TestPolicyAllows(t *testing.T) {
	p := Policy{
		Enabled: true,
		IPv6:    []netip.Prefix{pfx("2001:db8:1::/64")},
		MACs:    []net.HardwareAddr{mac("52:54:00:00:00:01")},
		Binds:   []Bind{{mac("52:54:00:00:00:02"), pfx("2001:db8:2::5/128")}},
	}
	cases := []struct {
		ip   string
		mac  string
		want bool
	}{
		{"2001:db8:1::99", "", true},
		{"2001:db8:9::1", "52:54:00:00:00:01", true},
		{"2001:db8:9::1", "", false},
		{"2001:db8:2::5", "52:54:00:00:00:02", true},
		{"2001:db8:2::6", "52:54:00:00:00:02", false},
		{"2001:db8:2::5", "52:54:00:00:00:03", false},
	}
	for _, c := range cases {
		var m net.HardwareAddr
		if c.mac != "" {
			m = mac(c.mac)
		}
		if got := p.Allows(netip.MustParseAddr(c.ip), m); got != c.want {
			t.Errorf("Allows(%s, %s) = %v", c.ip, c.mac, got)
		}
	}
	if !(Policy{}).Allows(netip.MustParseAddr("2001:db8::1"), nil) {
		t.Error("disabled policy refused a client")
	}
}
