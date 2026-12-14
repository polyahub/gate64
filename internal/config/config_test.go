// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDefaults(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr4.String() != "198.18.0.1" || c.Addr6.String() != "64:ff9b::c612:1" {
		t.Errorf("derived addresses %s %s", c.Addr4, c.Addr6)
	}
	if c.AdminListen != "127.0.0.1:8064" {
		t.Errorf("admin listens on %s by default", c.AdminListen)
	}
	if c.DNS64Port() != 0 {
		t.Error("DNS64 enabled by default")
	}
}

func TestParse(t *testing.T) {
	c, err := Parse(strings.NewReader(`
# comment
tun_name = gw64
prefix = 2001:db8:64::/96
pool4 = 10.200.0.0/16
allow_private_ipv4 = yes
deny_ipv4 = 203.0.113.0/24, 198.51.100.7
mapping_reuse_after = 6h
wan_interface = eth0
mss_clamp = no
admin_listen = [::]:9000
state_dir = /tmp/gate64
dns64_listen = [2001:db8::1]:53 [2001:db8::2]:53
dns64_upstream = 8.8.8.8, 1.1.1.1:53
dns64_exclude = ::/0, 2001:db8::1
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.TunName != "gw64" || c.Prefix.String() != "2001:db8:64::/96" || !c.AllowPrivateIPv4 || c.MSSClamp {
		t.Errorf("unexpected values: %+v", c)
	}
	if len(c.DenyIPv4) != 2 || c.DenyIPv4[1] != netip.MustParsePrefix("198.51.100.7/32") {
		t.Errorf("deny_ipv4 = %v", c.DenyIPv4)
	}
	if c.MappingReuseAfter != 6*time.Hour || c.DNS64Port() != 53 {
		t.Errorf("reuse %v dns port %d", c.MappingReuseAfter, c.DNS64Port())
	}
	if c.DNS64Upstream[0] != "8.8.8.8:53" || c.DNS64Upstream[1] != "1.1.1.1:53" {
		t.Errorf("upstreams %v", c.DNS64Upstream)
	}
	if len(c.DNS64Exclude) != 2 || c.DNS64Exclude[0] != netip.MustParsePrefix("::/0") || c.DNS64Exclude[1] != netip.MustParsePrefix("2001:db8::1/128") {
		t.Errorf("dns64_exclude = %v", c.DNS64Exclude)
	}
	if c.Addr6 != netip.MustParseAddr("2001:db8:64::10.200.0.1") {
		t.Errorf("Addr6 = %s", c.Addr6)
	}
}

func TestInvalid(t *testing.T) {
	for _, s := range []string{
		"bogus = 1",
		"prefix = 64:ff9b::/95",
		"pool4 = 2001:db8::/64",
		"pool4 = 127.0.0.0/16",
		"pool4 = 10.0.0.1/16",
		"tun_name = bad/name",
		"tun_mtu = 100",
		"ipv4_addr = 10.0.0.1",
		"admin_listen = nonsense",
		"state_dir = relative",
		"dns64_listen = 0.0.0.0:53",
		"dns64_listen = [::]:53",
		"ipv6_addr = ::",
		"ipv6_addr = ff02::1",
		"ipv6_addr = fe80::1",
		"ipv6_addr = 64:ff9b::808:808", // would stand for 8.8.8.8
		"mapping_reuse_after = 2m",
		"admin_hostnames = gw.example, bad_name",
		"admin_hostnames = *.example",
		"dns64_listen = :53",
		"dns64_exclude = 10.0.0.0/8",
		"dns64_exclude = 2001:db8::/129",
		"dns64_listen = [::1]:53 [::2]:5353",
		"admin_tls_cert = /x.pem",
		"mss_clamp = maybe",
		"nft_table = filter",
		"nft_table = 64gw",
		"new_sources_per_mac = -1",
		"max_mappings_per_64 = -5",
		"max_mappings_per_64 = lots",
		"pool4 = 10.0.0.0/16\npool4 = 10.1.0.0/16",
		"no equals sign",
		"allow_private_ipv4 = yes", // with the Well-Known Prefix
	} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
