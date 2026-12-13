// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/polyahub/gate64/internal/firewall"
)

var admin = Actor{User: "admin", Remote: "127.0.0.1"}

func open(t *testing.T) (*Store, string, *[]firewall.Policy) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	var applied []firewall.Policy
	s, err := Open(path, func(p firewall.Policy) error {
		applied = append(applied, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, path, &applied
}

func TestNormalize(t *testing.T) {
	good := []struct{ in, ipv6, mac string }{
		{"2001:DB8::1", "2001:db8::1", ""},
		{"2001:db8::1/128", "2001:db8::1", ""},
		{"2001:db8:0:1::7/64", "2001:db8:0:1::/64", ""},
		{"fd00::/8", "fd00::/8", ""},
	}
	for _, g := range good {
		n, err := Normalize(Input{IPv6: g.in})
		if err != nil || n.IPv6 != g.ipv6 {
			t.Errorf("Normalize(%q) = %q, %v", g.in, n.IPv6, err)
		}
	}
	for _, m := range []string{"52:54:00:AA:BB:CC", "52-54-00-aa-bb-cc", "5254.00aa.bbcc"} {
		n, err := Normalize(Input{MAC: m})
		if err != nil || n.MAC != "52:54:00:aa:bb:cc" {
			t.Errorf("Normalize(MAC %q) = %q, %v", m, n.MAC, err)
		}
	}
	bad := []Input{
		{},
		{IPv6: "10.0.0.1"},
		{IPv6: "::ffff:10.0.0.1"},
		{IPv6: "fe80::1"},
		{IPv6: "fe80::1%eth0"},
		{IPv6: "ff02::1"},
		{IPv6: "not-an-address"},
		{MAC: "01:00:5e:00:00:01"}, // multicast
		{MAC: "ff:ff:ff:ff:ff:ff"},
		{MAC: "00:00:00:00:00:00"},
		{MAC: "52:54:00:aa:bb"},
		{MAC: "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01"}, // InfiniBand
		{IPv6: "2001:db8::1", Note: strings.Repeat("x", 201)},
	}
	for _, b := range bad {
		if _, err := Normalize(b); err == nil {
			t.Errorf("Normalize(%+v) succeeded", b)
		} else {
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Errorf("Normalize(%+v): error %v is not a ValidationError", b, err)
			}
		}
	}
}

func TestAddUpdateDeletePersist(t *testing.T) {
	s, path, applied := open(t)
	if !s.ACLEnabled() {
		t.Fatal("ACL disabled by default")
	}
	added, skipped, err := s.Add([]Input{
		{IPv6: "2001:db8:1::/64", Note: "vm subnet"},
		{MAC: "52:54:00:00:00:01"},
		{IPv6: "2001:db8:2::5", MAC: "52:54:00:00:00:02"},
	}, admin)
	if err != nil || len(added) != 3 || len(skipped) != 0 {
		t.Fatalf("Add = %v %v %v", added, skipped, err)
	}
	p := (*applied)[len(*applied)-1]
	if !p.Enabled || len(p.IPv6) != 1 || len(p.MACs) != 1 || len(p.Binds) != 1 {
		t.Fatalf("policy = %+v", p)
	}
	// Duplicates are skipped.
	if a, sk, err := s.Add([]Input{{IPv6: "2001:DB8:1::/64"}}, admin); err != nil || len(a) != 0 || len(sk) != 1 {
		t.Fatalf("duplicate add = %v %v %v", a, sk, err)
	}
	// Disable the binding.
	off := false
	e, err := s.Update(added[2].ID, Input{IPv6: "2001:db8:2::5", MAC: "52:54:00:00:00:02", Enabled: &off}, admin)
	if err != nil || e.Enabled {
		t.Fatalf("Update = %+v %v", e, err)
	}
	if p := (*applied)[len(*applied)-1]; len(p.Binds) != 0 {
		t.Fatal("disabled binding still in policy")
	}
	// Updating into a duplicate fails.
	if _, err := s.Update(added[1].ID, Input{IPv6: "2001:db8:1::/64"}, admin); err == nil {
		t.Fatal("update into duplicate accepted")
	}
	if err := s.Delete(added[0].ID, admin); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("nope", admin); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete(unknown) = %v", err)
	}
	if err := s.SetACLEnabled(false, admin); err != nil {
		t.Fatal(err)
	}

	r, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.ACLEnabled() || len(r.Entries()) != 2 {
		t.Fatalf("reloaded state: acl=%v entries=%d", r.ACLEnabled(), len(r.Entries()))
	}
	log := r.AuditLog()
	if len(log) != 4 || log[0].Action != "acl.disable" || log[len(log)-1].Action != "whitelist.import" {
		t.Fatalf("audit log = %+v", log)
	}
}

func TestApplyFailureKeepsState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	fail := false
	s, err := Open(path, func(firewall.Policy) error {
		if fail {
			return errors.New("nft broke")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Add([]Input{{IPv6: "2001:db8::1"}}, admin); err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, _, err := s.Add([]Input{{IPv6: "2001:db8::2"}}, admin); err == nil {
		t.Fatal("add succeeded although the firewall failed")
	}
	if len(s.Entries()) != 1 {
		t.Fatal("state changed although the firewall failed")
	}
	r, _ := Open(path, nil)
	if len(r.Entries()) != 1 {
		t.Fatal("file changed although the firewall failed")
	}
}

func TestBatchIsAtomic(t *testing.T) {
	s, _, _ := open(t)
	if _, _, err := s.Add([]Input{{IPv6: "2001:db8::1"}, {IPv6: "bogus"}}, admin); err == nil {
		t.Fatal("batch with an invalid entry accepted")
	}
	if len(s.Entries()) != 0 {
		t.Fatal("partial batch stored")
	}
}

func TestAuditCap(t *testing.T) {
	s, _, _ := open(t)
	for range maxAudit + 10 {
		s.Record(admin, "login", "ok")
	}
	if n := len(s.AuditLog()); n != maxAudit {
		t.Fatalf("audit log has %d entries", n)
	}
}
