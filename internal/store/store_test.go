// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/polyahub/gate64/internal/firewall"
	"github.com/polyahub/gate64/internal/i18n"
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

// Anyone who reaches the login page can make failed logins: their user
// names are cut, and they cannot push real changes out of the audit log.
func TestFailedLogins(t *testing.T) {
	s, path, _ := open(t)
	for range 3 {
		s.Record(admin, "whitelist.add", i18n.Text{EN: "a real change"})
	}
	huge := strings.Repeat("x", 1<<20) + "\n\x1b[31m"
	for range maxFailedLogins + 50 {
		s.Record(Actor{User: huge, Remote: "192.0.2.9"}, ActionLoginFail, i18n.T("login failed", "登录失败"))
	}
	fails, real := 0, 0
	for _, e := range s.AuditLog() {
		if n := utf8.RuneCountInString(e.User); n > maxActorName {
			t.Fatalf("stored a user name of %d characters", n)
		}
		if strings.ContainsAny(e.User, "\n\x1b") {
			t.Fatalf("control characters in %q", e.User)
		}
		switch e.Action {
		case ActionLoginFail:
			fails++
		case "whitelist.add":
			real++
		}
	}
	if fails != maxFailedLogins || real != 3 {
		t.Fatalf("%d failed logins and %d real changes kept, want %d and 3", fails, real, maxFailedLogins)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() > 64<<10 {
		t.Fatalf("state file: %v, %d bytes", err, fi.Size())
	}
}

// State files written by older versions may hold huge user names.
func TestAuditNamesCutOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	old := state{Version: 1, ACLEnabled: true, Audit: []AuditEntry{
		{Time: time.Now(), User: strings.Repeat("y", 5000), Remote: "192.0.2.9", Action: ActionLoginFail},
	}}
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCountInString(s.AuditLog()[0].User); n != maxActorName {
		t.Fatalf("loaded user name has %d characters, want %d", n, maxActorName)
	}
}

func TestActorName(t *testing.T) {
	for in, want := range map[string]string{
		"admin":                 "admin",
		"a\tb\x00c":             "a b c",
		strings.Repeat("张", 70): strings.Repeat("张", 63) + "…",
	} {
		if got := ActorName(in); got != want {
			t.Errorf("ActorName(%q) = %q, want %q", in, got, want)
		}
	}
}

// Messages and audit details come in English and Chinese.
func TestBilingualMessages(t *testing.T) {
	s, _, _ := open(t)
	_, err := Normalize(Input{IPv6: "nonsense"})
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Msg.EN != "invalid IPv6 address or prefix: nonsense" || ve.Msg.ZH != "无效的 IPv6 地址或前缀：nonsense" {
		t.Errorf("validation error: %#v", err)
	}
	if err.Error() != ve.Msg.EN {
		t.Errorf("Error() = %q", err.Error())
	}
	added, _, err := s.Add([]Input{{IPv6: "2001:db8::1", Note: "web"}}, admin)
	if err != nil {
		t.Fatal(err)
	}
	off := false
	if _, err := s.Update(added[0].ID, Input{IPv6: "2001:db8::1", Note: "web", Enabled: &off}, admin); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Add([]Input{{IPv6: "2001:db8::2"}, {MAC: "52:54:00:00:00:01"}}, admin); err != nil {
		t.Fatal(err)
	}
	_, err = s.Update(added[0].ID, Input{IPv6: "2001:db8::2"}, admin)
	if !errors.As(err, &ve) || ve.Msg.EN != "the same rule exists already (IPv6 2001:db8::2)" || ve.Msg.ZH != "已存在相同的规则（IPv6 2001:db8::2）" {
		t.Errorf("duplicate: %#v", err)
	}
	log := s.AuditLog()
	want := []struct{ action, en, zh string }{
		{"whitelist.import", "imported 2 rules", "批量导入 2 条规则"},
		{"whitelist.update", "IPv6 2001:db8::1 (web) → IPv6 2001:db8::1 (web) [disabled]", "IPv6 2001:db8::1（web） → IPv6 2001:db8::1（web） [停用]"},
		{"whitelist.add", "IPv6 2001:db8::1 (web)", "IPv6 2001:db8::1（web）"},
	}
	if len(log) != len(want) {
		t.Fatalf("audit log: %+v", log)
	}
	for i, w := range want {
		if e := log[i]; e.Action != w.action || e.Detail != w.en || e.DetailZH != w.zh {
			t.Errorf("audit entry %d: %q %q %q, want %q %q %q", i, e.Action, e.Detail, e.DetailZH, w.action, w.en, w.zh)
		}
	}
	// A detail without Chinese words is stored once.
	s.Record(admin, "login", i18n.T("", ""))
	if e := s.AuditLog()[0]; e.Detail != "" || e.DetailZH != "" {
		t.Errorf("empty detail: %+v", e)
	}
}

func TestAuditCap(t *testing.T) {
	s, _, _ := open(t)
	for range maxAudit + 10 {
		s.Record(admin, "login", i18n.Text{EN: "ok"})
	}
	if n := len(s.AuditLog()); n != maxAudit {
		t.Fatalf("audit log has %d entries", n)
	}
}

func TestPolicyVersion(t *testing.T) {
	s, _, _ := open(t)
	_, v0 := s.PolicyVersion()
	if _, _, err := s.Add([]Input{{IPv6: "2001:db8::1"}}, admin); err != nil {
		t.Fatal(err)
	}
	p, v1 := s.PolicyVersion()
	if v1 == v0 || len(p.IPv6) != 1 {
		t.Fatalf("version %d -> %d after a change, policy %+v", v0, v1, p)
	}
	if _, _, err := s.Add([]Input{{IPv6: "not an address"}}, admin); err == nil {
		t.Fatal("invalid input accepted")
	}
	if _, v2 := s.PolicyVersion(); v2 != v1 {
		t.Fatal("version changed without a committed change")
	}
}
