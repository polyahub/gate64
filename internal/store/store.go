// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package store persists the client whitelist and the audit log.
//
// Every change is first applied to the firewall and only then written to
// disk, so the stored state never claims a whitelist that is not enforced.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/polyahub/gate64/internal/firewall"
	"github.com/polyahub/gate64/internal/fsutil"
	"github.com/polyahub/gate64/internal/i18n"
)

const (
	maxNote  = 200
	maxAudit = 1000
	// Failed logins can be written by anyone who reaches the login page:
	// they only displace each other beyond this many entries.
	maxFailedLogins = 100
	maxActorName    = 64
	// MaxEntries bounds the whitelist size.
	MaxEntries = 10000
)

// Audit actions recorded by the admin backend.
const (
	ActionLogin     = "login"
	ActionLoginFail = "login.fail"
)

// ActorName makes a user name fit for the audit log and the service log:
// control characters become spaces and the name is cut to 64 characters.
// A failed login records whatever the client sent.
func ActorName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > maxActorName {
		s = string([]rune(s)[:maxActorName-1]) + "…"
	}
	return s
}

// Entry is one whitelist rule. IPv6 and MAC are optional, but at least one
// is set; when both are set the client must match both.
type Entry struct {
	ID        string    `json:"id"`
	IPv6      string    `json:"ipv6,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Note      string    `json:"note,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Kind describes which fields an entry matches on.
func (e Entry) Kind() string {
	switch {
	case e.IPv6 != "" && e.MAC != "":
		return "bind"
	case e.MAC != "":
		return "mac"
	default:
		return "ipv6"
	}
}

// Input is a whitelist rule as submitted by an administrator.
type Input struct {
	IPv6    string `json:"ipv6"`
	MAC     string `json:"mac"`
	Note    string `json:"note"`
	Enabled *bool  `json:"enabled"`
}

// AuditEntry records an administrative action.
type AuditEntry struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	Remote string    `json:"remote"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
	// DetailZH is the detail in Chinese, when it differs. Entries written
	// before there were two languages have Chinese in Detail.
	DetailZH string `json:"detail_zh,omitempty"`
}

// Actor identifies who performs a change.
type Actor struct {
	User   string
	Remote string
}

type state struct {
	Version    int          `json:"version"`
	ACLEnabled bool         `json:"acl_enabled"`
	Entries    []Entry      `json:"entries"`
	Audit      []AuditEntry `json:"audit"`
}

// ValidationError is returned for invalid administrator input; its message
// is meant to be shown to the administrator.
type ValidationError struct{ Msg i18n.Text }

func (e *ValidationError) Error() string { return e.Msg.EN }

// invalid returns a ValidationError of an English and a Chinese format.
func invalid(en, zh string, args ...any) error {
	return &ValidationError{Msg: i18n.T(en, zh, args...)}
}

// ErrNotFound is returned for unknown entry IDs.
var ErrNotFound = i18n.Errorf("no such rule", "规则不存在")

// Store holds the whitelist.
type Store struct {
	path  string
	apply func(firewall.Policy) error
	now   func() time.Time

	mu      sync.Mutex
	st      state
	version uint64 // counts committed changes
}

// Open loads the state file (a missing file yields an enabled, empty
// whitelist). apply is called with the new policy before any change is
// committed; it may be nil.
func Open(path string, apply func(firewall.Policy) error) (*Store, error) {
	s := &Store{path: path, apply: apply, now: time.Now}
	s.st = state{Version: 1, ACLEnabled: true}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(data, &s.st); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		// Re-validate what was loaded: the file may have been edited.
		for i, e := range s.st.Entries {
			n, err := normalize(Input{IPv6: e.IPv6, MAC: e.MAC, Note: e.Note})
			if err != nil {
				return nil, fmt.Errorf("%s: entry %s: %w", path, e.ID, err)
			}
			s.st.Entries[i].IPv6, s.st.Entries[i].MAC, s.st.Entries[i].Note = n.IPv6, n.MAC, n.Note
		}
		// Older versions stored failed-login user names in full.
		for i, a := range s.st.Audit {
			s.st.Audit[i].User, s.st.Audit[i].Remote = ActorName(a.User), ActorName(a.Remote)
		}
	}
	return s, nil
}

// SetApply sets the function called to enforce policy changes.
func (s *Store) SetApply(apply func(firewall.Policy) error) {
	s.mu.Lock()
	s.apply = apply
	s.mu.Unlock()
}

// Policy returns the firewall policy for the current state.
func (s *Store) Policy() firewall.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	return policyOf(&s.st)
}

// PolicyVersion returns the policy and a number that changes with every
// committed change, so that a caller can tell whether the policy changed
// meanwhile.
func (s *Store) PolicyVersion() (firewall.Policy, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return policyOf(&s.st), s.version
}

func policyOf(st *state) firewall.Policy {
	p := firewall.Policy{Enabled: st.ACLEnabled}
	for _, e := range st.Entries {
		if !e.Enabled {
			continue
		}
		var pf netip.Prefix
		if e.IPv6 != "" {
			pf = parsePrefix(e.IPv6)
		}
		var mac net.HardwareAddr
		if e.MAC != "" {
			mac, _ = net.ParseMAC(e.MAC)
		}
		switch {
		case pf.IsValid() && mac != nil:
			p.Binds = append(p.Binds, firewall.Bind{MAC: mac, Prefix: pf})
		case pf.IsValid():
			p.IPv6 = append(p.IPv6, pf)
		case mac != nil:
			p.MACs = append(p.MACs, mac)
		}
	}
	return p
}

// parsePrefix parses an address or prefix; a bare address is a /128.
func parsePrefix(s string) netip.Prefix {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen())
	}
	return netip.Prefix{}
}

var (
	linkLocal6 = netip.MustParsePrefix("fe80::/10")
	multicast6 = netip.MustParsePrefix("ff00::/8")
)

// normalize validates and canonicalizes an input.
func normalize(in Input) (Input, error) {
	out := Input{Enabled: in.Enabled}
	if v := strings.TrimSpace(in.IPv6); v != "" {
		if strings.Contains(v, "%") {
			return out, invalid("an IPv6 address cannot have a zone (%%): %s", "IPv6 地址不能包含接口区域（%%）：%s", v)
		}
		p := parsePrefix(v)
		if !p.IsValid() {
			return out, invalid("invalid IPv6 address or prefix: %s", "无效的 IPv6 地址或前缀：%s", v)
		}
		if !p.Addr().Is6() || p.Addr().Is4In6() {
			return out, invalid("not an IPv6 address: %s", "不是 IPv6 地址：%s", v)
		}
		p = p.Masked()
		if p.Bits() >= 10 && linkLocal6.Contains(p.Addr()) {
			return out, invalid("link-local addresses (fe80::/10) cannot use NAT64: %s", "链路本地地址（fe80::/10）无法使用 NAT64：%s", v)
		}
		if p.Bits() >= 8 && multicast6.Contains(p.Addr()) {
			return out, invalid("a multicast address cannot be a client: %s", "组播地址不能作为客户端：%s", v)
		}
		if p.Bits() == 128 {
			out.IPv6 = p.Addr().String()
		} else {
			out.IPv6 = p.String()
		}
	}
	if v := strings.TrimSpace(in.MAC); v != "" {
		m, err := net.ParseMAC(v)
		if err != nil || len(m) != 6 {
			return out, invalid("invalid MAC address: %s", "无效的 MAC 地址：%s", v)
		}
		if m[0]&1 == 1 {
			return out, invalid("a multicast or broadcast MAC address cannot be a client: %s", "组播/广播 MAC 地址不能作为客户端：%s", v)
		}
		if m.String() == "00:00:00:00:00:00" {
			return out, invalid("invalid MAC address: %s", "无效的 MAC 地址：%s", v)
		}
		out.MAC = m.String()
	}
	if out.IPv6 == "" && out.MAC == "" {
		return out, invalid("give an IPv6 address, a MAC address or both", "IPv6 地址和 MAC 地址至少填写一项")
	}
	note := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(in.Note))
	if utf8.RuneCountInString(note) > maxNote {
		return out, invalid("the note cannot be longer than %d characters", "备注不能超过 %d 个字符", maxNote)
	}
	out.Note = note
	return out, nil
}

// Normalize validates an input without storing it.
func Normalize(in Input) (Input, error) { return normalize(in) }

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// commit applies next to the firewall, persists it and makes it current.
// s.mu must be held.
func (s *Store) commit(next state) error {
	if s.apply != nil {
		if err := s.apply(policyOf(&next)); err != nil {
			return i18n.Errorf("applying the firewall rules failed: %v", "应用防火墙规则失败：%v", err)
		}
	}
	if err := s.save(&next); err != nil {
		if s.apply != nil {
			_ = s.apply(policyOf(&s.st)) // restore what is on disk
		}
		return i18n.Errorf("saving the whitelist failed: %v", "保存配置失败：%v", err)
	}
	s.st = next
	s.version++
	return nil
}

func (s *Store) save(st *state) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.path, data, 0o600)
}

// clone returns a deep copy of the current state. s.mu must be held.
func (s *Store) clone() state {
	n := s.st
	n.Entries = append([]Entry(nil), s.st.Entries...)
	n.Audit = append([]AuditEntry(nil), s.st.Audit...)
	return n
}

func (s *Store) audit(st *state, a Actor, action string, detail i18n.Text) {
	if action == ActionLoginFail {
		n, oldest := 0, -1
		for i, e := range st.Audit {
			if e.Action == ActionLoginFail {
				if oldest < 0 {
					oldest = i
				}
				n++
			}
		}
		if n >= maxFailedLogins {
			st.Audit = append(st.Audit[:oldest:oldest], st.Audit[oldest+1:]...)
		}
	}
	e := AuditEntry{Time: s.now().UTC(), User: ActorName(a.User), Remote: ActorName(a.Remote), Action: action, Detail: detail.EN}
	if detail.ZH != detail.EN {
		e.DetailZH = detail.ZH
	}
	st.Audit = append(st.Audit, e)
	if len(st.Audit) > maxAudit {
		st.Audit = append([]AuditEntry(nil), st.Audit[len(st.Audit)-maxAudit:]...)
	}
}

// describe names a rule in the audit log.
func describe(e Entry) i18n.Text {
	var parts []string
	if e.IPv6 != "" {
		parts = append(parts, "IPv6 "+e.IPv6)
	}
	if e.MAC != "" {
		parts = append(parts, "MAC "+e.MAC)
	}
	d := i18n.Text{EN: strings.Join(parts, " + ")}
	d.ZH = d.EN
	if e.Note != "" {
		d = i18n.T("%s (%s)", "%s（%s）", d, e.Note)
	}
	if !e.Enabled {
		d = i18n.T("%s [disabled]", "%s [停用]", d)
	}
	return d
}

func findDup(entries []Entry, in Input, skipID string) *Entry {
	for i := range entries {
		e := &entries[i]
		if e.ID != skipID && e.IPv6 == in.IPv6 && e.MAC == in.MAC {
			return e
		}
	}
	return nil
}

// Entries returns a copy of the whitelist.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.st.Entries...)
}

// ACLEnabled reports whether the whitelist is enforced.
func (s *Store) ACLEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.ACLEnabled
}

// AuditLog returns the audit log, newest first.
func (s *Store) AuditLog() []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]AuditEntry, len(s.st.Audit))
	for i, a := range s.st.Audit {
		out[len(out)-1-i] = a
	}
	return out
}

// Add adds whitelist entries atomically. Inputs that duplicate an existing
// rule are skipped and reported in skipped.
func (s *Store) Add(ins []Input, a Actor) (added []Entry, skipped []Input, err error) {
	if len(ins) == 0 {
		return nil, nil, invalid("no rules to add", "没有要添加的规则")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.clone()
	now := s.now().UTC()
	for _, in := range ins {
		n, err := normalize(in)
		if err != nil {
			return nil, nil, err
		}
		if findDup(next.Entries, n, "") != nil {
			skipped = append(skipped, n)
			continue
		}
		e := Entry{ID: newID(), IPv6: n.IPv6, MAC: n.MAC, Note: n.Note, Enabled: true, CreatedAt: now, UpdatedAt: now}
		if n.Enabled != nil {
			e.Enabled = *n.Enabled
		}
		next.Entries = append(next.Entries, e)
		added = append(added, e)
	}
	if len(next.Entries) > MaxEntries {
		return nil, nil, invalid("the whitelist can have at most %d rules", "白名单最多 %d 条规则", MaxEntries)
	}
	if len(added) == 0 {
		return nil, skipped, nil
	}
	if len(added) == 1 {
		s.audit(&next, a, "whitelist.add", describe(added[0]))
	} else {
		s.audit(&next, a, "whitelist.import", i18n.T("imported %d rules", "批量导入 %d 条规则", len(added)))
	}
	if err := s.commit(next); err != nil {
		return nil, nil, err
	}
	return added, skipped, nil
}

// Update replaces the fields of entry id.
func (s *Store) Update(id string, in Input, a Actor) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.clone()
	idx := -1
	for i := range next.Entries {
		if next.Entries[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Entry{}, ErrNotFound
	}
	n, err := normalize(in)
	if err != nil {
		return Entry{}, err
	}
	if d := findDup(next.Entries, n, id); d != nil {
		return Entry{}, invalid("the same rule exists already (%s)", "已存在相同的规则（%s）", describe(*d))
	}
	old := next.Entries[idx]
	e := old
	e.IPv6, e.MAC, e.Note = n.IPv6, n.MAC, n.Note
	if n.Enabled != nil {
		e.Enabled = *n.Enabled
	}
	e.UpdatedAt = s.now().UTC()
	next.Entries[idx] = e
	s.audit(&next, a, "whitelist.update", i18n.T("%s → %s", "%s → %s", describe(old), describe(e)))
	if err := s.commit(next); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Delete removes entry id.
func (s *Store) Delete(id string, a Actor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.clone()
	for i, e := range next.Entries {
		if e.ID == id {
			next.Entries = append(next.Entries[:i], next.Entries[i+1:]...)
			s.audit(&next, a, "whitelist.delete", describe(e))
			return s.commit(next)
		}
	}
	return ErrNotFound
}

// SetACLEnabled turns whitelist enforcement on or off.
func (s *Store) SetACLEnabled(enabled bool, a Actor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.ACLEnabled == enabled {
		return nil
	}
	next := s.clone()
	next.ACLEnabled = enabled
	if enabled {
		s.audit(&next, a, "acl.enable", i18n.T("whitelist enforcement switched on", "启用白名单访问控制"))
	} else {
		s.audit(&next, a, "acl.disable", i18n.T("whitelist enforcement switched off (all clients can use the gateway)", "关闭白名单访问控制（所有客户端均可使用网关）"))
	}
	return s.commit(next)
}

// Record appends an audit entry that does not change the whitelist (for
// example a login).
func (s *Store) Record(a Actor, action string, detail i18n.Text) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.clone()
	s.audit(&next, a, action, detail)
	if err := s.save(&next); err == nil {
		s.st = next
	}
}
