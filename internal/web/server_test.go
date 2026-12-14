// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/polyahub/gate64/internal/auth"
	"github.com/polyahub/gate64/internal/i18n"
	"github.com/polyahub/gate64/internal/store"
)

const testPassword = "correct horse battery"

// fakeBackend reports fixed gateway data, with the whitelist summary taken
// from the store like the real gateway does.
type fakeBackend struct{ st *store.Store }

func (f fakeBackend) Status() Status {
	now := time.Now()
	acl := ACLInfo{Enabled: f.st.ACLEnabled(), DroppedPackets: 42}
	for _, e := range f.st.Entries() {
		acl.Entries++
		if e.Enabled {
			acl.EnabledEntries++
		}
	}
	return Status{
		Version: "test", Copyright: "Copyright 2026 polyahub", License: "Apache-2.0",
		StartedAt: now.Add(-90 * time.Minute), Now: now,
		Config: ConfigInfo{TunName: "nat64", TunMTU: 1500, Prefix: "64:ff9b::/96", Pool4: "198.18.0.0/16",
			Addr4: "198.18.0.1", Addr6: "64:ff9b::c612:1", FragMTU6: 1280, MSSClamp: true, AdminListen: "127.0.0.1:8064"},
		Traffic: TrafficInfo{In6: 1200, Out4: 1190, OutBytes4: 1 << 20, In4: 1100, Out6: 1100, OutBytes6: 3 << 20,
			Drops: map[string]uint64{"policy": 3, "malformed": 0}},
		Pool: PoolInfo{Prefix: "198.18.0.0/16", Capacity: 65533, Used: 2, MaxPer64: 32766,
			Top: []PrefixUsage{{Prefix: "2001:db8:1::/64", Count: 2}}},
		ACL:      acl,
		Firewall: FWInfo{OK: true},
	}
}

func (fakeBackend) Mappings() []Mapping {
	now := time.Now()
	return []Mapping{
		{IPv6: "2001:db8:1::10", IPv4: "198.18.0.2", MAC: "52:54:00:00:00:10",
			Created: now.Add(-time.Hour), LastSeen: now.Add(-5 * time.Second), Out: 10, In: 9},
		{IPv6: "2001:db8:1::77", IPv4: "198.18.0.3", Created: now.Add(-2 * time.Hour),
			LastSeen: now.Add(-time.Hour), Out: 3, In: 1, Revoked: true},
	}
}

// ReleaseMappings knows the mapping of 2001:db8:1::10 and two revoked
// ones.
func (fakeBackend) ReleaseMappings(ipv6s []netip.Addr, revoked bool) ReleaseResult {
	n := 0
	for _, a := range ipv6s {
		if a == netip.MustParseAddr("2001:db8:1::10") {
			n++
		}
	}
	if revoked {
		n += 2
	}
	return ReleaseResult{Released: n}
}

func (fakeBackend) Denied() ([]Denied, error) {
	return []Denied{{IPv6: "2001:db8:2::20", MAC: "52:54:00:00:00:20", LastSeen: time.Now().Add(-time.Minute)}}, nil
}

// writeAdmin stores credentials hashed with few iterations: the real
// iteration count would make every login in these tests take ~0.5 s.
func writeAdmin(t *testing.T, path, user, pw string) {
	t.Helper()
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, pw, salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawStdEncoding
	hash := fmt.Sprintf("pbkdf2-sha256$1000$%s$%s", enc.EncodeToString(salt), enc.EncodeToString(key))
	data, _ := json.Marshal(auth.Credentials{Username: user, PasswordHash: hash})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

type testEnv struct {
	t       *testing.T
	srv     *Server
	dir     string
	initial string
	clock   time.Time
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "state.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	admin := auth.NewAdmin(filepath.Join(dir, "admin.json"))
	writeAdmin(t, admin.Path(), "admin", testPassword)
	initial := filepath.Join(dir, "initial-admin-password")
	if err := os.WriteFile(initial, []byte(testPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &testEnv{t: t, dir: dir, initial: initial, clock: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	// httptest requests name example.com in their Host header.
	e.srv = New(Options{Store: st, Admin: admin, Backend: fakeBackend{st}, InitialPasswordFile: initial, Hostnames: []string{"example.com"}})
	e.srv.now = func() time.Time { return e.clock }
	return e
}

type client struct {
	env    *testEnv
	remote string
	cookie string
	csrf   string
	lang   string // Accept-Language
}

func (e *testEnv) client() *client { return &client{env: e, remote: "192.0.2.10:40000"} }

func (c *client) do(method, path string, body any) *httptest.ResponseRecorder {
	c.env.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		data, err := json.Marshal(b)
		if err != nil {
			c.env.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = c.remote
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", cookieName+"="+c.cookie)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.lang != "" {
		req.Header.Set("Accept-Language", c.lang)
	}
	w := httptest.NewRecorder()
	c.env.srv.ServeHTTP(w, req)
	if sc := w.Result().Cookies(); len(sc) > 0 && sc[0].Name == cookieName {
		c.cookie = sc[0].Value
	}
	return w
}

func (c *client) login(pw string) *httptest.ResponseRecorder {
	c.env.t.Helper()
	w := c.do("POST", "/api/login", map[string]string{"username": "admin", "password": pw})
	if w.Code == http.StatusOK {
		var s struct {
			CSRF string `json:"csrf_token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.CSRF == "" {
			c.env.t.Fatalf("login response without CSRF token: %s", w.Body)
		}
		c.csrf = s.CSRF
	}
	return w
}

func expect(t *testing.T, w *httptest.ResponseRecorder, code int, what string) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("%s: status %d, want %d (body %s)", what, w.Code, code, strings.TrimSpace(w.Body.String()))
	}
}

func errorOf(w *httptest.ResponseRecorder) string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	return e.Error
}

func TestRequiresLogin(t *testing.T) {
	c := newEnv(t).client()
	for _, r := range []struct{ method, path string }{
		{"GET", "/api/session"}, {"POST", "/api/logout"}, {"POST", "/api/password"},
		{"GET", "/api/status"}, {"GET", "/api/mappings"}, {"GET", "/api/denied"},
		{"GET", "/api/whitelist"}, {"POST", "/api/whitelist"}, {"POST", "/api/whitelist/import"},
		{"PUT", "/api/whitelist/abc"}, {"DELETE", "/api/whitelist/abc"},
		{"PUT", "/api/settings"}, {"GET", "/api/audit"},
	} {
		var body any
		if r.method != "GET" {
			body = map[string]any{}
		}
		w := c.do(r.method, r.path, body)
		expect(t, w, http.StatusUnauthorized, r.method+" "+r.path)
		if errorOf(w) == "" {
			t.Errorf("%s %s: no error message", r.method, r.path)
		}
	}
	// A forged cookie does not help.
	c.cookie = strings.Repeat("ab", 32)
	expect(t, c.do("GET", "/api/status", nil), http.StatusUnauthorized, "forged cookie")
}

func TestStaticAndHeaders(t *testing.T) {
	c := newEnv(t).client()
	w := c.do("GET", "/", nil)
	expect(t, w, http.StatusOK, "index")
	if !strings.Contains(w.Body.String(), "/assets/app.js") {
		t.Error("index.html does not load app.js")
	}
	csp := w.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing security headers")
	}
	for _, p := range []string{"/assets/app.js", "/assets/style.css"} {
		expect(t, c.do("GET", p, nil), http.StatusOK, p)
	}
	w = c.do("GET", "/api/nope", nil)
	expect(t, w, http.StatusNotFound, "unknown API")
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("API responses must not be cached")
	}
}

func TestReleaseMappings(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	expect(t, c.login(testPassword), http.StatusOK, "login")
	csrf := c.csrf
	c.csrf = ""
	expect(t, c.do("DELETE", "/api/mappings/2001:db8:1::10", nil), http.StatusForbidden, "release without CSRF token")
	expect(t, c.do("POST", "/api/mappings/release-revoked", nil), http.StatusForbidden, "bulk release without CSRF token")
	c.csrf = csrf
	expect(t, c.do("DELETE", "/api/mappings/not-an-address", nil), http.StatusBadRequest, "bad address")
	expect(t, c.do("DELETE", "/api/mappings/192.0.2.1", nil), http.StatusBadRequest, "IPv4 address")
	expect(t, c.do("DELETE", "/api/mappings/2001:db8:9::9", nil), http.StatusNotFound, "client without a mapping")
	w := c.do("DELETE", "/api/mappings/2001:db8:1::10", nil)
	expect(t, w, http.StatusOK, "release")
	if !strings.Contains(w.Body.String(), `"released":1`) {
		t.Errorf("release answered %s", w.Body)
	}
	w = c.do("POST", "/api/mappings/release-revoked", nil)
	expect(t, w, http.StatusOK, "release revoked")
	if !strings.Contains(w.Body.String(), `"released":2`) {
		t.Errorf("bulk release answered %s", w.Body)
	}
	var actions []string
	for _, a := range e.srv.opt.Store.AuditLog() {
		actions = append(actions, a.Action)
	}
	if got := strings.Join(actions, " "); !strings.Contains(got, "mapping.release") || !strings.Contains(got, "mapping.release_revoked") {
		t.Errorf("audit log: %s", got)
	}
}

func TestLoginAndCSRF(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	expect(t, c.login("wrong password"), http.StatusUnauthorized, "wrong password")
	w := c.login(testPassword)
	expect(t, w, http.StatusOK, "login")
	ck := w.Result().Cookies()[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie must be HttpOnly and SameSite=Strict: %+v", ck)
	}
	if !strings.Contains(w.Body.String(), `"initial_password":true`) {
		t.Errorf("login should report the initial password: %s", w.Body)
	}

	expect(t, c.do("GET", "/api/whitelist", nil), http.StatusOK, "list")

	// State changes need the CSRF token...
	csrf := c.csrf
	c.csrf = ""
	expect(t, c.do("POST", "/api/whitelist", map[string]string{"ipv6": "2001:db8::1"}), http.StatusForbidden, "no CSRF token")
	c.csrf = "x" + csrf[1:]
	expect(t, c.do("POST", "/api/whitelist", map[string]string{"ipv6": "2001:db8::1"}), http.StatusForbidden, "wrong CSRF token")
	c.csrf = csrf
	// ...and a JSON body (a cross-site form cannot send one).
	req := httptest.NewRequest("POST", "/api/whitelist", strings.NewReader("ipv6=2001:db8::1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookieName+"="+c.cookie)
	req.Header.Set("X-CSRF-Token", c.csrf)
	rw := httptest.NewRecorder()
	e.srv.ServeHTTP(rw, req)
	expect(t, rw, http.StatusUnsupportedMediaType, "form body")

	expect(t, c.do("POST", "/api/whitelist", map[string]string{"ipv6": "2001:db8::1", "bogus": "x"}), http.StatusBadRequest, "unknown field")
	w = c.do("POST", "/api/whitelist", map[string]string{"ipv6": "192.0.2.1"})
	expect(t, w, http.StatusBadRequest, "IPv4 address")
	if errorOf(w) == "" {
		t.Error("validation errors need a message")
	}
	expect(t, c.do("POST", "/api/whitelist", map[string]string{}), http.StatusBadRequest, "empty rule")

	w = c.do("POST", "/api/whitelist", map[string]string{"ipv6": "2001:DB8::0001", "mac": "52-54-00-AA-BB-CC", "note": "vm"})
	expect(t, w, http.StatusCreated, "add")
	var ent struct {
		ID, IPv6, MAC, Kind string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ent); err != nil {
		t.Fatal(err)
	}
	if ent.IPv6 != "2001:db8::1" || ent.MAC != "52:54:00:aa:bb:cc" || ent.Kind != "bind" {
		t.Errorf("entry not canonicalized: %+v", ent)
	}
	expect(t, c.do("POST", "/api/whitelist", map[string]string{"ipv6": "2001:db8::1", "mac": "52:54:00:aa:bb:cc"}), http.StatusConflict, "duplicate")

	enabled := false
	expect(t, c.do("PUT", "/api/whitelist/"+ent.ID, store.Input{IPv6: "2001:db8::/64", Enabled: &enabled}), http.StatusOK, "update")
	expect(t, c.do("PUT", "/api/whitelist/nope", store.Input{IPv6: "2001:db8::2"}), http.StatusNotFound, "update unknown")
	expect(t, c.do("PUT", "/api/settings", map[string]any{}), http.StatusBadRequest, "settings without value")
	expect(t, c.do("PUT", "/api/settings", map[string]any{"acl_enabled": false}), http.StatusOK, "disable ACL")
	expect(t, c.do("DELETE", "/api/whitelist/"+ent.ID, nil), http.StatusOK, "delete")
	expect(t, c.do("DELETE", "/api/whitelist/"+ent.ID, nil), http.StatusNotFound, "delete again")

	w = c.do("GET", "/api/audit", nil)
	expect(t, w, http.StatusOK, "audit")
	for _, action := range []string{"login.fail", "login", "whitelist.add", "whitelist.update", "acl.disable", "whitelist.delete"} {
		if !strings.Contains(w.Body.String(), `"action":"`+action+`"`) {
			t.Errorf("audit log lacks %s", action)
		}
	}

	expect(t, c.do("POST", "/api/logout", map[string]any{}), http.StatusOK, "logout")
	expect(t, c.do("GET", "/api/whitelist", nil), http.StatusUnauthorized, "after logout")
}

// Pages using DNS rebinding name their own host in the Host header.
func TestHostHeader(t *testing.T) {
	e := newEnv(t)
	for host, want := range map[string]int{
		"example.com":        http.StatusOK,
		"EXAMPLE.com.":       http.StatusOK,
		"127.0.0.1:8064":     http.StatusOK,
		"[::1]:8064":         http.StatusOK,
		"[2001:db8::1]":      http.StatusOK,
		"localhost:8064":     http.StatusOK,
		"":                   http.StatusOK,
		"evil.example:8064":  http.StatusMisdirectedRequest,
		"rebind.example.com": http.StatusMisdirectedRequest,
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		w := httptest.NewRecorder()
		e.srv.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("Host %q: status %d, want %d", host, w.Code, want)
		}
	}
}

// IPv6 clients are limited per /64, and only clients with failures take
// memory.
func TestLoginLimitPer64(t *testing.T) {
	e := newEnv(t)
	for i := 1; i <= loginMaxFails; i++ {
		c := e.client()
		c.remote = fmt.Sprintf("[2001:db8:1::%x]:4000", i)
		expect(t, c.login("wrong"), http.StatusUnauthorized, "failed login")
	}
	c := e.client()
	c.remote = "[2001:db8:1::99]:4000"
	expect(t, c.login(testPassword), http.StatusTooManyRequests, "another address of the same /64")
	other := e.client()
	other.remote = "[2001:db8:2::1]:4000"
	expect(t, other.login(testPassword), http.StatusOK, "another /64")

	for i := range 1000 {
		e.srv.loginBlocked(fmt.Sprintf("198.51.100.%d", i%250))
	}
	e.srv.mu.Lock()
	n := len(e.srv.fails)
	e.srv.mu.Unlock()
	if n != 1 {
		t.Errorf("%d clients kept in the failure table, want only the /64 with failures", n)
	}
}

func TestOneCheckPerClient(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	e.srv.mu.Lock()
	e.srv.checking["192.0.2.10"] = true // a check of this client in progress
	e.srv.mu.Unlock()
	expect(t, c.login(testPassword), http.StatusTooManyRequests, "second check of one client")
	e.srv.mu.Lock()
	delete(e.srv.checking, "192.0.2.10")
	e.srv.mu.Unlock()
	expect(t, c.login(testPassword), http.StatusOK, "login after the check ended")
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	for i := 0; i < loginMaxFails; i++ {
		expect(t, c.login("wrong"), http.StatusUnauthorized, "failed login")
	}
	w := c.login(testPassword)
	expect(t, w, http.StatusTooManyRequests, "login while blocked")
	if w.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	other := e.client()
	other.remote = "192.0.2.99:5000"
	expect(t, other.login(testPassword), http.StatusOK, "login from another address")
	e.clock = e.clock.Add(loginWindow + time.Second)
	expect(t, c.login(testPassword), http.StatusOK, "login after the window")
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	expect(t, c.login(testPassword), http.StatusOK, "login")
	e.clock = e.clock.Add(sessionIdle - time.Minute)
	expect(t, c.do("GET", "/api/session", nil), http.StatusOK, "within idle time")
	e.clock = e.clock.Add(sessionIdle + time.Minute)
	expect(t, c.do("GET", "/api/session", nil), http.StatusUnauthorized, "idle session")

	expect(t, c.login(testPassword), http.StatusOK, "login")
	for elapsed := time.Duration(0); elapsed < sessionLifetime-time.Hour; elapsed += time.Hour {
		e.clock = e.clock.Add(time.Hour)
		expect(t, c.do("GET", "/api/session", nil), http.StatusOK, "active session")
	}
	e.clock = e.clock.Add(2 * time.Hour)
	expect(t, c.do("GET", "/api/session", nil), http.StatusUnauthorized, "session past its lifetime")
}

func TestPasswordChange(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	other := e.client()
	expect(t, c.login(testPassword), http.StatusOK, "login")
	expect(t, other.login(testPassword), http.StatusOK, "second login")

	expect(t, c.do("POST", "/api/password", map[string]string{"current_password": "wrong", "new_password": "a new password"}), http.StatusBadRequest, "wrong current password")
	expect(t, c.do("POST", "/api/password", map[string]string{"current_password": testPassword, "new_password": "short"}), http.StatusBadRequest, "short password")
	expect(t, c.do("POST", "/api/password", map[string]string{"current_password": testPassword, "new_password": testPassword}), http.StatusBadRequest, "same password")

	old := c.cookie
	w := c.do("POST", "/api/password", map[string]string{"current_password": testPassword, "new_password": "a new password"})
	expect(t, w, http.StatusOK, "change password")
	if c.cookie == old {
		t.Error("password change must issue a new session")
	}
	if strings.Contains(w.Body.String(), `"initial_password":true`) {
		t.Error("initial password still reported after the change")
	}
	if _, err := os.Stat(e.initial); !os.IsNotExist(err) {
		t.Error("initial password file not removed")
	}
	var s struct {
		CSRF string `json:"csrf_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	c.csrf = s.CSRF
	expect(t, c.do("GET", "/api/whitelist", nil), http.StatusOK, "new session")
	expect(t, other.do("GET", "/api/whitelist", nil), http.StatusUnauthorized, "other session after password change")
	stale := e.client()
	stale.cookie = old
	expect(t, stale.do("GET", "/api/whitelist", nil), http.StatusUnauthorized, "old session after password change")

	fresh := e.client()
	expect(t, fresh.login(testPassword), http.StatusUnauthorized, "old password")
	expect(t, fresh.login("a new password"), http.StatusOK, "new password")

	// Credentials changed on disk (gate64 passwd) end all sessions too.
	writeAdmin(t, filepath.Join(e.dir, "admin.json"), "admin", "yet another one")
	expect(t, fresh.do("GET", "/api/whitelist", nil), http.StatusUnauthorized, "after gate64 passwd")
}

func TestImport(t *testing.T) {
	c := newEnv(t).client()
	expect(t, c.login(testPassword), http.StatusOK, "login")
	w := c.do("POST", "/api/whitelist/import", map[string]string{"text": "2001:db8::1\nnot-an-address\n52:54:00:00:00:01 52:54:00:00:00:02\n"})
	expect(t, w, http.StatusBadRequest, "import with errors")
	var bad struct {
		Details []string `json:"details"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &bad)
	if len(bad.Details) != 2 || !strings.HasPrefix(bad.Details[0], "line 2: ") || !strings.HasPrefix(bad.Details[1], "line 3: ") {
		t.Errorf("import errors: %q", bad.Details)
	}
	expect(t, c.do("GET", "/api/whitelist", nil), http.StatusOK, "list")
	if n := len(newEntries(t, c)); n != 0 {
		t.Fatalf("a failed import must not add anything, have %d entries", n)
	}

	w = c.do("POST", "/api/whitelist/import", map[string]string{"text": "# office\n2001:db8:1::/64 # office\n\n52:54:00:00:00:01\n2001:db8:2::5, 52:54:00:00:00:02 # bound vm\n2001:db8:1::/64\n"})
	expect(t, w, http.StatusOK, "import")
	if !strings.Contains(w.Body.String(), `"added":3`) || !strings.Contains(w.Body.String(), `"skipped":1`) {
		t.Errorf("import result: %s", w.Body)
	}
	if n := len(newEntries(t, c)); n != 3 {
		t.Errorf("have %d entries, want 3", n)
	}
	expect(t, c.do("POST", "/api/whitelist/import", map[string]string{"text": "# nothing\n"}), http.StatusBadRequest, "empty import")
}

func newEntries(t *testing.T, c *client) []store.Entry {
	t.Helper()
	w := c.do("GET", "/api/whitelist", nil)
	var d struct {
		Entries []store.Entry `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d.Entries
}

func TestParseImport(t *testing.T) {
	ins, errs := ParseImport("2001:db8::/64  # lab\n\t52:54:00:12:34:56\n# comment\n\n2001:db8::7;52-54-00-12-34-57 #x\n")
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %q", errs)
	}
	want := []store.Input{
		{IPv6: "2001:db8::/64", Note: "lab"},
		{MAC: "52:54:00:12:34:56"},
		{IPv6: "2001:db8::7", MAC: "52-54-00-12-34-57", Note: "x"},
	}
	if len(ins) != len(want) {
		t.Fatalf("got %d rules, want %d", len(ins), len(want))
	}
	for i := range want {
		if ins[i].IPv6 != want[i].IPv6 || ins[i].MAC != want[i].MAC || ins[i].Note != want[i].Note {
			t.Errorf("rule %d: got %+v, want %+v", i, ins[i], want[i])
		}
	}
	for _, bad := range []string{
		"2001:db8::1 2001:db8::2",
		"52:54:00:00:00:01 52:54:00:00:00:02",
		"10.0.0.1",
		"fe80::1",
		"2001:db8::/129",
		"ff:ff:ff:ff:ff:ff",
	} {
		if _, errs := ParseImport(bad); len(errs) != 1 || !strings.HasPrefix(errs[0].EN, "line 1: ") || !strings.HasPrefix(errs[0].ZH, "第 1 行：") {
			t.Errorf("%q: errors %q", bad, errs)
		}
	}
}

func TestBodyLimit(t *testing.T) {
	c := newEnv(t).client()
	expect(t, c.login(testPassword), http.StatusOK, "login")
	big := `{"text":"` + strings.Repeat("a", maxBody+10) + `"}`
	expect(t, c.do("POST", "/api/whitelist/import", big), http.StatusBadRequest, "oversized body")
}

func TestReadOnlyEndpoints(t *testing.T) {
	c := newEnv(t).client()
	expect(t, c.login(testPassword), http.StatusOK, "login")
	for path, want := range map[string]string{
		"/api/status":   `"copyright":"Copyright 2026 polyahub"`,
		"/api/mappings": `"ipv4":"198.18.0.2"`,
		"/api/denied":   `"mac":"52:54:00:00:00:20"`,
		"/api/session":  `"user":"admin"`,
	} {
		w := c.do("GET", path, nil)
		expect(t, w, http.StatusOK, path)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %s lacks %s", path, w.Body, want)
		}
	}
}

// troubledBackend has a missing firewall table, and cannot delete the
// connections of released mappings.
type troubledBackend struct{ fakeBackend }

func (b troubledBackend) Status() Status {
	s := b.fakeBackend.Status()
	s.Firewall = FWInfo{Msg: i18n.T("the table is missing", "表缺失")}
	s.Firewall.Error = s.Firewall.Msg.EN
	return s
}

func (troubledBackend) ReleaseMappings([]netip.Addr, bool) ReleaseResult {
	m := i18n.T("connections kept", "连接未清除")
	return ReleaseResult{Released: 2, Warning: m.EN, WarningMsg: m}
}

// Messages come in the language the request asks for, English by default.
func TestLanguages(t *testing.T) {
	e := newEnv(t)
	en := e.client()
	zh := e.client()
	zh.remote = "192.0.2.11:40000"
	zh.lang = "zh-CN,zh;q=0.9,en;q=0.8"
	check := func(w *httptest.ResponseRecorder, want string) {
		t.Helper()
		if got := errorOf(w); got != want {
			t.Errorf("error %q, want %q", got, want)
		}
	}
	check(en.login("wrong"), "wrong user name or password")
	check(zh.login("wrong"), "用户名或密码错误")
	check(en.do("GET", "/api/nothing", nil), "no such API")
	check(zh.do("GET", "/api/nothing", nil), "接口不存在")
	check(en.do("GET", "/api/status", nil), "not signed in, or the session has expired")
	check(zh.do("GET", "/api/status", nil), "未登录或会话已过期")
	for _, lang := range []string{"", "zh-CN"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "rebind.example"
		req.Header.Set("Accept-Language", lang)
		w := httptest.NewRecorder()
		e.srv.ServeHTTP(w, req)
		want := "this host name is not accepted: use an IP address, or add the name to the setting admin_hostnames"
		if lang != "" {
			want = "不接受这个主机名：请用 IP 地址访问，或者把它加入配置项 admin_hostnames"
		}
		check(w, want)
	}

	for _, c := range []*client{en, zh} {
		expect(t, c.login(testPassword), http.StatusOK, "login")
	}
	check(en.do("POST", "/api/whitelist", map[string]string{"ipv6": "bad"}), "invalid IPv6 address or prefix: bad")
	check(zh.do("POST", "/api/whitelist", map[string]string{"ipv6": "bad"}), "无效的 IPv6 地址或前缀：bad")
	short := map[string]string{"current_password": testPassword, "new_password": "short"}
	check(en.do("POST", "/api/password", short), "the password needs at least 8 characters")
	check(zh.do("POST", "/api/password", short), "密码至少需要 8 个字符")
	w := zh.do("POST", "/api/whitelist/import", map[string]string{"text": "nonsense"})
	var imp struct {
		Error   string   `json:"error"`
		Details []string `json:"details"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &imp)
	if imp.Error != "导入内容有误，未导入任何规则" || len(imp.Details) != 1 || imp.Details[0] != "第 1 行：无效的 IPv6 地址或前缀：nonsense" {
		t.Errorf("import errors in Chinese: %+v", imp)
	}

	// The audit log keeps both languages; the UI shows the one it uses.
	expect(t, en.do("POST", "/api/whitelist", map[string]string{"ipv6": "2001:db8::5", "note": "n"}), http.StatusCreated, "add")
	var audit struct {
		Audit []store.AuditEntry `json:"audit"`
	}
	_ = json.Unmarshal(en.do("GET", "/api/audit", nil).Body.Bytes(), &audit)
	if a := audit.Audit[0]; a.Action != "whitelist.add" || a.Detail != "IPv6 2001:db8::5 (n)" || a.DetailZH != "IPv6 2001:db8::5（n）" {
		t.Errorf("audit entry: %+v", a)
	}

	// Texts from the gateway.
	e.srv.opt.Backend = troubledBackend{fakeBackend{e.srv.opt.Store}}
	for c, want := range map[*client][2]string{en: {"the table is missing", "connections kept"}, zh: {"表缺失", "连接未清除"}} {
		var st Status
		_ = json.Unmarshal(c.do("GET", "/api/status", nil).Body.Bytes(), &st)
		if st.Firewall.OK || st.Firewall.Error != want[0] {
			t.Errorf("firewall: %+v, want %q", st.Firewall, want[0])
		}
		var res ReleaseResult
		_ = json.Unmarshal(c.do("POST", "/api/mappings/release-revoked", nil).Body.Bytes(), &res)
		if res.Warning != want[1] {
			t.Errorf("release warning %q, want %q", res.Warning, want[1])
		}
	}
}
