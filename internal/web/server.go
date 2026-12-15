// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package web implements the admin backend: a JSON API and an embedded
// single-page UI.
//
// Security model: one administrator account (see package auth); sessions
// are random tokens in an HttpOnly, SameSite=Strict cookie; every state
// changing request must carry the session's CSRF token in the X-CSRF-Token
// header and a JSON body; failed logins are rate limited per client
// address.
package web

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/polyahub/gate64/internal/auth"
	"github.com/polyahub/gate64/internal/i18n"
	"github.com/polyahub/gate64/internal/store"
)

//go:embed static
var staticFS embed.FS

const (
	cookieName      = "gate64_session"
	sessionIdle     = 2 * time.Hour
	sessionLifetime = 24 * time.Hour
	maxBody         = 1 << 20
	loginWindow     = 15 * time.Minute
	loginMaxFails   = 5
)

// Options configure the admin server.
type Options struct {
	Store   *store.Store
	Admin   *auth.Admin
	Backend Backend
	Logger  *slog.Logger
	// InitialPasswordFile holds the generated first password; it is deleted
	// when the password is changed.
	InitialPasswordFile string
	// Hostnames are the names, besides IP addresses and localhost, that a
	// request may give in its Host header. Others are refused, so that a
	// web page cannot reach the backend through DNS rebinding.
	Hostnames []string
}

type session struct {
	user        string
	csrf        string
	remote      string
	created     time.Time
	lastSeen    time.Time
	credVersion string
}

// Server is the admin HTTP server.
type Server struct {
	opt Options
	log *slog.Logger
	mux *http.ServeMux
	now func() time.Time

	// verify bounds concurrent password checks: each costs about half a
	// second of CPU (PBKDF2), so unbounded parallel logins would be a cheap
	// denial of service.
	verify chan struct{}

	mu       sync.Mutex
	sessions map[string]*session
	fails    map[string][]time.Time // failed logins per client key
	checking map[string]bool        // client keys with a password check in progress
}

// New returns an admin server.
func New(opt Options) *Server {
	s := &Server{
		opt:      opt,
		log:      opt.Logger,
		mux:      http.NewServeMux(),
		now:      time.Now,
		verify:   make(chan struct{}, 2),
		sessions: map[string]*session{},
		fails:    map[string][]time.Time{},
		checking: map[string]bool{},
	}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	files := http.FileServerFS(sub)
	s.mux.Handle("GET /assets/", files)
	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFileFS(w, r, sub, "index.html")
	})

	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/session", s.handleSession)
	s.mux.HandleFunc("POST /api/logout", s.authed(s.handleLogout))
	s.mux.HandleFunc("POST /api/password", s.authed(s.handlePassword))
	s.mux.HandleFunc("GET /api/status", s.authed(s.handleStatus))
	s.mux.HandleFunc("GET /api/mappings", s.authed(s.handleMappings))
	s.mux.HandleFunc("DELETE /api/mappings/{ipv6}", s.authed(s.handleRelease))
	s.mux.HandleFunc("POST /api/mappings/release-revoked", s.authed(s.handleReleaseRevoked))
	s.mux.HandleFunc("GET /api/denied", s.authed(s.handleDenied))
	s.mux.HandleFunc("GET /api/whitelist", s.authed(s.handleWhitelist))
	s.mux.HandleFunc("POST /api/whitelist", s.authed(s.handleAdd))
	s.mux.HandleFunc("POST /api/whitelist/import", s.authed(s.handleImport))
	s.mux.HandleFunc("PUT /api/whitelist/{id}", s.authed(s.handleUpdate))
	s.mux.HandleFunc("DELETE /api/whitelist/{id}", s.authed(s.handleDelete))
	s.mux.HandleFunc("PUT /api/settings", s.authed(s.handleSettings))
	s.mux.HandleFunc("GET /api/audit", s.authed(s.handleAudit))
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, i18n.T("no such API", "接口不存在"))
	})
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if r.TLS != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Cache-Control", "no-store")
	}
	if !s.hostAllowed(r.Host) {
		writeError(w, r, http.StatusMisdirectedRequest, i18n.T("this host name is not accepted: use an IP address, or add the name to the setting admin_hostnames", "不接受这个主机名：请用 IP 地址访问，或者把它加入配置项 admin_hostnames"))
		return
	}
	s.mux.ServeHTTP(w, r)
}

// hostAllowed reports whether a request may name host in its Host header:
// an IP address, localhost, or one of the configured names.
func (s *Server) hostAllowed(host string) bool {
	if host == "" {
		return true // HTTP/1.0
	}
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	h = strings.TrimSuffix(h, ".")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	for _, n := range s.opt.Hostnames {
		if strings.EqualFold(strings.TrimSuffix(n, "."), h) {
			return true
		}
	}
	return false
}

// clientKey groups clients for the login limits: IPv6 clients by /64 (one
// host usually has a whole /64 to choose addresses from), IPv4 clients by
// address.
func clientKey(r *http.Request) string {
	ip := remoteIP(r)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap().WithZone(""); a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

// ---------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError answers with msg, in the language the request asks for.
func writeError(w http.ResponseWriter, r *http.Request, code int, msg i18n.Text) {
	writeJSON(w, code, map[string]string{"error": msg.In(i18n.FromRequest(r))})
}

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		writeError(w, r, http.StatusUnsupportedMediaType, i18n.T("the request must be JSON", "请求必须是 JSON"))
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, r, http.StatusBadRequest, i18n.T("malformed request", "请求格式错误"))
		return false
	}
	return true
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) actor(r *http.Request, sess *session) store.Actor {
	return store.Actor{User: sess.user, Remote: remoteIP(r)}
}

// storeError maps store errors to HTTP responses.
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *store.ValidationError
	switch {
	case errors.As(err, &ve):
		writeError(w, r, http.StatusBadRequest, ve.Msg)
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, i18n.TextOf(err))
	default:
		s.log.Error("whitelist change failed", "err", err)
		writeError(w, r, http.StatusInternalServerError, i18n.TextOf(err))
	}
}

// ---------------------------------------------------------------------
// sessions
// ---------------------------------------------------------------------

// lookup returns the session of the request, or nil.
func (s *Server) lookup(r *http.Request) *session {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	version := s.opt.Admin.Version()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[c.Value]
	if sess == nil {
		return nil
	}
	if now.Sub(sess.lastSeen) > sessionIdle || now.Sub(sess.created) > sessionLifetime || sess.credVersion != version {
		delete(s.sessions, c.Value)
		return nil
	}
	sess.lastSeen = now
	return sess
}

func (s *Server) authed(h func(http.ResponseWriter, *http.Request, *session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.lookup(r)
		if sess == nil {
			writeError(w, r, http.StatusUnauthorized, i18n.T("not signed in, or the session has expired", "未登录或会话已过期"))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			tok := r.Header.Get("X-CSRF-Token")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(sess.csrf)) != 1 {
				writeError(w, r, http.StatusForbidden, i18n.T("the CSRF check failed: reload the page and try again", "CSRF 校验失败，请刷新页面后重试"))
				return
			}
		}
		h(w, r, sess)
	}
}

func (s *Server) loginBlocked(key string) time.Duration {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	var recent []time.Time
	for _, t := range s.fails[key] {
		if now.Sub(t) < loginWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) == 0 {
		delete(s.fails, key) // only clients with recent failures take memory
		return 0
	}
	s.fails[key] = recent
	if len(recent) >= loginMaxFails {
		return loginWindow - now.Sub(recent[0])
	}
	return 0
}

// checkPassword verifies a password with bounded concurrency and counts
// failures for the rate limit. refused means the password was not checked
// (rate limit, overload or client gone); the response has then been written
// unless the client is gone.
func (s *Server) checkPassword(w http.ResponseWriter, r *http.Request, user, pw string) (ok, refused bool) {
	key := clientKey(r)
	// One check at a time per client: parallel attempts from one network
	// could otherwise hold every slot.
	s.mu.Lock()
	if s.checking[key] {
		s.mu.Unlock()
		writeError(w, r, http.StatusTooManyRequests, i18n.T("the previous login is still being checked: try again in a moment", "上一次登录还在校验，请稍后再试"))
		return false, true
	}
	s.checking[key] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.checking, key)
		s.mu.Unlock()
	}()
	select {
	case s.verify <- struct{}{}:
		defer func() { <-s.verify }()
	case <-r.Context().Done():
		return false, true
	case <-time.After(10 * time.Second):
		writeError(w, r, http.StatusServiceUnavailable, i18n.T("the server is busy: try again in a moment", "服务器繁忙，请稍后再试"))
		return false, true
	}
	// Checked again after waiting, so parallel attempts cannot exceed the
	// limit.
	if wait := s.loginBlocked(key); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeError(w, r, http.StatusTooManyRequests, i18n.T("too many failures: try again later", "失败次数过多，请稍后再试"))
		return false, true
	}
	if !s.opt.Admin.Verify(user, pw) {
		s.loginFailed(key)
		return false, false
	}
	return true, false
}

func (s *Server) loginFailed(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails[key] = append(s.fails[key], s.now())
	if len(s.fails) > 10000 { // bound memory under address-spraying attacks
		for k := range s.fails {
			delete(s.fails, k)
			break
		}
	}
}

func (s *Server) newSession(w http.ResponseWriter, r *http.Request, user string) *session {
	now := s.now()
	sess := &session{
		user:        user,
		csrf:        randomToken(),
		remote:      remoteIP(r),
		created:     now,
		lastSeen:    now,
		credVersion: s.opt.Admin.Version(),
	}
	tok := randomToken()
	s.mu.Lock()
	for k, v := range s.sessions { // drop expired sessions
		if now.Sub(v.lastSeen) > sessionIdle || now.Sub(v.created) > sessionLifetime {
			delete(s.sessions, k)
		}
	}
	s.sessions[tok] = sess
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
	return sess
}

func (s *Server) initialPasswordActive() bool {
	if s.opt.InitialPasswordFile == "" {
		return false
	}
	_, err := os.Stat(s.opt.InitialPasswordFile)
	return err == nil
}

func (s *Server) sessionInfo(sess *session) map[string]any {
	return map[string]any{
		"user":             sess.user,
		"csrf_token":       sess.csrf,
		"initial_password": s.initialPasswordActive(),
	}
}

// ---------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	if wait := s.loginBlocked(clientKey(r)); wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeError(w, r, http.StatusTooManyRequests, i18n.T("too many failed logins: try again later", "登录失败次数过多，请稍后再试"))
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ok, refused := s.checkPassword(w, r, req.Username, req.Password)
	if refused {
		return
	}
	if !ok {
		s.log.Warn("admin login failed", "user", store.ActorName(req.Username), "remote", ip)
		s.opt.Store.Record(store.Actor{User: req.Username, Remote: ip}, store.ActionLoginFail, i18n.Text{})
		writeError(w, r, http.StatusUnauthorized, i18n.T("wrong user name or password", "用户名或密码错误"))
		return
	}
	sess := s.newSession(w, r, req.Username)
	s.log.Info("admin login", "user", req.Username, "remote", ip)
	s.opt.Store.Record(store.Actor{User: req.Username, Remote: ip}, store.ActionLogin, i18n.Text{})
	writeJSON(w, http.StatusOK, s.sessionInfo(sess))
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	sess := s.lookup(r)
	if sess == nil {
		writeError(w, r, http.StatusUnauthorized, i18n.T("not signed in, or the session has expired", "未登录或会话已过期"))
		return
	}
	writeJSON(w, http.StatusOK, s.sessionInfo(sess))
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, sess *session) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ip := remoteIP(r)
	if wait := s.loginBlocked(ip); wait > 0 {
		writeError(w, r, http.StatusTooManyRequests, i18n.T("too many failures: try again later", "失败次数过多，请稍后再试"))
		return
	}
	ok, refused := s.checkPassword(w, r, sess.user, req.Current)
	if refused {
		return
	}
	if !ok {
		writeError(w, r, http.StatusBadRequest, i18n.T("the current password is wrong", "当前密码不正确"))
		return
	}
	if req.New == req.Current {
		writeError(w, r, http.StatusBadRequest, i18n.T("the new password must differ from the current one", "新密码不能与当前密码相同"))
		return
	}
	if err := auth.ValidatePassword(req.New); err != nil {
		writeError(w, r, http.StatusBadRequest, i18n.TextOf(err))
		return
	}
	if err := s.opt.Admin.Set(sess.user, req.New); err != nil {
		s.log.Error("password change failed", "err", err)
		writeError(w, r, http.StatusInternalServerError, i18n.T("saving the password failed", "保存密码失败"))
		return
	}
	if s.opt.InitialPasswordFile != "" {
		_ = os.Remove(s.opt.InitialPasswordFile)
	}
	s.opt.Store.Record(s.actor(r, sess), "password.change", i18n.Text{})
	s.log.Info("admin password changed", "user", sess.user, "remote", ip)
	// All sessions, including this one, are now invalid; start a new one.
	s.mu.Lock()
	clear(s.sessions)
	s.mu.Unlock()
	ns := s.newSession(w, r, sess.user)
	writeJSON(w, http.StatusOK, s.sessionInfo(ns))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, _ *session) {
	st := s.opt.Backend.Status()
	if st.Firewall.Msg != (i18n.Text{}) {
		st.Firewall.Error = st.Firewall.Msg.In(i18n.FromRequest(r))
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleMappings(w http.ResponseWriter, r *http.Request, _ *session) {
	m := s.opt.Backend.Mappings()
	if m == nil {
		m = []Mapping{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"mappings": m})
}

func (s *Server) handleRelease(w http.ResponseWriter, r *http.Request, sess *session) {
	a, err := netip.ParseAddr(r.PathValue("ipv6"))
	if err != nil || !a.Is6() || a.Zone() != "" {
		writeError(w, r, http.StatusBadRequest, i18n.T("invalid IPv6 address", "无效的 IPv6 地址"))
		return
	}
	res := s.opt.Backend.ReleaseMappings([]netip.Addr{a}, false)
	res.Warning = res.WarningMsg.In(i18n.FromRequest(r))
	if res.Released == 0 {
		writeError(w, r, http.StatusNotFound, i18n.T("this client has no address mapping", "这个客户端没有地址映射"))
		return
	}
	s.opt.Store.Record(s.actor(r, sess), "mapping.release", i18n.T("released the address mapping of %s", "释放 %s 的地址映射", a))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleReleaseRevoked(w http.ResponseWriter, r *http.Request, sess *session) {
	res := s.opt.Backend.ReleaseMappings(nil, true)
	res.Warning = res.WarningMsg.In(i18n.FromRequest(r))
	if res.Released > 0 {
		detail := i18n.T("released %d revoked address mappings", "释放 %d 个已撤销的地址映射", res.Released)
		if res.Released == 1 {
			detail = i18n.T("released 1 revoked address mapping", "释放 1 个已撤销的地址映射")
		}
		s.opt.Store.Record(s.actor(r, sess), "mapping.release_revoked", detail)
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDenied(w http.ResponseWriter, r *http.Request, _ *session) {
	d, err := s.opt.Backend.Denied()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, i18n.T("reading the refused clients failed: %v", "读取被拒绝客户端失败：%v", err))
		return
	}
	if d == nil {
		d = []Denied{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"denied": d})
}

type entryView struct {
	store.Entry
	Kind string `json:"kind"`
}

func view(e store.Entry) entryView { return entryView{Entry: e, Kind: e.Kind()} }

func (s *Server) handleWhitelist(w http.ResponseWriter, r *http.Request, _ *session) {
	entries := s.opt.Store.Entries()
	out := make([]entryView, len(entries))
	for i, e := range entries {
		out[i] = view(e)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"acl_enabled": s.opt.Store.ACLEnabled(),
		"entries":     out,
	})
}

func (s *Server) handleAdd(w http.ResponseWriter, r *http.Request, sess *session) {
	var in store.Input
	if !readJSON(w, r, &in) {
		return
	}
	added, skipped, err := s.opt.Store.Add([]store.Input{in}, s.actor(r, sess))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	if len(added) == 0 && len(skipped) > 0 {
		writeError(w, r, http.StatusConflict, i18n.T("the same rule exists already", "已存在相同的规则"))
		return
	}
	writeJSON(w, http.StatusCreated, view(added[0]))
}

// ParseImport parses the bulk import format: one rule per line, made of an
// IPv6 address or prefix and/or a MAC address, optionally followed by
// "# note". Empty lines and lines starting with '#' are ignored.
func ParseImport(text string) ([]store.Input, []i18n.Text) {
	var ins []store.Input
	var errs []i18n.Text
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var note string
		if k := strings.Index(line, "#"); k >= 0 {
			line, note = strings.TrimSpace(line[:k]), strings.TrimSpace(line[k+1:])
		}
		var in store.Input
		var bad i18n.Text
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == ';' }) {
			if m, err := net.ParseMAC(tok); err == nil && len(m) == 6 {
				if in.MAC != "" {
					bad = i18n.T("only one MAC address per line", "一行只能有一个 MAC 地址")
				}
				in.MAC = tok
				continue
			}
			if in.IPv6 != "" {
				bad = i18n.T("only one IPv6 address or prefix per line", "一行只能有一个 IPv6 地址或前缀")
			}
			in.IPv6 = tok
		}
		in.Note = note
		if bad.EN == "" {
			if _, err := store.Normalize(in); err != nil {
				var ve *store.ValidationError
				if errors.As(err, &ve) {
					bad = ve.Msg
				} else {
					bad = i18n.TextOf(err)
				}
			}
		}
		if bad.EN != "" {
			errs = append(errs, i18n.T("line %d: %s", "第 %d 行：%s", i+1, bad))
			continue
		}
		ins = append(ins, in)
	}
	return ins, errs
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		Text string `json:"text"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	ins, errs := ParseImport(req.Text)
	if len(errs) > 0 {
		lang := i18n.FromRequest(r)
		details := make([]string, len(errs))
		for i, e := range errs {
			details[i] = e.In(lang)
		}
		msg := i18n.T("the import has errors; no rule was imported", "导入内容有误，未导入任何规则")
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": msg.In(lang), "details": details})
		return
	}
	if len(ins) == 0 {
		writeError(w, r, http.StatusBadRequest, i18n.T("found no rules to import", "没有找到可导入的规则"))
		return
	}
	added, skipped, err := s.opt.Store.Add(ins, s.actor(r, sess))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"added": len(added), "skipped": len(skipped)})
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request, sess *session) {
	var in store.Input
	if !readJSON(w, r, &in) {
		return
	}
	e, err := s.opt.Store.Update(r.PathValue("id"), in, s.actor(r, sess))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view(e))
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if err := s.opt.Store.Delete(r.PathValue("id"), s.actor(r, sess)); err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request, sess *session) {
	var req struct {
		ACLEnabled *bool `json:"acl_enabled"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.ACLEnabled == nil {
		writeError(w, r, http.StatusBadRequest, i18n.T("acl_enabled is missing", "缺少 acl_enabled"))
		return
	}
	if err := s.opt.Store.SetACLEnabled(*req.ACLEnabled, s.actor(r, sess)); err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"acl_enabled": *req.ACLEnabled})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request, _ *session) {
	writeJSON(w, http.StatusOK, map[string]any{"audit": s.opt.Store.AuditLog()})
}
