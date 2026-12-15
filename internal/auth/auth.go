// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// Package auth stores the administrator credentials.
//
// Passwords are hashed with PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte
// random salt). The credentials live in their own file, re-read whenever it
// changes on disk, so `gate64 passwd` works while the daemon is running.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/polyahub/gate64/internal/fsutil"
	"github.com/polyahub/gate64/internal/i18n"
)

const (
	iterations = 600_000
	saltLen    = 16
	keyLen     = 32
	scheme     = "pbkdf2-sha256"
)

// HashPassword returns a self-describing hash of pw.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, iterations, keyLen)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%s$%d$%s$%s", scheme, iterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// VerifyPassword reports whether pw matches hash.
func VerifyPassword(hash, pw string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != scheme {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ValidatePassword checks password strength rules. The messages are shown
// to administrators.
func ValidatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < 8 {
		return i18n.Errorf("the password needs at least 8 characters", "密码至少需要 8 个字符")
	}
	if n > 128 {
		return i18n.Errorf("the password cannot be longer than 128 characters", "密码不能超过 128 个字符")
	}
	return nil
}

// ValidateUsername checks the administrator name.
func ValidateUsername(u string) error {
	if u == "" || len(u) > 64 {
		return i18n.Errorf("the user name needs 1 to 64 characters", "用户名长度应为 1-64 个字符")
	}
	for _, r := range u {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return i18n.Errorf("the user name can only have letters, digits, underscores, hyphens and dots", "用户名只能包含字母、数字、下划线、连字符和点")
		}
	}
	return nil
}

// Credentials are the administrator account.
type Credentials struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	ChangedAt    time.Time `json:"changed_at"`
}

// Admin manages the credentials file.
type Admin struct {
	path string

	mu    sync.Mutex
	cache Credentials
	mtime time.Time
	size  int64
}

// NewAdmin returns an Admin backed by path.
func NewAdmin(path string) *Admin { return &Admin{path: path} }

// Path returns the credentials file path.
func (a *Admin) Path() string { return a.path }

// Exists reports whether credentials have been set.
func (a *Admin) Exists() bool {
	_, err := os.Stat(a.path)
	return err == nil
}

// Load returns the current credentials, re-reading the file if it changed.
func (a *Admin) Load() (Credentials, error) {
	fi, err := os.Stat(a.path)
	if err != nil {
		return Credentials{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if fi.ModTime().Equal(a.mtime) && fi.Size() == a.size && a.cache.PasswordHash != "" {
		return a.cache, nil
	}
	data, err := os.ReadFile(a.path)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	if err := json.Unmarshal(data, &c); err != nil {
		return Credentials{}, fmt.Errorf("%s: %w", a.path, err)
	}
	if c.Username == "" || c.PasswordHash == "" {
		return Credentials{}, fmt.Errorf("%s: incomplete credentials", a.path)
	}
	a.cache, a.mtime, a.size = c, fi.ModTime(), fi.Size()
	return c, nil
}

// Verify checks a username and password.
func (a *Admin) Verify(user, pw string) bool {
	c, err := a.Load()
	if err != nil {
		return false
	}
	okUser := subtle.ConstantTimeCompare([]byte(user), []byte(c.Username)) == 1
	okPass := VerifyPassword(c.PasswordHash, pw)
	return okUser && okPass
}

// Version identifies the current credentials; it changes whenever the
// password changes, which invalidates existing sessions.
func (a *Admin) Version() string {
	c, err := a.Load()
	if err != nil {
		return ""
	}
	return c.PasswordHash
}

// Set stores new credentials.
func (a *Admin) Set(user, pw string) error {
	if err := ValidateUsername(user); err != nil {
		return err
	}
	if err := ValidatePassword(pw); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(Credentials{Username: user, PasswordHash: h, ChangedAt: time.Now().UTC()}, "", "  ")
	if err != nil {
		return err
	}
	if err := fsutil.WriteFileAtomic(a.path, data, 0o600); err != nil {
		return err
	}
	a.mu.Lock()
	a.mtime = time.Time{} // force a reload
	a.mu.Unlock()
	return nil
}

// RandomPassword returns a random password without ambiguous characters.
func RandomPassword(n int) (string, error) {
	const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	const limit = 256 - 256%len(alphabet) // rejection sampling avoids modulo bias
	out := make([]byte, 0, n)
	buf := make([]byte, 2*n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, c := range buf {
			if int(c) < limit && len(out) < n {
				out = append(out, alphabet[int(c)%len(alphabet)])
			}
		}
	}
	return string(out), nil
}
