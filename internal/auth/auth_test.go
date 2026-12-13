// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHashVerify(t *testing.T) {
	h, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse") {
		t.Fatal("password not verified")
	}
	if VerifyPassword(h, "correct horsE") || VerifyPassword("garbage", "x") || VerifyPassword("pbkdf2-sha256$0$AA$AA", "") {
		t.Fatal("wrong password verified")
	}
	h2, _ := HashPassword("correct horse")
	if h == h2 {
		t.Fatal("salt not random")
	}
}

func TestAdminFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admin.json")
	a := NewAdmin(path)
	if a.Exists() || a.Verify("admin", "whatever1") {
		t.Fatal("empty admin verified")
	}
	if err := a.Set("admin", "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := a.Set("bad user", "longenough"); err == nil {
		t.Fatal("bad username accepted")
	}
	if err := a.Set("admin", "first-password"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("credentials file mode %v", fi.Mode().Perm())
	}
	if !a.Verify("admin", "first-password") || a.Verify("root", "first-password") {
		t.Fatal("verification wrong")
	}
	v1 := a.Version()
	// Another process (gate64 passwd) changes the password.
	time.Sleep(10 * time.Millisecond)
	if err := NewAdmin(path).Set("admin", "second-password"); err != nil {
		t.Fatal(err)
	}
	if a.Verify("admin", "first-password") || !a.Verify("admin", "second-password") {
		t.Fatal("external password change not picked up")
	}
	if a.Version() == v1 {
		t.Fatal("version did not change")
	}
}

func TestRandomPassword(t *testing.T) {
	p, err := RandomPassword(16)
	if err != nil || len(p) != 16 || ValidatePassword(p) != nil {
		t.Fatalf("RandomPassword = %q, %v", p, err)
	}
}
