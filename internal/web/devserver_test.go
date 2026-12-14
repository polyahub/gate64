// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package web

import (
	"flag"
	"net/http"
	"testing"
	"time"
)

var devAddr = flag.String("devserver", "", "serve the admin UI with fake gateway data on this address")

// TestDevServer serves the admin UI with a fake gateway for UI work:
//
//	go test ./internal/web -run TestDevServer -devserver 127.0.0.1:8099
//
// Log in as admin with the password testPassword. Whitelist changes are
// kept in a temporary directory and touch no firewall.
func TestDevServer(t *testing.T) {
	if *devAddr == "" {
		t.Skip("run with -devserver ADDR")
	}
	e := newEnv(t)
	e.srv.now = time.Now
	t.Logf("admin UI on http://%s/ (user admin, password %q)", *devAddr, testPassword)
	t.Fatal(http.ListenAndServe(*devAddr, e.srv))
}
