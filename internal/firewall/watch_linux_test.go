// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

package firewall

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestWatch deletes tables in a throwaway network namespace. It needs root.
func TestWatch(t *testing.T) {
	if os.Getenv("GATE64_TEST_NETNS") == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root")
		}
		for _, c := range []string{"nft", "unshare"} {
			if _, err := exec.LookPath(c); err != nil {
				t.Skip(c + " not installed")
			}
		}
		cmd := exec.Command("unshare", "--net", os.Args[0], "-test.run=^TestWatch$", "-test.v")
		cmd.Env = append(os.Environ(), "GATE64_TEST_NETNS=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	f, err := New(testSettings)
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan struct{}, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Watch(ctx, func() { events <- struct{}{} }) }()
	time.Sleep(200 * time.Millisecond) // subscribed
	nft := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil {
			t.Fatalf("nft %v: %v: %s", args, err, out)
		}
	}
	expect := func(what string, want bool) {
		t.Helper()
		select {
		case <-events:
			if !want {
				t.Errorf("%s: unexpected notification", what)
			}
		case <-time.After(time.Second):
			if want {
				t.Errorf("%s: no notification", what)
			}
		}
		for len(events) > 0 { // one change may notify more than once
			<-events
		}
	}
	if err := f.Setup(Policy{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	expect("Setup (replaces the table in one transaction)", true)
	nft("add", "table", "inet", "other")
	nft("delete", "table", "inet", "other")
	expect("deleting another table", false)
	nft("delete", "table", "inet", "gate64")
	expect("deleting gate64's table", true)
	if err := f.Setup(Policy{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	expect("Setup", true)
	nft("flush", "ruleset")
	expect("flush ruleset", true)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Watch did not return after cancel")
	}
}
