//go:build darwin && cgo

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A throwaway keychain file: these never touch the login keychain.
func throwawayKeychain(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.keychain")
	if dir := os.Getenv("KEYCHAIN_TEST_DIR"); dir != "" { // ~/Library/Keychains: made as the login keychain is, with partition lists
		path = filepath.Join(dir, "claude-limits-test.keychain-db")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("security", args...).CombinedOutput(); err != nil {
			t.Fatalf("security %s: %v: %s", args[0], err, out)
		}
	}
	run("create-keychain", "-p", "test", path)
	run("unlock-keychain", "-p", "test", path)
	run("add-generic-password", "-s", "trusted", "-a", "me", "-w", "made-up", "-T", "/usr/bin/security", path)
	run("add-generic-password", "-s", "other-program", "-a", "me", "-w", "made-up", "-T", "", path)
	run("add-generic-password", "-s", "mixed", "-a", "me", "-w", "made-up", "-T", "/usr/bin/security", path)
	run("add-generic-password", "-s", "mixed", "-a", "old", "-w", "made-up", "-T", "", path)
	testKeychain = path
	t.Cleanup(func() {
		testKeychain = ""
		_ = exec.Command("security", "delete-keychain", path).Run()
	})
	return path
}

func refused(t *testing.T, svc, acct, why string) {
	t.Helper()
	start := time.Now()
	out, err := findKeychainPassword(svc, acct)
	if !errors.Is(err, errWouldAsk) || !strings.Contains(err.Error(), why) || len(out) != 0 {
		t.Fatalf("%s/%s: not refused with %q: %v", svc, acct, why, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("%s: took %s: a dialog would wait", svc, d)
	}
}

func TestReadsThatWouldAskAreRefused(t *testing.T) {
	path := throwawayKeychain(t)
	for _, acct := range []string{"me", ""} {
		out, err := findKeychainPassword("trusted", acct)
		if err != nil || strings.TrimSpace(string(out)) != "made-up" {
			t.Fatalf("a trusted item isn't read (acct %q): %v", acct, err)
		}
	}
	refused(t, "other-program", "me", "another program saved it")
	if _, err := findKeychainPassword("mixed", "me"); err != nil {
		t.Fatalf("the trusted one of two items isn't read: %v", err)
	}
	refused(t, "mixed", "", "another program saved it") // which one would come first isn't known
	if _, err := findKeychainPassword("missing", "me"); err == nil || errors.Is(err, errWouldAsk) {
		t.Fatalf("a missing item is just missing: %v", err)
	}
	if os.Getenv("KEYCHAIN_TEST_DIR") != "" {
		if out, err := exec.Command("security", "set-generic-password-partition-list", "-s", "mixed", "-a", "me", "-S", "teamid:ABCDE12345", "-k", "test", path).CombinedOutput(); err != nil {
			t.Fatalf("partition list: %v %s", err, out)
		}
		refused(t, "mixed", "me", "another program saved it")
	}
	if err := keychainGuard("other-program", "me", true); !errors.Is(err, errWouldAsk) {
		t.Fatalf("a write to it: %v", err)
	}
	if err := keychainGuard("missing", "me", true); err != nil {
		t.Fatalf("a new item in an unlocked keychain: %v", err)
	}

	if out, err := exec.Command("security", "lock-keychain", path).CombinedOutput(); err != nil {
		t.Fatalf("lock: %v %s", err, out)
	}
	refused(t, "trusted", "me", "locked")
	refused(t, "trusted", "", "locked")
	for _, svc := range []string{"trusted", "missing"} {
		if err := keychainGuard(svc, "me", true); !errors.Is(err, errWouldAsk) {
			t.Fatalf("a write to a locked keychain (%s): %v", svc, err)
		}
	}
	// Listing the accounts reads attributes only: it works while locked.
	if out, err := exec.Command("security", "dump-keychain", path).Output(); err != nil || !strings.Contains(string(out), `"trusted"`) {
		t.Fatalf("dump-keychain: %v", err)
	}
}
