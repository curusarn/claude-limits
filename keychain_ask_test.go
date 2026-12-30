//go:build darwin && cgo

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A throwaway keychain file: these never touch the login keychain.
func throwawayKeychain(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.keychain")
	if dir := os.Getenv("KEYCHAIN_TEST_DIR"); dir != "" { // ~/Library/Keychains: made as the login keychain is, with partition lists
		path = filepath.Join(dir, t.Name()+".keychain-db")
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
	refused(t, "other-program", "me", "macOS would ask for your password")
	if _, err := findKeychainPassword("mixed", "me"); err != nil {
		t.Fatalf("the trusted one of two items isn't read: %v", err)
	}
	refused(t, "other-program", "me", `-s "other-program" -a "me" -w`) // the command names the item
	refused(t, "mixed", "", "one of the keychain items named")         // which one would come first isn't known
	if _, err := findKeychainPassword("missing", "me"); err == nil || errors.Is(err, errWouldAsk) {
		t.Fatalf("a missing item is just missing: %v", err)
	}
	if os.Getenv("KEYCHAIN_TEST_DIR") != "" {
		if out, err := exec.Command("security", "set-generic-password-partition-list", "-s", "mixed", "-a", "me", "-S", "teamid:ABCDE12345", "-k", "test", path).CombinedOutput(); err != nil {
			t.Fatalf("partition list: %v %s", err, out)
		}
		refused(t, "mixed", "me", "macOS would ask for your password")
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

// Claude Code's own login: written, read back, listed and deleted through the
// code `switch` and `unplace` use, then refused as each kind of item.
func TestLiveLoginInAThrowawayKeychain(t *testing.T) {
	path := throwawayKeychain(t)
	t.Setenv("HOME", t.TempDir())
	security := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("security", append(args, path)...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", args[0], err, out)
		}
	}
	for _, user := range []string{"me", "", "odd name"} { // each gives another item name
		t.Setenv("USER", user)
		for _, size := range []int{10, 5000} { // over `security -i`, and as an argument
			want := &Creds{AccessToken: strings.Repeat("a", size), RefreshToken: "made-up"}
			if err := writeKeychainCreds(want); err != nil {
				t.Fatalf("write (USER %q): %v", user, err)
			}
			got, err := keychainCandidates()
			if err != nil || len(got) != 1 || got[0].AccessToken != want.AccessToken {
				t.Fatalf("USER %q: %d logins, %v", user, len(got), err)
			}
		}
		security("lock-keychain")
		if _, err := keychainCandidates(); !errors.Is(err, errWouldAsk) || !strings.Contains(err.Error(), "locked") {
			t.Fatalf("USER %q, locked: %v", user, err)
		}
		if err := deleteKeychainItem(keychainSvc); !errors.Is(err, errWouldAsk) {
			t.Fatalf("delete while locked: %v", err)
		}
		security("unlock-keychain", "-p", "test")
		if err := deleteKeychainItem(keychainSvc); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if got, err := keychainCandidates(); err != nil || len(got) != 0 {
			t.Fatalf("after the delete: %d logins, %v", len(got), err)
		}
	}

	t.Setenv("USER", "me")
	security("add-generic-password", "-s", keychainSvc, "-a", "me", "-w", "made-up", "-T", "")
	if _, err := keychainCandidates(); !errors.Is(err, errWouldAsk) {
		t.Fatalf("the login another program saved: %v", err)
	}
	if err := writeKeychainCreds(&Creds{AccessToken: "x"}); !errors.Is(err, errWouldAsk) {
		t.Fatalf("a write over it: %v", err)
	}
	// A placed account's: unread, not logged out. Several at once.
	dir := t.TempDir()
	security("add-generic-password", "-s", keychainSvcFor(dir), "-a", "me", "-w", "made-up", "-T", "")
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := readPlacedCreds(Account{Email: "a@example.com", Dir: dir})
			if !errors.Is(err, errWouldAsk) {
				t.Errorf("placed: %v", err)
			}
			noteSkipped(err)
		}()
	}
	wg.Wait()
}
