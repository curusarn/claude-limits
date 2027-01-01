package main

// Refreshing a saved (dormant) account's token safely.
//
// The refresh token rotates on every use, and the server rotates it as soon
// as the request arrives: a refresh whose ANSWER is lost (the Mac went back
// to sleep, the process was killed, the connection dropped) has spent the
// stored token, and the next try gets HTTP 400 invalid_grant. There is no way
// back from that but a browser login. Seen on 2027-01-01: a run in a
// maintenance dark wake, the Mac already on its way back to sleep, found all
// four saved accounts expired overnight and sent their four refreshes within
// 2 ms; the Mac slept before any answer came back, and all four were lost.
//
// So:
//   - no refresh in a macOS dark wake (vm.darkwake_mode is 1): it waits for
//     a full wake, and the last reading is shown meanwhile;
//   - one refresh at a time, across goroutines and processes (a flock on
//     creds/.refresh.lock): a lost answer costs at most the one account in
//     flight, and the others wait instead of going out with it;
//   - after taking the lock, the stored pair is read again: if another run
//     rotated it meanwhile, that pair is used instead of spending a token
//     that is already gone.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// errDarkWake: a refresh put off until the Mac is fully awake. Not a lost
// login: the stored pair is untouched.
var errDarkWake = errors.New("the Mac is in a dark wake (asleep): the saved login refreshes at the next full wake")

// inDarkWake reports whether macOS is in a dark wake (Power Nap, maintenance
// wake): powerd sets vm.darkwake_mode to 1 on each one ("vm.darkwake_mode:
// 0 -> 1" in its log) and it is 0 in a full wake. Overridable for tests.
var inDarkWake = func() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	out, err := exec.Command("sysctl", "-n", "vm.darkwake_mode").Output()
	return err == nil && strings.TrimSpace(string(out)) == "1"
}

// lockRefresh takes the exclusive refresh lock (blocking) and returns its release.
func lockRefresh() (func(), error) {
	dir := filepath.Join(configDir(), "creds")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, ".refresh.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("refresh lock: %w", err)
	}
	return func() { f.Close() }, nil // closing releases the flock
}

// refreshStored refreshes a dormant account's stored pair in place and saves
// the rotated pair. c is what the caller read from disk before deciding to
// refresh.
func refreshStored(acc Account, c *Creds) error {
	if inDarkWake() {
		return errDarkWake
	}
	unlock, err := lockRefresh()
	if err != nil {
		return err
	}
	defer unlock()
	// Someone rotated it while we waited: theirs is the live pair.
	if cur, err := readStoredCreds(acc.key()); err == nil && cur.RefreshToken != "" && cur.RefreshToken != c.RefreshToken {
		*c = *cur
		return nil
	}
	if err := refreshCreds(c); err != nil {
		return err
	}
	if err := writeStoredCreds(acc.key(), c); err != nil {
		return fmt.Errorf("CRITICAL: token rotated but could not be saved: %w", err)
	}
	return nil
}
