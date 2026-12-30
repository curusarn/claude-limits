package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// testKeychain: tests point every `security` call at a keychain file of their
// own, so none of them can change the login keychain.
var testKeychain string

// errWouldAsk: the call was skipped, since macOS would have put a dialog up.
var errWouldAsk = errors.New("skipped a keychain call")

// wouldAsk is errWouldAsk that reads as its reason alone.
type wouldAsk struct{ why error }

func (e *wouldAsk) Error() string        { return e.why.Error() }
func (e *wouldAsk) Is(target error) bool { return target == errWouldAsk }

// keychainGuard refuses a keychain call macOS would ask the user about. The
// dialog takes the screen over whatever they're doing, and Hyperfocus runs
// this in the background every few minutes.
func keychainGuard(svc, acct string, write bool) error {
	if err := keychainWouldAsk(svc, acct, write); err != nil {
		return &wouldAsk{err}
	}
	return nil
}

func securityCommand(args ...string) *exec.Cmd {
	if testKeychain != "" {
		args = append(args, testKeychain)
	}
	return exec.Command("security", args...)
}

// findKeychainPassword is `security find-generic-password -w`, never with a
// dialog. acct "": whichever account comes first.
func findKeychainPassword(svc, acct string) ([]byte, error) {
	if err := keychainGuard(svc, acct, false); err != nil {
		return nil, err
	}
	args := []string{"find-generic-password", "-s", svc}
	if acct != "" {
		args = append(args, "-a", acct)
	}
	return securityCommand(append(args, "-w")...).Output()
}

// deleteKeychainItem deletes Claude Code's item of a service, never with a
// dialog.
func deleteKeychainItem(svc string) error {
	if err := keychainGuard(svc, keychainAccountName(), true); err != nil {
		return err
	}
	out, err := securityCommand("delete-generic-password", "-s", svc, "-a", keychainAccountName()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

var saidWouldAsk sync.Map // accounts are read in parallel

// noteSkipped says on stderr, once each, which item wasn't read and why.
func noteSkipped(err error) {
	if !errors.Is(err, errWouldAsk) {
		return
	}
	if _, said := saidWouldAsk.LoadOrStore(err.Error(), true); !said {
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
}
