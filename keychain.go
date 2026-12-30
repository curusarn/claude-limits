package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
)

// testKeychain: tests point every keychain call at a keychain file of their own.
var testKeychain string

// errWouldAsk: the call was skipped, since macOS would have put a dialog up.
var errWouldAsk = errors.New("keychain not used")

// keychainGuard refuses a keychain call macOS would ask the user about. The
// dialog takes the screen over whatever they're doing, and Hyperfocus runs
// this in the background every few minutes.
func keychainGuard(svc, acct string, write bool) error {
	if err := keychainWouldAsk(svc, acct, write); err != nil {
		return fmt.Errorf("%w: %q: %v", errWouldAsk, svc, err)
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

var saidWouldAsk = map[string]bool{}

// noteSkipped says on stderr, once each, which item wasn't read and why.
func noteSkipped(err error) {
	if errors.Is(err, errWouldAsk) && !saidWouldAsk[err.Error()] {
		saidWouldAsk[err.Error()] = true
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
}
