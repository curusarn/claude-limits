package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A dormant account past its refresh window reports needs_login, with the
// command that fixes it, and never touches the network.
func TestCollectLapsedAccountNeedsLogin(t *testing.T) {
	t.Setenv("CLAUDE_LIMITS_CONFIG_DIR", t.TempDir())
	t.Setenv("CLAUDE_LIMITS_CACHE_DIR", t.TempDir())
	past := time.Now().Add(-2 * time.Hour).UnixMilli()
	if err := writeStoredCreds("a@example.com", &Creds{AccessToken: "x", RefreshToken: "y", ExpiresAt: past, RefreshTokenExpiresAt: past}); err != nil {
		t.Fatal(err)
	}
	r := collect(Account{Source: "stored", Email: "a@example.com"}, localLogin{}, false)
	if !r.NeedsLogin {
		t.Fatalf("NeedsLogin = false, err %q", r.Err)
	}
	if !strings.Contains(r.Err, "claude-limits login --email a@example.com") {
		t.Fatalf("error doesn't say how to sign in again: %q", r.Err)
	}
}

func TestNoStoredTokenNeedsLogin(t *testing.T) {
	t.Setenv("CLAUDE_LIMITS_CONFIG_DIR", t.TempDir())
	_, _, err := getCreds(Account{Source: "stored", Email: "b@example.com"}, localLogin{})
	if !errors.Is(err, errNeedsLogin) {
		t.Fatalf("err = %v", err)
	}
}

// Only the token endpoint refusing the refresh token means a new login is
// needed; an outage or a rate limit is worth retrying.
func TestRefreshRejected(t *testing.T) {
	for status, want := range map[int]bool{400: true, 401: true, 403: true, 429: false, 500: false, 503: false} {
		if got := refreshRejected(&httpError{status: status}); got != want {
			t.Errorf("HTTP %d: refreshRejected = %v, want %v", status, got, want)
		}
	}
	if refreshRejected(fmt.Errorf("token refresh: dial tcp: no route to host")) {
		t.Error("a network error counted as rejected")
	}
}

// --email fills in the login page the way `claude auth login --email` does.
func TestAuthorizeURLLoginHint(t *testing.T) {
	u, _ := url.Parse(authorizeURL(oauthAuthorizeClaudeAI, "http://localhost:1/callback", "c", "s", "a@example.com"))
	if got := u.Query().Get("login_hint"); got != "a@example.com" {
		t.Fatalf("login_hint = %q", got)
	}
	u, _ = url.Parse(authorizeURL(oauthAuthorizeClaudeAI, "http://localhost:1/callback", "c", "s", ""))
	if u.Query().Has("login_hint") {
		t.Fatal("login_hint sent without --email")
	}
}
