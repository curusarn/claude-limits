package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTokenServer counts refresh requests. Until release is closed it holds
// every request without answering: the server has "rotated" the token, the
// answer never arrives - what a Mac going back to sleep mid-refresh sees.
func fakeTokenServer(t *testing.T) (hits *atomic.Int32, release chan struct{}) {
	hits = &atomic.Int32{}
	release = make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		<-release
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("new-access-%d", n), "refresh_token": fmt.Sprintf("new-refresh-%d", n), "expires_in": 28800,
		})
	}))
	old := oauthTokenURL
	oauthTokenURL = srv.URL
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		srv.Close()
		oauthTokenURL = old
	})
	return hits, release
}

func awake(t *testing.T, dark bool) {
	oldStart := runStart
	runStart = time.Now() // each test is a fresh run
	t.Cleanup(func() { runStart = oldStart })
	old := inDarkWake
	inDarkWake = func() bool { return dark }
	t.Cleanup(func() { inDarkWake = old })
}

// expiredAccounts stores n dormant accounts whose access tokens have expired.
func expiredAccounts(t *testing.T, n int) []Account {
	t.Setenv("CLAUDE_LIMITS_CONFIG_DIR", t.TempDir())
	t.Setenv("CLAUDE_LIMITS_CACHE_DIR", t.TempDir())
	var accs []Account
	for i := 0; i < n; i++ {
		email := fmt.Sprintf("a%d@example.com", i)
		c := &Creds{AccessToken: "old-access-" + email, RefreshToken: "old-refresh-" + email,
			ExpiresAt: time.Now().Add(-time.Hour).UnixMilli(), RefreshTokenExpiresAt: time.Now().Add(10 * 24 * time.Hour).UnixMilli()}
		if err := writeStoredCreds(email, c); err != nil {
			t.Fatal(err)
		}
		accs = append(accs, Account{Source: "stored", Email: email})
	}
	return accs
}

// After a night asleep every saved account has expired, and the first run
// refreshes them. While one refresh's answer is outstanding, no other may go
// out: a lost answer then costs one account, not all of them (2027-01-01:
// four refreshes in 2 ms, all four lost to the Mac falling asleep).
func TestRefreshesGoOutOneAtATime(t *testing.T) {
	awake(t, false)
	accs := expiredAccounts(t, 4)
	hits, release := fakeTokenServer(t)

	var wg sync.WaitGroup
	for _, acc := range accs {
		wg.Add(1)
		go func() { defer wg.Done(); getCreds(acc, localLogin{}) }()
	}
	time.Sleep(500 * time.Millisecond)
	if got := hits.Load(); got != 1 {
		t.Fatalf("%d refreshes in flight at once, want 1", got)
	}
	close(release)
	wg.Wait()
	if got := hits.Load(); got != 4 {
		t.Fatalf("%d refreshes in all, want 4 (one per account)", got)
	}
	for i, acc := range accs {
		c, err := readStoredCreds(acc.key())
		if err != nil || c.RefreshToken == "old-refresh-"+acc.Email {
			t.Fatalf("account %d: rotated pair not saved (err %v)", i, err)
		}
	}
}

// In a dark wake nothing is refreshed, the stored pair stays as it was, and
// the account is not reported as needing a new login.
func TestNoRefreshInADarkWake(t *testing.T) {
	awake(t, true)
	accs := expiredAccounts(t, 1)
	hits, _ := fakeTokenServer(t)

	_, _, err := getCreds(accs[0], localLogin{})
	if !errors.Is(err, errDarkWake) {
		t.Fatalf("err = %v, want errDarkWake", err)
	}
	if errors.Is(err, errNeedsLogin) {
		t.Fatal("a dark wake reported as needs_login")
	}
	if hits.Load() != 0 {
		t.Fatalf("%d refreshes sent in a dark wake", hits.Load())
	}
	if c, _ := readStoredCreds(accs[0].key()); c.RefreshToken != "old-refresh-a0@example.com" {
		t.Fatal("stored pair changed in a dark wake")
	}
	r := collect(accs[0], localLogin{}, false)
	if r.NeedsLogin {
		t.Fatalf("collect: NeedsLogin in a dark wake: %q", r.Err)
	}
}

// A run that waited for the lock while another rotated the same account uses
// the rotated pair instead of spending the old token a second time.
func TestAdoptsAPairRotatedWhileWaiting(t *testing.T) {
	awake(t, false)
	accs := expiredAccounts(t, 1)
	hits, release := fakeTokenServer(t)
	close(release)

	unlock, err := lockRefresh(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	type res struct {
		c   *Creds
		err error
	}
	done := make(chan res, 1)
	go func() { c, _, err := getCreds(accs[0], localLogin{}); done <- res{c, err} }()
	time.Sleep(200 * time.Millisecond)
	fresh := &Creds{AccessToken: "other-run-access", RefreshToken: "other-run-refresh", ExpiresAt: time.Now().Add(8 * time.Hour).UnixMilli()}
	if err := writeStoredCreds(accs[0].key(), fresh); err != nil {
		t.Fatal(err)
	}
	unlock()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.c.RefreshToken != "other-run-refresh" || hits.Load() != 0 {
		t.Fatalf("got refresh token %q after %d refreshes, want the other run's and none", r.c.RefreshToken, hits.Load())
	}
}

// The lock wait can span a sleep: the dark-wake check is made again once the
// lock is held (merge-risk finding on claude-limits#5).
func TestDarkWakeCheckedAgainAfterTheLock(t *testing.T) {
	oldStart := runStart
	runStart = time.Now()
	t.Cleanup(func() { runStart = oldStart })
	var calls atomic.Int32
	old := inDarkWake
	inDarkWake = func() bool { return calls.Add(1) > 1 } // awake before the wait, asleep after
	t.Cleanup(func() { inDarkWake = old })
	accs := expiredAccounts(t, 1)
	hits, _ := fakeTokenServer(t)

	if _, _, err := getCreds(accs[0], localLogin{}); !errors.Is(err, errDarkWake) {
		t.Fatalf("err = %v, want errDarkWake", err)
	}
	if hits.Load() != 0 {
		t.Fatal("refreshed after the Mac fell asleep during the lock wait")
	}
}

// A refresh that can't get the lock in time doesn't start late in the run
// (where Hyperfocus's 30 s kill could cut off its answer): it gives up,
// untouched and not needs_login, and tries again at the next run.
func TestNoLateRefreshWhenTheLockStaysTaken(t *testing.T) {
	awake(t, false)
	oldStart, oldBy := runStart, refreshStartBy
	runStart, refreshStartBy = time.Now(), 300*time.Millisecond
	t.Cleanup(func() { runStart, refreshStartBy = oldStart, oldBy })
	accs := expiredAccounts(t, 1)
	hits, _ := fakeTokenServer(t)

	unlock, err := lockRefresh(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	start := time.Now()
	_, _, err = getCreds(accs[0], localLogin{})
	if !errors.Is(err, errRefreshBusy) || errors.Is(err, errNeedsLogin) {
		t.Fatalf("err = %v, want errRefreshBusy", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("waited %v for the lock", waited)
	}
	if hits.Load() != 0 {
		t.Fatal("refreshed without the lock")
	}
}

// Late in a run (time spent before the refresh: a slow usage call, the
// keychain) a refresh isn't started at all: its answer could arrive after the
// 30 s kill and the token would be spent for nothing.
func TestNoRefreshStartedLateInARun(t *testing.T) {
	awake(t, false)
	runStart = time.Now().Add(-22 * time.Second) // 3 s left before refreshEndBy
	accs := expiredAccounts(t, 1)
	hits, _ := fakeTokenServer(t)
	if _, _, err := getCreds(accs[0], localLogin{}); !errors.Is(err, errRefreshBusy) {
		t.Fatalf("err = %v, want errRefreshBusy", err)
	}
	if hits.Load() != 0 {
		t.Fatal("a refresh started with 3 s left in the run")
	}
}

// switch (liveProfile) says "try again", not "sign in again", when its
// refresh was only put off.
func TestSwitchRefreshPutOffIsNotNeedsLogin(t *testing.T) {
	awake(t, true)
	expiredAccounts(t, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	t.Cleanup(srv.Close)
	oldP := profileURL
	profileURL = srv.URL
	t.Cleanup(func() { profileURL = oldP })
	c := &Creds{AccessToken: "a", RefreshToken: "r", Scopes: []string{"user:inference"}}
	_, err := liveProfile("x@example.com", c, nil)
	if err == nil || errors.Is(err, errNeedsLogin) || !errors.Is(err, errDarkWake) {
		t.Fatalf("err = %v, want a try-again error wrapping errDarkWake", err)
	}
}
