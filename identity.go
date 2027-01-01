package main

// Account identity comes from the API, never from local labels.
//
// The bug this design fixes (2026-09-08): the keychain account was labeled from
// ~/.claude.json's oauthAccount.emailAddress - a file that can lag the actual
// credentials by a whole login. Claude Code held one account's tokens while
// ~/.claude.json still named a different account, so that account's at-limit
// usage rendered under the wrong email. Identity is therefore resolved
// from the token itself:
//
//	GET https://api.anthropic.com/api/oauth/profile  -> account.email
//
// and memoized per exact access token (sha256 -> email) so rotation re-resolves
// but a cached identity can never mislabel. Fallback order when the API is
// unreachable: JWT claims in the token (rare - Claude tokens are opaque), then
// "unresolved" - never a guessed or stale label.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// profileURL is a var so tests can point it at a fake server.
var profileURL = "https://api.anthropic.com/api/oauth/profile"

// oauthProfile is what Claude Code keeps in ~/.claude.json's oauthAccount
// (the parts a login switch must rewrite), plus the subscription/tier fields the
// header renders. Tier/subscription come straight from the profile's
// organization block, the same source Claude Code uses (its `rrn`).
type oauthProfile struct {
	Email            string
	AccountUUID      string
	OrgUUID          string
	RateLimitTier    string // organization.rate_limit_tier, e.g. "default_claude_max_20x"
	SubscriptionType string // organization_type mapped, e.g. "max"
}

// orgTypeToSubscription mirrors Claude Code's organization_type -> subscription
// map (its `dhe`).
var orgTypeToSubscription = map[string]string{
	"claude_max":        "max",
	"claude_pro":        "pro",
	"claude_enterprise": "enterprise",
	"claude_team":       "team",
}

func fetchProfileEmail(accessToken string) (string, error) {
	p, err := fetchProfile(accessToken)
	if err != nil {
		return "", err
	}
	return p.Email, nil
}

func fetchProfile(accessToken string) (oauthProfile, error) {
	req, _ := http.NewRequest("GET", profileURL, nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", "claude-code/"+claudeVersion())
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	resp, err := httpClient.Do(req)
	if err != nil {
		return oauthProfile{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return oauthProfile{}, &httpError{resp.StatusCode, fmt.Sprintf("profile API: HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200)), 0}
	}
	var p struct {
		Account struct {
			UUID         string `json:"uuid"`
			Email        string `json:"email"`
			EmailAddress string `json:"email_address"`
		} `json:"account"`
		Organization struct {
			UUID             string `json:"uuid"`
			OrganizationType string `json:"organization_type"`
			RateLimitTier    string `json:"rate_limit_tier"`
		} `json:"organization"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return oauthProfile{}, fmt.Errorf("profile API: bad response: %w", err)
	}
	email := p.Account.Email
	if email == "" {
		email = p.Account.EmailAddress
	}
	return oauthProfile{
		Email:            email,
		AccountUUID:      p.Account.UUID,
		OrgUUID:          p.Organization.UUID,
		RateLimitTier:    p.Organization.RateLimitTier,
		SubscriptionType: orgTypeToSubscription[p.Organization.OrganizationType],
	}, nil
}

// jwtEmail best-effort extracts an email claim if the token is a JWT.
// Claude OAuth tokens are opaque (sk-ant-oat...), so this usually returns "".
func jwtEmail(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Email
}

// ---- per-token identity memo (sha256(token) -> email) ----
//
// Keyed by the exact token, so it can never cross accounts: a rotated token is
// a cache miss and re-resolves against the API.

var identityMu sync.Mutex

func identityPath() string { return filepath.Join(cacheDir(), "identities.json") }

func tokenKey(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

func readIdentityMemo() map[string]string {
	m := map[string]string{}
	if b, err := os.ReadFile(identityPath()); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func memoEmail(tok string) string {
	identityMu.Lock()
	defer identityMu.Unlock()
	return readIdentityMemo()[tokenKey(tok)]
}

func memoizeEmail(tok, email string) {
	if tok == "" || email == "" {
		return
	}
	identityMu.Lock()
	defer identityMu.Unlock()
	m := readIdentityMemo()
	m[tokenKey(tok)] = email
	if err := os.MkdirAll(cacheDir(), 0o700); err != nil {
		return
	}
	b, _ := json.Marshal(m)
	_ = atomicWrite(identityPath(), b, 0o600)
}

// resolveEmail returns the verified account email for an access token:
// memo (exact-token) -> profile API -> JWT claims -> error. Never a local label.
func resolveEmail(accessToken string) (string, error) {
	if accessToken == "" {
		return "", errors.New("no access token")
	}
	if e := memoEmail(accessToken); e != "" {
		return e, nil
	}
	e, err := fetchProfileEmail(accessToken)
	if err == nil && e != "" {
		memoizeEmail(accessToken, e)
		return e, nil
	}
	if err == nil {
		err = errors.New("profile API returned no email")
	}
	if e := jwtEmail(accessToken); e != "" {
		return e, nil
	}
	return "", err
}
