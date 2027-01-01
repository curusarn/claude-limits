package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every test run gets its own config and cache directories, set before any
// test starts. A test's t.Setenv restores these, never the real home, so a
// goroutine that outlives its test (a failing refresh test) can't write into
// the real store: on 2027-01-01 one wrote four fake accounts into
// ~/.config/claude-limits/creds, where the real runs listed them.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "claude-limits-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("CLAUDE_LIMITS_CONFIG_DIR", filepath.Join(dir, "config"))
	os.Setenv("CLAUDE_LIMITS_CACHE_DIR", filepath.Join(dir, "cache"))
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestTestsNeverUseTheRealStore(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	for name, d := range map[string]string{"config": configDir(), "cache": cacheDir()} {
		if strings.HasPrefix(d, home+string(os.PathSeparator)) {
			t.Errorf("tests use the real %s directory %s", name, d)
		}
	}
}
