// Package netnstest runs real network tests in disposable child namespaces.
package netnstest

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Enter reexecutes the current test under unshare. The caller returns when
// Enter is false; only the isolated child executes the network test body.
func Enter(t *testing.T) bool {
	t.Helper()
	return EnterFor(t, time.Minute)
}

// EnterFor is Enter with a longer deadline for tests of real protocol timers.
func EnterFor(t *testing.T, timeout time.Duration) bool {
	t.Helper()
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if parent := os.Getenv("TAM_TEST_PARENT_NETNS"); parent != "" {
		if parent == current {
			t.Fatal("network test was not isolated")
		}
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pattern := strings.Split(t.Name(), "/")
	for i, name := range pattern {
		pattern[i] = "^" + regexp.QuoteMeta(name) + "$"
	}
	cmd := exec.CommandContext(ctx, "unshare", "--user", "--map-root-user", "--net", os.Args[0], "-test.run", strings.Join(pattern, "/"), "-test.v")
	cmd.Env = append(WithFastRaceExit(os.Environ()), "TAM_TEST_PARENT_NETNS="+current)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated network test: %v\n%s", err, out)
	}
	t.Logf("%s", out)
	return false
}

// WithFastRaceExit disables the race detector's default 1-second sleep on child
// process exit while preserving any caller-supplied GORACE options.
func WithFastRaceExit(env []string) []string {
	out := make([]string, 0, len(env)+1)
	found := false
	for _, entry := range env {
		if val, ok := strings.CutPrefix(entry, "GORACE="); ok {
			found = true
			if !strings.Contains(val, "atexit_sleep_ms=") {
				if val == "" {
					entry = "GORACE=atexit_sleep_ms=0"
				} else {
					entry = "GORACE=" + val + ",atexit_sleep_ms=0"
				}
			}
		}
		out = append(out, entry)
	}
	if !found {
		out = append(out, "GORACE=atexit_sleep_ms=0")
	}
	return out
}
