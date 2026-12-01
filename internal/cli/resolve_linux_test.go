package cli

import (
	"io"
	"strings"
	"testing"

	"tam/internal/ctl"
)

func TestResolveRejectsOverlongHashes(t *testing.T) {
	valid := strings.Repeat("a", 64)
	long := valid + "aa"
	for _, args := range [][]string{
		{"--use", long, "--expect", valid},
		{"--use", valid, "--expect", long},
	} {
		c := cli{out: io.Discard, errOut: io.Discard}
		if got := c.resolveConflict(t.Context(), args); got != ctl.ExitUsage {
			t.Fatalf("overlong hash returned exit %d", got)
		}
	}
}
