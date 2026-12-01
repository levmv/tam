package daemon

import (
	"errors"
	"io/fs"
	"os"
	"testing"

	"tam/internal/netpolicy"
	"tam/internal/roster"
)

func TestJoinRejectsNonprivateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	d, err := Open(Config{Directory: dir, Join: true, Network: netpolicy.Config{Interface: "tam0"}, Limits: roster.DefaultLimits()})
	if d != nil {
		_ = d.Close()
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("opened nonprivate join state: %v", err)
	}
}
