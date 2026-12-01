package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// checkDiff uses Git's whitespace rules and attributes for both tracked changes
// and new files. Ignored scratch files are outside the repository checks.
func checkDiff(root string) error {
	for _, args := range [][]string{{"diff", "--check"}, {"diff", "--cached", "--check"}} {
		if out, err := gitOutput(root, args...); err != nil {
			return fmt.Errorf("git %s: %w\n%s", strings.Join(args, " "), err, out)
		}
	}
	files, err := gitOutput(root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return fmt.Errorf("git ls-files: %w\n%s", err, files)
	}
	for path := range strings.SplitSeq(string(files), "\x00") {
		if path == "" {
			continue
		}
		out, err := gitOutput(root, "diff", "--no-index", "--check", "--", os.DevNull, path)
		// --no-index returns 1 for differences even when --check finds no errors.
		var status *exec.ExitError
		if err != nil && !(errors.As(err, &status) && status.ExitCode() == 1 && len(out) == 0) {
			return fmt.Errorf("git diff --check %q: %w\n%s", path, err, out)
		}
	}
	return nil
}

func gitOutput(root string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = root
	return cmd.CombinedOutput()
}
