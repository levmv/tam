package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func initGit(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if out, err := gitOutput(root, "init", "--quiet"); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	if out, err := gitOutput(root, "config", "core.whitespace", "blank-at-eol,blank-at-eof,space-before-tab"); err != nil {
		t.Fatalf("git config: %v\n%s", err, out)
	}
	return root
}

func TestDiffWhitespaceInEachGitState(t *testing.T) {
	for _, state := range []string{"untracked", "staged", "unstaged"} {
		t.Run(state, func(t *testing.T) {
			root := initGit(t)
			name := "notes with spaces.md"
			path := filepath.Join(root, name)
			write := func(body string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if state == "unstaged" {
				write("# Notes\n")
			} else {
				write("# Notes \n")
			}
			if state != "untracked" {
				if out, err := gitOutput(root, "add", "--", name); err != nil {
					t.Fatalf("git add: %v\n%s", err, out)
				}
			}
			if state == "unstaged" {
				write("# Notes \n")
			}
			if err := checkDiff(root); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("missed whitespace in %s file: %v", state, err)
			}
		})
	}
}

func TestDiffRespectsAttributesAndIgnoredFiles(t *testing.T) {
	root := initGit(t)
	for name, body := range map[string]string{
		".gitignore":     "ignored.md\n",
		".gitattributes": "*.txt whitespace=-blank-at-eol\n",
		"ignored.md":     "# Notes \n\n",
		"raw output.txt": "benchmark output \n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkDiff(root); err != nil {
		t.Fatal(err)
	}
}
