package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFormattingIncludesTaggedSources(t *testing.T) {
	root := t.TempDir()
	for _, prefix := range []string{"", "//go:build tamdebug\n\n"} {
		path := filepath.Join(root, "source.go")
		before := []byte(prefix + "package p\nfunc F( ) {}\n")
		if err := os.WriteFile(path, before, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkTree(root, true); err != nil {
			t.Fatal(err)
		}
		if body, err := os.ReadFile(path); err != nil || !bytes.Equal(body, before) {
			t.Fatal("documentation check changed a Go source", err)
		}
		if err := checkTree(root, false); err != nil {
			t.Fatal(err)
		}
		want := prefix + "package p\n\nfunc F() {}\n"
		if body, err := os.ReadFile(path); err != nil || string(body) != want {
			t.Fatalf("source was not formatted: %q, %v", body, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatal("formatting changed file permissions", err)
		}
	}
}

func TestScratchDirectoryExcluded(t *testing.T) {
	root := t.TempDir()
	scratch := filepath.Join(root, "_local")
	if err := os.Mkdir(scratch, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, "draft.go"), []byte("unfinished Go source"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scratch, "notes.md"), []byte("[draft](missing.md)"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, docsOnly := range []bool{false, true} {
		if err := checkTree(root, docsOnly); err != nil {
			t.Fatalf("checked scratch files: %v", err)
		}
	}
	if err := os.Rename(scratch, filepath.Join(root, "source")); err != nil {
		t.Fatal(err)
	}
	if err := checkTree(root, false); err == nil {
		t.Fatal("ignored invalid source outside scratch directory")
	}
}

func TestEngineImports(t *testing.T) {
	for _, pkg := range []string{"node", "buffer", "session/noise", "wire", "roster", "keys", "acl", "ipcheck", "routing"} {
		for _, name := range []string{"crypto/rand", "math/rand", "math/rand/v2"} {
			for _, alias := range []string{"", "r ", "_ ", ". "} {
				src := []byte("package p\nimport " + alias + `"` + name + `"`)
				if err := checkImports("internal/"+pkg+"/p.go", src); err == nil {
					t.Errorf("accepted %s/%s with alias %q", pkg, name, alias)
				}
			}
		}
	}
	for _, path := range []string{"main_linux.go", "internal/link/udp.go", "tools/check/main.go"} {
		if err := checkImports(path, []byte("package p\nimport \"crypto/rand\"")); err != nil {
			t.Error(err)
		}
	}
}

func TestEngineDeterminismAST(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		src  string
		want bool // true means accepted
	}{
		{"net/netip allowed", "internal/node/a.go", "package p\nimport \"net/netip\"\nvar _ netip.Addr\n", true},
		{"net/url allowed", "internal/roster/a.go", "package p\nimport \"net/url\"\nvar _ url.URL\n", true},
		{"time.Unix allowed", "internal/node/a.go", "package p\nimport \"time\"\nvar _ = time.Unix(0, 0)\n", true},
		{"os rejected", "internal/node/a.go", "package p\nimport \"os\"\nvar _ = os.ErrNotExist\n", false},
		{"os/exec rejected", "internal/node/a.go", "package p\nimport \"os/exec\"\nvar _ = exec.ErrNotFound\n", false},
		{"syscall rejected", "internal/node/a.go", "package p\nimport \"syscall\"\nvar _ = syscall.EINTR\n", false},
		{"net rejected", "internal/node/a.go", "package p\nimport \"net\"\nvar _ net.Conn\n", false},
		{"net/http rejected", "internal/node/a.go", "package p\nimport \"net/http\"\nvar _ http.Client\n", false},
		{"io/fs allowed", "internal/node/a.go", "package p\nimport \"io/fs\"\nvar _ = fs.ErrNotExist\n", true},
		{"x/sys/unix rejected", "internal/wire/a.go", "package p\nimport \"golang.org/x/sys/unix\"\nvar _ = unix.EINTR\n", false},
		{"goroutine rejected", "internal/node/a.go", "package p\nfunc f() { go func() {}() }\n", false},
		{"time.Now rejected", "internal/node/a.go", "package p\nimport \"time\"\nfunc f() { _ = time.Now() }\n", false},
		{"aliased time.Since rejected", "internal/node/a.go", "package p\nimport clk \"time\"\nfunc f() { _ = clk.Since(clk.Time{}) }\n", false},
		{"time.Sleep rejected", "internal/routing/a.go", "package p\nimport \"time\"\nfunc f() { time.Sleep(0) }\n", false},
		{"time.AfterFunc ref rejected", "internal/node/a.go", "package p\nimport \"time\"\nvar _ = time.AfterFunc\n", false},
		{"dot-imported time rejected", "internal/node/a.go", "package p\nimport . \"time\"\nvar _ Time\n", false},
		{"test file may use os and go", "internal/node/a_test.go", "package p\nimport (\"os\"; \"time\")\nfunc f() { _ = os.TempDir(); _ = time.Now(); go func() {}() }\n", true},
		{"non-engine may use os and go", "internal/daemon/a.go", "package p\nimport (\"os\"; \"time\")\nfunc f() { _ = os.TempDir(); _ = time.Now(); go func() {}() }\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkImports(tc.path, []byte(tc.src))
			if (err == nil) != tc.want {
				t.Fatalf("checkImports(%s) err=%v, want accepted=%v", tc.path, err, tc.want)
			}
		})
	}
}

func TestTestnetImports(t *testing.T) {
	src := []byte("package p\nimport _ \"tam/internal/testnet\"")
	for _, path := range []string{"internal/node/main.go", "internal/admin/init.go", "main_linux.go"} {
		if err := checkImports(path, src); err == nil {
			t.Errorf("predictable identities accepted in %s", path)
		}
	}
	for _, path := range []string{"internal/acl/compile_test.go", "tools/measure_roster/main.go"} {
		if err := checkImports(path, src); err != nil {
			t.Errorf("test/tool import rejected in %s: %v", path, err)
		}
	}
}

func TestLocalLinks(t *testing.T) {
	dir := t.TempDir()
	other := filepath.Join(dir, "other.md")
	if err := os.WriteFile(other, []byte("# Эпоха и повторы INIT\n# Эпоха и повторы INIT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	page := filepath.Join(dir, "README.md")
	for _, tc := range []struct {
		link string
		good bool
	}{
		{"other.md#эпоха-и-повторы-init", true},
		{"other.md#эпоха-и-повторы-init-1", true},
		{"other.md#эпоха-и-повторы-init-2", false},
		{"other.md#missing", false},
		{"missing.md", false},
		{"https://example.com/missing", true},
	} {
		if err := os.WriteFile(page, []byte("[link]("+tc.link+")\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := checkLinks(page); (err == nil) != tc.good {
			t.Errorf("%s: %v", tc.link, err)
		}
	}

	// Links inside fenced code blocks (backtick or tilde) and inline code spans
	// are ignored, while links whose label contains inline code are still checked.
	fenced := "```markdown\n[ignored](missing.md)\n```\n~~~\n[also ignored](missing.md#nope)\n~~~\nInline `[ignored](missing.md)` and `` `[also](missing.md)` `` then [`real`](other.md#эпоха-и-повторы-init)\n"
	if err := os.WriteFile(page, []byte(fenced), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkLinks(page); err != nil {
		t.Fatalf("fenced or inline code link caused failure: %v", err)
	}
	if err := os.WriteFile(page, []byte("[`broken`](missing.md)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkLinks(page); err == nil {
		t.Fatal("missed broken link with inline code label")
	}
}
