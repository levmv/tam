package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestFuzzRunnerFailures(t *testing.T) {
	for _, tc := range []struct {
		mode string
		code int
		log  string
	}{
		{"list_error", 7, "list\n"},
		{"compile_error", 8, "list\ncompile\n"},
		{"fuzz_error", 9, "list\ncompile\nlist-tests\nfuzz\n"},
		{"no_targets", 1, "list\ncompile\nlist-tests\n"},
		{"success", 0, "list\ncompile\nlist-tests\nfuzz\nfuzz\n"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			fakeGo := filepath.Join(dir, "go")
			logPath := filepath.Join(dir, "calls")
			plainDir := filepath.Join(dir, "plain")
			fuzzDir := filepath.Join(dir, "wire")
			for _, sub := range []string{plainDir, fuzzDir} {
				if err := os.MkdirAll(sub, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(plainDir, "plain_test.go"), []byte("package plain\nfunc TestOnly() {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(fuzzDir, "fuzz_test.go"), []byte("package wire\nfunc FuzzFirst(f *testing.F) {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fakeGo, []byte(fakeFuzzGo), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "../../scripts/fuzz-short.sh")
			cmd.Env = append(os.Environ(),
				"GO="+fakeGo,
				"FUZZ_TEST_MODE="+tc.mode,
				"FUZZ_TEST_LOG="+logPath,
				"FUZZ_PLAIN_DIR="+plainDir,
				"FUZZ_WIRE_DIR="+fuzzDir,
			)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil {
				t.Fatal(err)
			}
			if code := cmd.ProcessState.ExitCode(); code != tc.code {
				t.Fatalf("exit code %d, want %d: %s", code, tc.code, out)
			}
			calls, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(calls) != tc.log {
				t.Fatalf("calls: %q, want %q", calls, tc.log)
			}
			if tc.mode == "no_targets" && !strings.Contains(string(out), "No fuzz targets found") {
				t.Fatalf("missing no-targets diagnostic: %s", out)
			}
			if tc.mode == "success" && (!strings.Contains(string(out), "Fuzzing tam/internal/wire/FuzzFirst") || !strings.Contains(string(out), "Fuzzing tam/internal/wire/FuzzSecond")) {
				t.Fatalf("missing target diagnostics: %s", out)
			}
		})
	}
}

// A partial package list with a failure must stop before any test invocation.
// Packages without Fuzz* functions must be skipped without compiling, and a
// failed fuzz target must stop the runner before it reaches the next target.
const fakeFuzzGo = `#!/bin/sh
set -eu
case "$1" in
    env)
        printf '\n'
        ;;
    list)
        printf 'list\n' >> "$FUZZ_TEST_LOG"
        printf 'tam/internal/plain\t%s\tplain_test.go \n' "$FUZZ_PLAIN_DIR"
        printf 'tam/internal/wire\t%s\tfuzz_test.go \n' "$FUZZ_WIRE_DIR"
        if [ "$FUZZ_TEST_MODE" = list_error ]; then
            echo 'simulated package listing failure' >&2
            exit 7
        fi
        ;;
    test)
        shift
        out=""
        pkg=""
        while [ $# -gt 0 ]; do
            case "$1" in
                -c|-fuzz=.)
                    shift
                    ;;
                -o)
                    out="$2"
                    shift 2
                    ;;
                *)
                    pkg="$1"
                    shift
                    ;;
            esac
        done
        if [ "$pkg" != "tam/internal/wire" ] || [ -z "$out" ]; then
            exit 98
        fi
        printf 'compile\n' >> "$FUZZ_TEST_LOG"
        if [ "$FUZZ_TEST_MODE" = compile_error ]; then
            echo 'simulated compilation failure' >&2
            exit 8
        fi
        cat > "$out" <<'EOF'
#!/bin/sh
set -eu
case " $* " in
    *" -test.list "*)
        printf 'list-tests\n' >> "$FUZZ_TEST_LOG"
        if [ "$FUZZ_TEST_MODE" != no_targets ]; then
            printf 'FuzzFirst\nFuzzSecond\n'
        fi
        ;;
    *" -test.fuzz "*)
        printf 'fuzz\n' >> "$FUZZ_TEST_LOG"
        if [ "$FUZZ_TEST_MODE" = fuzz_error ]; then
            echo 'simulated fuzz failure' >&2
            exit 9
        fi
        ;;
    *) exit 97 ;;
esac
EOF
        chmod 700 "$out"
        ;;
    *) exit 99 ;;
esac
`
