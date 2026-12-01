package cli

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tam/deploy"
	"tam/internal/ctl"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

func TestSystemInstallMessage(t *testing.T) {
	const version = "v0.2.0"
	for _, tc := range []struct {
		name   string
		result systemInstallResult
		want   string
	}{
		{"install", systemInstallResult{binary: fileInstallResult{changed: true}, ready: true},
			"Installed tam v0.2.0.\nThe tam service is ready.\n"},
		{"update", systemInstallResult{binary: fileInstallResult{changed: true, previousVersion: "v0.1.0"}, ready: true},
			"Updated tam from v0.1.0 to v0.2.0.\nThe tam service is ready.\n"},
		{"same version, different build", systemInstallResult{binary: fileInstallResult{changed: true, previousVersion: version}, ready: true},
			"Updated tam v0.2.0 with a new build.\nThe tam service is ready.\n"},
		{"same binary", systemInstallResult{ready: true},
			"tam v0.2.0 is already installed.\nThe tam service is ready.\n"},
		{"new control group member", systemInstallResult{ready: true, controlUser: "alice"},
			"tam v0.2.0 is already installed.\nThe tam service is ready.\nEnabled tam commands for alice. Sign out and back in to use them without sudo.\n"},
		{"before init or join", systemInstallResult{binary: fileInstallResult{changed: true}},
			"Installed tam v0.2.0.\nTo create a network, run sudo tam init. To join one, run sudo tam join.\nThen run sudo tam install again to start the service.\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.result.message(version); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInspectServiceSetupWithSavedInvitation(t *testing.T) {
	files := memfs.New()
	if err := storage.ReplaceFile(files, "join.invite", []byte("saved invitation")); err != nil {
		t.Fatal(err)
	}
	if setup, err := inspectServiceSetup(files); err != nil || setup != setupJoining {
		t.Fatalf("saved invitation produced %v, %v", setup, err)
	}
}

func TestOpenRCAssetsEmbedded(t *testing.T) {
	for _, tc := range []struct {
		path    string
		contain string
	}{
		{"openrc/tam", `supervisor="supervise-daemon"`},
		{"openrc/tam", `tam_interface`},
		{"openrc/tam-boot-guard", `timeout -k 1 5 /usr/local/bin/tam`},
		{"openrc/tam-boot-guard", `boot-guard --user tam`},
		{"openrc/tam-boot-guard", `/run/tam-boot-guard.failed`},
		{"openrc/tam-boot-guard", `/etc/conf.d/tam`},
		{"openrc/tam.modules", "tun"},
	} {
		raw, err := fs.ReadFile(deploy.Files, tc.path)
		if err != nil {
			t.Fatalf("missing embedded asset %s: %v", tc.path, err)
		}
		if !strings.Contains(string(raw), tc.contain) {
			t.Fatalf("%s did not contain %q", tc.path, tc.contain)
		}
	}
}

func TestOpenRCChildPID(t *testing.T) {
	root := t.TempDir()
	if pid, err := openrcChildPID(root, "tam"); err != nil || pid != 0 {
		t.Fatalf("stopped service returned %d, %v", pid, err)
	}
	if err := os.MkdirAll(filepath.Join(root, "started"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "started", "tam"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if pid, err := openrcChildPID(root, "tam"); err != nil || pid != 0 {
		t.Fatalf("started service without child_pid returned %d, %v", pid, err)
	}
	optDir := filepath.Join(root, "options", "tam")
	if err := os.MkdirAll(optDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(optDir, "child_pid"), []byte("4217\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if pid, err := openrcChildPID(root, "tam"); err != nil || pid != 4217 {
		t.Fatalf("started service returned %d, %v, want 4217", pid, err)
	}
	if err := os.WriteFile(filepath.Join(optDir, "child_pid"), []byte("not-a-pid\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := openrcChildPID(root, "tam"); err == nil {
		t.Fatal("accepted invalid child_pid")
	}
}

func TestOpenRCBootGuardIssue(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "tam-boot-guard.failed")
	uid := uint32(os.Geteuid())
	if issue := openrcBootGuardIssue(path, uid); issue != nil {
		t.Fatalf("unexpected boot guard issue: %+v", issue)
	}
	if err := os.WriteFile(path, []byte("timed out\x1b[31m\nsecond line\n"), 0644); err != nil {
		t.Fatal(err)
	}
	issue := openrcBootGuardIssue(path, uid)
	if issue == nil || issue.Component != "boot" || issue.Code != "boot_guard_failed" ||
		!strings.Contains(issue.Message, "(timed out[31m)") || strings.Contains(issue.Message, "\x1b") ||
		strings.Contains(issue.Message, "second line") {
		t.Fatalf("unexpected failed boot guard issue: %+v", issue)
	}
	if issue := openrcBootGuardIssue(path, uid+1); issue != nil {
		t.Fatalf("accepted failure file owned by wrong UID: %+v", issue)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if issue := openrcBootGuardIssue(link, uid); issue != nil {
		t.Fatalf("followed symlink for failure file: %+v", issue)
	}
	if err := os.WriteFile(path, []byte("\n"), 0644); err != nil {
		t.Fatal(err)
	}
	issue = openrcBootGuardIssue(path, uid)
	if issue == nil || !strings.Contains(issue.Message, "(failed)") {
		t.Fatalf("empty failure file produced %+v", issue)
	}
}

func TestValidateAccountName(t *testing.T) {
	for _, valid := range []string{"tam", "alice", "ops-1", "user_2"} {
		if err := validateAccountName(valid); err != nil {
			t.Errorf("rejected valid username %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "-root", "a b", "a:b", "a/b", "a\nb"} {
		if err := validateAccountName(invalid); err == nil {
			t.Errorf("accepted invalid username %q", invalid)
		}
	}
}

func TestBootGuardUserValidation(t *testing.T) {
	var stderr bytes.Buffer
	if code := Run(t.Context(), []string{"boot-guard", "--user", "-bad"}, nil, io.Discard, &stderr); code != ctl.ExitUsage {
		t.Fatalf("invalid --user returned %d, stderr=%q", code, stderr.String())
	}
	stderr.Reset()
	if code := Run(t.Context(), []string{"boot-guard", "--user", "root"}, nil, io.Discard, &stderr); code != ctl.ExitLocal ||
		!strings.Contains(stderr.String(), "non-root") {
		t.Fatalf("--user root returned %d, stderr=%q", code, stderr.String())
	}
}
