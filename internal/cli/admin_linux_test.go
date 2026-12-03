package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/acl"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
	"tam/internal/testnet"
)

func passwordFile(t *testing.T, data []byte) int {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func TestAdminPasswordInput(t *testing.T) {
	for _, input := range [][]byte{[]byte("e\u0301\r"), bytes.Repeat([]byte{'p'}, admin.MaxPassword)} {
		for _, delimiter := range []string{"", "\nignored"} {
			fd := passwordFile(t, append(bytes.Clone(input), delimiter...))
			got, err := readAdminPassword(t.Context(), fd)
			if err != nil || !bytes.Equal(got, input) {
				t.Fatalf("password input length %d: %v", len(got), err)
			}
		}
	}
	fd := passwordFile(t, bytes.Repeat([]byte{'p'}, admin.MaxPassword+1))
	if _, err := readAdminPassword(t.Context(), fd); !errors.Is(err, admin.ErrPassword) {
		t.Fatalf("accepted overlong password: %v", err)
	}
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pipe[1])
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if _, err := readAdminPassword(ctx, pipe[0]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked input: %v", err)
	}
}

func passwordPTY(t *testing.T) (*os.File, int) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	slave, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(fmt.Sprintf("/dev/pts/%d", slave), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return master, fd
}

func TestAdminPasswordConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, confirmation string
		wantErr            error
	}{
		{"match", "example password", nil},
		{"mismatch", "different password", errPasswordMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, fd := passwordPTY(t)
			deadline := time.Now().Add(3 * time.Second)
			ctx, cancel := context.WithDeadline(t.Context(), deadline)
			if err := master.SetDeadline(deadline); err != nil {
				cancel()
				t.Fatal(err)
			}
			const first, repeat = "New password: ", "Repeat password: "
			var got []byte
			var readErr error
			done := make(chan struct{})
			go func() {
				defer close(done)
				got, readErr = readSecretInput(ctx, fd, admin.MaxPassword, first, repeat)
			}()
			defer func() {
				cancel()
				<-done
				clear(got)
			}()
			for _, entry := range []struct{ prompt, input string }{
				{first, "example password"},
				{"\r\n" + repeat, tc.confirmation},
			} {
				prompt := make([]byte, len(entry.prompt))
				if _, err := io.ReadFull(master, prompt); err != nil || string(prompt) != entry.prompt {
					t.Fatalf("expected prompt %q, got %q: %v", entry.prompt, prompt, err)
				}
				state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
				if err != nil || state.Lflag&unix.ECHO != 0 {
					t.Fatalf("expected echo disabled: %v", err)
				}
				if _, err := io.WriteString(master, entry.input+"\n"); err != nil {
					t.Fatal(err)
				}
			}
			<-done
			if !errors.Is(readErr, tc.wantErr) {
				t.Fatalf("expected %v, got %v", tc.wantErr, readErr)
			}
			want := "example password"
			if tc.wantErr != nil {
				want = ""
			}
			if string(got) != want {
				t.Fatal("unexpected password result")
			}
		})
	}
}

func TestAdminPasswordRestoresTerminalOnCancel(t *testing.T) {
	_, fd := passwordPTY(t)
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || original.Lflag&unix.ECHO == 0 {
		t.Fatalf("expected a terminal with echo enabled: %v", err)
	}
	input, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := readAdminPassword(ctx, input)
		done <- err
	}()
	for ctx.Err() == nil {
		state, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		if state.Lflag&unix.ECHO == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("password reader did not disable echo")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("terminal read did not cancel: %v", err)
	}
	restored, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil || *restored != *original {
		t.Fatalf("terminal settings were not restored: %v", err)
	}
}

type adminBackend struct {
	store *storage.Store
	base  roster.Revision
}

func (adminBackend) Control(context.Context, node.Control) (node.Action, error) {
	return node.Action{}, node.ErrUnsupported
}

func (adminBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func (b adminBackend) RosterEditSnapshot(context.Context) (*storage.Snapshot, error) {
	return b.store.OpenSnapshot(b.base)
}

func (b adminBackend) PublishRoster(_ context.Context, base roster.Revision, bundle io.Reader) (roster.Revision, error) {
	snapshot, err := rostersync.StageEdit(b.store, bundle, base)
	if err != nil {
		return roster.Revision{}, err
	}
	doc := snapshot.Document()
	return doc.Revision(), errors.Join(b.store.Save(storage.State{Target: doc.Revision(), BootEpoch: 1}), snapshot.Close())
}

func TestCLIAdminEdit(t *testing.T) {
	t.Setenv("SUDO_UID", "")
	home, uid, gid, err := adminCaller()
	if err != nil || !filepath.IsAbs(home) || uid != os.Geteuid() || gid < 0 {
		t.Fatalf("could not resolve local administrator: %v", err)
	}
	vault, err := admin.OpenStore(t.TempDir(), uid, gid, true)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	fixture, err := testnet.New([32]byte{42}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	password := []byte("fixture password")
	sealed, err := sealAdminKey(t.Context(), passwordFile(t, password), fixture.NetSecret, fixture.Service)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Create(sealed); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Create(memfs.New(), fixture.Service.NetPublic, roster.DefaultLimits(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	raw, err := fixture.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := rostersync.StageImport(store, rostersync.EditBundle(fixture.Service.NetPublic, raw))
	if err != nil {
		t.Fatal(err)
	}
	base := snapshot.Document().Revision()
	if err := errors.Join(store.Save(storage.State{Target: base, BootEpoch: 1}), snapshot.Close()); err != nil {
		t.Fatal(err)
	}
	c := cli{socket: filepath.Join(t.TempDir(), "ctl.sock")}
	server, err := ctl.Listen(c.socket, os.Getegid(), 1, adminBackend{store, base})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	edit := func(_ *roster.Service, source *roster.Source) (bool, error) {
		source.Nodes[0].Name = "renamed"
		return true, nil
	}
	reply, err := c.editRoster(ctx, vault, passwordFile(t, password), edit)
	if err != nil || reply.Error != nil || reply.Revision == nil || reply.Revision.Version != 2 {
		t.Fatalf("publish edit: %+v, %v", reply, err)
	}
	snapshot, err = store.OpenSnapshot(store.State().Target)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	source, err := snapshot.Document().OpenSource(roster.LocalNetworkKey{Network: fixture.Keys})
	if err != nil || source.Nodes[0].Name != "renamed" {
		t.Fatalf("could not open edited source: %v", err)
	}
}

func TestRemainingAccessCheckCoversAllRequestedRights(t *testing.T) {
	f, err := testnet.New([32]byte{77}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	a := f.Source.Nodes[0].Identity.Ref()
	b := f.Source.Nodes[1].Identity.Ref()
	// Direct rule grants only TCP 22; group @servers grants TCP 4400.
	f.Source.Groups = append(f.Source.Groups, roster.Group{Name: "servers", Members: []roster.NodeRef{a}})
	slices.SortFunc(f.Source.Groups, func(x, y roster.Group) int { return strings.Compare(x.Name, y.Name) })
	f.Source.Rules = []roster.Rule{
		{
			Source:      roster.Selector{Kind: "group", Group: "servers"},
			Destination: roster.Selector{Kind: "node", Node: &b},
			Rights:      roster.Rights{TCP: []roster.Interval{{4400, 4400}}},
		},
		{
			Source:      roster.Selector{Kind: "node", Node: &a},
			Destination: roster.Selector{Kind: "node", Node: &b},
			Rights:      roster.Rights{TCP: []roster.Interval{{22, 22}}},
		},
	}
	if _, err := acl.Compile(f.Service, f.Source, roster.DefaultLimits()); err != nil {
		t.Fatalf("invalid test fixture: %v", err)
	}
	requested := roster.Rights{TCP: []roster.Interval{{22, 22}, {4400, 4400}}}
	directBefore := f.Source.Rules[1].Rights
	actuallyRemoved := intersectRights(directBefore, requested)
	if len(actuallyRemoved.TCP) != 1 || actuallyRemoved.TCP[0] != (roster.Interval{22, 22}) {
		t.Fatalf("actually removed = %+v, want only tcp=22", actuallyRemoved)
	}
	updateRule(&f.Source, roster.Rule{
		Source:      roster.Selector{Kind: "node", Node: &a},
		Destination: roster.Selector{Kind: "node", Node: &b},
		Rights:      requested,
	}, false)
	rem := checkRemainingAccess(&f.Service, &f.Source,
		roster.Selector{Kind: "node", Node: &a}, roster.Selector{Kind: "node", Node: &b}, requested)
	if rem == nil || rem.Pairs != 1 || len(rem.Rights.TCP) != 1 || rem.Rights.TCP[0] != (roster.Interval{4400, 4400}) ||
		!bytes.Contains([]byte(rem.Message), []byte("tcp=4400")) {
		t.Fatalf("expected remaining access for tcp=4400, got %+v", rem)
	}

	// If no other rule grants the requested rights, no warning is emitted.
	f.Source.Rules = nil
	if quiet := checkRemainingAccess(&f.Service, &f.Source,
		roster.Selector{Kind: "node", Node: &a}, roster.Selector{Kind: "node", Node: &b}, requested); quiet != nil {
		t.Fatalf("unexpected remaining access when fully removed: %+v", quiet)
	}
}

func TestFormatRemainingDuration(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{0, "<1s"},
		{15 * time.Second, "15s"},
		{5 * time.Minute, "5m"},
		{4 * time.Hour, "4h"},
		{3*time.Hour + 45*time.Minute, "3h45m"},
	} {
		if got := formatRemainingDuration(tc.d); got != tc.want {
			t.Errorf("formatRemainingDuration(%s) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestAdminSessionLockAndStatusCoverLegacySourceVersion(t *testing.T) {
	// Keep both directories short so both Unix sockets fit in sun_path.
	// Place the legacy v3 session in ~/.tam while $XDG_RUNTIME_DIR hosts the
	// current v4 session to cover directory transitions across upgrades.
	runtimeDir, err := os.MkdirTemp("", "tam-rt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	if err := os.Chmod(runtimeDir, 0700); err != nil {
		t.Fatal(err)
	}
	home, err := os.MkdirTemp("", "tam-hm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	if err := os.Mkdir(filepath.Join(home, ".tam"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

	fixture, err := testnet.New([32]byte{88}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()

	uid := os.Geteuid()
	digest := [32]byte{0x42, 0x19}

	startAt := func(label, path string, ttl time.Duration) (chan error, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), ttl)
		ready := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- admin.ServeSession(ctx, path, digest, fixture.Keys, fixture.Service, func() error {
				close(ready)
				return nil
			})
		}()
		select {
		case <-ready:
		case err := <-done:
			cancel()
			t.Fatalf("ServeSession(%s) exited before ready: %v", label, err)
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("ServeSession(%s) timed out waiting for ready", label)
		}
		return done, cancel
	}

	legacyFallback := filepath.Join(home, ".tam", adminSessionName(roster.LegacySourceVersion, digest))
	legacyDone, legacyCancel := startAt("legacy-home", legacyFallback, 20*time.Minute)
	defer legacyCancel()

	unlocked, exp, err := probeAdminSessions(t.Context(), home, uid, digest)
	if err != nil || !unlocked || exp.IsZero() {
		t.Fatalf("probeAdminSessions did not detect legacy v3 session in ~/.tam: unlocked=%t exp=%v err=%v", unlocked, exp, err)
	}

	currentRuntime := adminSessionPath(home, uid, digest)
	if filepath.Dir(currentRuntime) != runtimeDir {
		t.Fatalf("expected current session in %s, got %s", runtimeDir, currentRuntime)
	}
	currentDone, currentCancel := startAt("current-runtime", currentRuntime, time.Hour)
	defer currentCancel()

	unlocked, expBoth, err := probeAdminSessions(t.Context(), home, uid, digest)
	if err != nil || !unlocked || !expBoth.After(exp) {
		t.Fatalf("probeAdminSessions did not report latest expiry across directories: unlocked=%t exp=%v (legacy %v) err=%v", unlocked, expBoth, exp, err)
	}

	wasUnlocked, err := lockAdminSessions(t.Context(), home, uid, digest)
	if err != nil || !wasUnlocked {
		t.Fatalf("lockAdminSessions failed: wasUnlocked=%t err=%v", wasUnlocked, err)
	}
	for name, done := range map[string]chan error{"legacy": legacyDone, "current": currentDone} {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s session exited with error: %v", name, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s session was not stopped by lockAdminSessions", name)
		}
	}

	unlocked, _, err = probeAdminSessions(t.Context(), home, uid, digest)
	if err != nil || unlocked {
		t.Fatalf("probeAdminSessions still reported unlocked after locking both sessions: unlocked=%t err=%v", unlocked, err)
	}
}
