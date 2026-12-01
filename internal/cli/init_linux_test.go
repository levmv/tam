package cli

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

func TestCommandsReportStateInUse(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	files, err := storage.OpenOS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	for _, args := range [][]string{{"init"}, {"daemon", "--ctl-gid", "0"}} {
		t.Run(args[0], func(t *testing.T) {
			var diagnostics bytes.Buffer
			if code := Run(t.Context(), append(args, "--state-dir", dir), nil, io.Discard, &diagnostics); code != ctl.ExitLocal ||
				!strings.Contains(diagnostics.String(), "is in use by another process") || !strings.Contains(diagnostics.String(), dir) {
				t.Fatalf("exit %d, diagnostics %q", code, diagnostics.String())
			}
		})
	}
}

func TestAddressChangeRetainsRotatedEnvelope(t *testing.T) {
	before, err := makeEndpoints([]string{"192.0.2.1:40123"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	rotated, err := rotateEndpointEnvelope(before, "udp4", now)
	if err != nil {
		t.Fatal(err)
	}
	keys := rotated[0].Envelope
	if keys.Current == (envelope.Secret{}) || keys.Current == before[0].Envelope.Current ||
		keys.Previous != before[0].Envelope.Current || keys.PreviousUntil != now.Add(envelopeOverlap).Unix() {
		t.Fatal("rotation did not replace the current key with a bounded overlap")
	}
	after, err := makeEndpoints([]string{"192.0.2.2"}, rotated)
	if err != nil || len(after) != 2 || after[0].Envelope != keys || after[0].Listen.Port() != before[0].Listen.Port() ||
		after[1].Envelope != rotated[1].Envelope || after[1].Listen != rotated[1].Listen {
		t.Fatalf("address edit changed the keyset or listener port: %v", err)
	}
}

func TestRestrictedInitResumesAfterKeyPublication(t *testing.T) {
	vault, err := admin.OpenStore(t.TempDir(), os.Geteuid(), os.Getegid(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	password := []byte("test network key password")
	passwordFD := passwordFile(t, password)
	plan, err := prepareInit(t.Context(), passwordFD, "first", "", "", true,
		func(n *roster.SourceNode, _ *roster.Source) error {
			var err error
			n.Endpoints, err = makeEndpoints([]string{"192.0.2.1:40123"}, nil)
			if err != nil {
				return err
			}
			n.Endpoints, err = makeIPEndpoints(roster.TCP, []string{"192.0.2.1:40124"}, n.Endpoints)
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plan.Secret[:])
	doc, err := roster.ParseDocument(plan.Document, plan.Public, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	network, _, err := admin.Unlock(plan.AdminKey, password, admin.UnlockMemory)
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	source, err := doc.OpenSource(roster.LocalNetworkKey{Network: network})
	if err != nil {
		t.Fatal(err)
	}
	if idx := groupIndex(source, "trusted"); idx < 0 || len(source.Groups[idx].Members) != 0 || len(source.Rules) != 2 {
		t.Fatal("restricted init changed the default policy or granted trusted membership")
	}
	if source.Nodes[0].ConnectRelays.Mode != roster.RelayAll {
		t.Fatal("init did not select all relays by default")
	}
	files := memfs.New()
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	if err := storage.ReplaceFile(files, initFile, raw); err != nil {
		t.Fatal(err)
	}
	files.FailNextWrite(0, memfs.ErrNoSpace)
	if _, _, err := installInit(files, vault, plan); !errors.Is(err, memfs.ErrNoSpace) {
		t.Fatalf("expected storage failure after publishing the admin key: %v", err)
	}
	before, err := vault.Read()
	if err != nil || !bytes.Equal(before, plan.AdminKey) {
		t.Fatalf("the interrupted init did not preserve the sealed key: %v", err)
	}
	files.Crash()
	if rev, listen, err := installInit(files, vault, plan); err != nil || rev != cliRevision(doc.Revision()) ||
		len(listen.UDP) != 2 || listen.UDP[0].Port() != 40123 || !listen.UDP[1].Addr().Is6() || listen.UDP[1].Port() == 0 ||
		len(listen.TCP) != 1 || listen.TCP[0].Port() != 40124 {
		t.Fatalf("resume did not install the original roster and listener: %v, %+v", err, listen)
	}
	if secret, err := storage.ReadFile(files, "node.secret", 32); err != nil || !bytes.Equal(secret, plan.Secret[:]) {
		t.Fatalf("the resumed node did not keep its secret: %v", err)
	}
	if _, err := storage.ReadFile(files, initFile, maxInitFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("init plan remained after success: %v", err)
	}
}
