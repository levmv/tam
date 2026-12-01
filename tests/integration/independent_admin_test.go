//go:build linux && integration

package integration

import (
	"bytes"
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestIndependentAdministrators(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{51}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := range f.Source.Nodes[:2] {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	genesis, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	binary := buildTam(t)
	hosts := prepareCLIHosts(t, binary, f, genesis)
	cold := prepareCLINode(t, binary, f, genesis, 3)
	inHost(t, cold.testHost, "ip", "link", "set", "lo", "up")
	homes := [2]string{t.TempDir(), t.TempDir()}
	vault, err := admin.OpenStore(homes[0], os.Geteuid(), os.Getegid(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	sealed, err := admin.Seal(f.NetSecret, f.Service, []byte("test fixture password"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Create(sealed); err != nil {
		t.Fatal(err)
	}
	run := func(i int, password bool, input []byte, want int, args ...string) []byte {
		t.Helper()
		return runCLIWithHome(t, hosts[i], homes[i], password, true, input, want, args...)
	}
	ready := func(h *cliHost, rev uint64, branches int) *ctl.Status {
		t.Helper()
		return waitStatus(t, h, func(s *ctl.Status) bool {
			return s.DataReady && s.Accepted.Version == rev && len(s.Branches) == branches
		})
	}
	for i, host := range hosts {
		host.start(t, i+1)
		ready(host, 1, 0)
	}
	cold.start(t, 3)
	ready(cold, 1, 0)
	envelope := run(0, false, nil, 0, "admin", "export")
	if !bytes.Equal(envelope, sealed) {
		t.Fatal("admin export did not preserve the sealed bytes")
	}
	run(1, true, envelope, 0, "admin", "import")
	run(1, true, envelope, 0, "admin", "import")
	run(1, false, append(bytes.Clone(envelope), 0), ctl.ExitLocal, "admin", "import")
	if !bytes.Equal(run(1, false, nil, 0, "admin", "export"), envelope) {
		t.Fatal("admin import changed the sealed key")
	}
	wantCLI(t, hosts[0], 0, nil, "ping", "host-002", "--count", "1")

	inHost(t, hosts[1].testHost, "ip", "link", "set", "veth2", "down")
	leftRaw := run(0, true, nil, 0, "allow", "rm", "@trusted", "to", "@members", "--udp", "4400")
	rightRaw := run(1, true, nil, 0, "node", "set", "host-002", "--name", "server")
	var left, right ctl.Response
	if err := json.Unmarshal(leftRaw, &left); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rightRaw, &right); err != nil {
		t.Fatal(err)
	}
	if !left.Offline || !right.Offline || left.Revision == nil || right.Revision == nil || left.Revision.Version != 2 ||
		right.Revision.Version != 2 || left.Revision.Hash == right.Revision.Hash {
		t.Fatal("independent offline edits did not publish two different revisions")
	}
	inHost(t, hosts[1].testHost, "ip", "link", "set", "veth2", "up")
	wantCLI(t, hosts[0], 0, nil, "ping", "host-002", "--count", "1")
	for i, revisions := range [2][2]ctl.Revision{{*left.Revision, *right.Revision}, {*right.Revision, *left.Revision}} {
		status := ready(hosts[i], 2, 1)
		if status.Accepted != revisions[0] || status.Branches[0] != revisions[1] {
			t.Fatalf("node %d changed its installed revision or lost the other branch", i+1)
		}
	}
	archive := run(0, false, nil, 0, "roster", "export")
	t.Logf("conflict_archive_bytes=%d", len(archive))
	wantCLI(t, cold, ctl.ExitLocal, archive[:len(archive)-1], "roster", "import")
	ready(cold, 1, 0)
	wantCLI(t, cold, ctl.ExitDenied, archive, "roster", "import")
	status := ready(cold, 1, 2)
	if !slices.Contains(status.Branches, *left.Revision) || !slices.Contains(status.Branches, *right.Revision) {
		t.Fatal("archive import did not restore both branches")
	}
	preview := run(1, true, nil, 0, "roster", "resolve")
	if !bytes.Contains(preview, []byte("4401-65535")) {
		t.Fatal("resolution preview omitted the changed port rights")
	}
	var review struct {
		Conflict string `json:"conflict"`
	}
	if err := json.Unmarshal(preview, &review); err != nil || len(review.Conflict) != 64 {
		t.Fatalf("resolution preview did not return a fingerprint: %v", err)
	}
	wrong := run(1, true, nil, ctl.ExitLocal, "roster", "resolve", "--use", left.Revision.Hash, "--expect", left.Revision.Hash)
	if !bytes.Contains(wrong, []byte(`"base_changed"`)) {
		t.Fatal("resolution accepted a selection for a different conflict")
	}
	ready(hosts[1], 2, 1)
	run(1, true, nil, 0, "roster", "resolve", "--use", left.Revision.Hash, "--expect", review.Conflict)
	for _, host := range hosts {
		ready(host, 3, 0)
	}
	wantCLI(t, cold, 0, run(1, false, nil, 0, "roster", "export"), "roster", "import")
	ready(cold, 3, 0)

	dir := t.TempDir()
	replacement := &cliHost{testHost: startHost(t, dir, 4), binary: binary, dir: dir, socket: filepath.Join(dir, "control.sock")}
	t.Cleanup(replacement.stop)
	state := filepath.Join(dir, "state")
	var request struct {
		Request string `json:"request"`
	}
	if err := json.Unmarshal(wantCLI(t, replacement, 0, nil, "join", "--prepare", "--state-dir", state), &request); err != nil {
		t.Fatal("replacement did not return a request")
	}
	var reply struct {
		Text string `json:"invitation"`
	}
	if err := json.Unmarshal(run(1, true, nil, 0, "node", "replace", "host-001", "--request", request.Request), &reply); err != nil {
		t.Fatal("replacement did not return an invitation")
	}
	req, err := join.ParseRequest(request.Request)
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := join.ParseInvite(reply.Text, req)
	if err != nil || invitation.NodeID != 1 || invitation.Bootstrap.PeerID != 2 || invitation.Bootstrap.Direction() != join.Dial {
		t.Fatalf("unexpected replacement ID or bootstrap direction %d at %s: %v", invitation.Bootstrap.Direction(), invitation.Bootstrap.DialTo, err)
	}
	wantCLI(t, hosts[0], 0, run(1, false, nil, 0, "roster", "export"), "roster", "import")
	waitStatus(t, hosts[0], func(s *ctl.Status) bool { return !s.DataReady && s.Accepted.Version == 4 })
	killDaemon(t, hosts[0])
	inHost(t, hosts[0].testHost, "ip", "link", "set", "veth1", "netns", strconv.Itoa(replacement.command.Process.Pid))
	inHost(t, replacement.testHost, "ip", "link", "set", "lo", "up")
	inHost(t, replacement.testHost, "ip", "addr", "replace", "192.0.2.1/24", "dev", "veth1")
	inHost(t, replacement.testHost, "ip", "link", "set", "veth1", "up")
	inHost(t, replacement.testHost, "ping", "-c", "1", "-W", "1", "192.0.2.2")
	runCLIWithHome(t, replacement, homes[1], false, true, []byte(reply.Text), 0, "join", "--state-dir", state, "--timeout", "10s")
	replacement.start(t, 1)
	ready(replacement, 4, 0)
	rights := wantCLI(t, replacement, 0, nil, "allow", "local")
	if !bytes.Contains(rights, []byte(`[[1,4399],[4401,65535]]`)) {
		t.Fatal("the replacement did not keep the selected branch's group rights")
	}
	var repeated struct {
		Revision ctl.Revision `json:"revision"`
	}
	if err := json.Unmarshal(run(1, true, nil, 0, "node", "replace", "host-001", "--request", request.Request), &repeated); err != nil || repeated.Revision.Version != 4 {
		t.Fatal("retrying the replacement published an extra revision")
	}
}
