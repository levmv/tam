//go:build linux && integration

package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/netnstest"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
)

const testBinDirEnv = "TAM_TEST_BIN_DIR"

func TestMain(m *testing.M) {
	os.Exit(runIntegrationMain(m))
}

func runIntegrationMain(m *testing.M) int {
	// Disable tsan's 1-second atexit sleep for spawned child processes unless
	// the caller explicitly configured atexit_sleep_ms.
	if cur := os.Getenv("GORACE"); !strings.Contains(cur, "atexit_sleep_ms=") {
		if cur == "" {
			_ = os.Setenv("GORACE", "atexit_sleep_ms=0")
		} else {
			_ = os.Setenv("GORACE", cur+",atexit_sleep_ms=0")
		}
	}
	if os.Getenv(testBinDirEnv) == "" && os.Getenv("TAM_TEST_PARENT_NETNS") == "" && os.Getenv("TAM_HOST_ID") == "" {
		dir, err := os.MkdirTemp("", "tam-integration-bin-*")
		if err == nil {
			_ = os.Chmod(dir, 0755)
			_ = os.Setenv(testBinDirEnv, dir)
			defer os.RemoveAll(dir)
		}
	}
	return m.Run()
}

type cliHost struct {
	*testHost
	binary     string
	dir        string
	socket     string
	process    *exec.Cmd
	log        *os.File
	daemonArgs []string
}

func (h *cliHost) run(input []byte, args ...string) ([]byte, error) {
	cmd := exec.Command(h.binary, append([]string{"--socket", h.socket, "--json"}, args...)...)
	cmd.Env = netnstest.WithFastRaceExit(os.Environ())
	cmd.Stdin = bytes.NewReader(input)
	return cmd.CombinedOutput()
}

// stop requests graceful daemon shutdown via SIGTERM so Daemon.Run teardown is
// exercised under -race, falling back to SIGKILL if the process stalls.
func (h *cliHost) stop() {
	if h.process != nil {
		proc := h.process
		h.process = nil
		_ = proc.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- proc.Wait() }()
		timer := time.NewTimer(3 * time.Second)
		select {
		case <-done:
			timer.Stop()
		case <-timer.C:
			_ = proc.Process.Kill()
			<-done
		}
	}
	if h.log != nil {
		_ = h.log.Close()
		h.log = nil
	}
}

func (h *cliHost) start(t *testing.T, id int, env ...string) {
	t.Helper()
	settleTentativeIPv6(t, h.testHost)
	log, err := os.CreateTemp(h.dir, "daemon-*.log")
	if err != nil {
		t.Fatal(err)
	}
	h.log = log
	args := []string{"-t", strconv.Itoa(h.command.Process.Pid), "-n", h.binary, "--socket", h.socket, "daemon",
		"--state-dir", filepath.Join(h.dir, "state"), "--node-id", strconv.Itoa(id), "--ctl-gid", strconv.Itoa(os.Getgid())}
	h.process = exec.Command("nsenter", append(args, h.daemonArgs...)...)
	h.process.Env = append(netnstest.WithFastRaceExit(os.Environ()), env...)
	h.process.Stdout, h.process.Stderr = log, log
	if err := h.process.Start(); err != nil {
		h.process = nil
		t.Fatal(err)
	}
}

// settleTentativeIPv6 replaces kernel-generated tentative IPv6 addresses (such
// as auto-assigned link-local fe80:: addresses on freshly brought-up veth or
// bridge links) with IFA_F_NODAD copies before the daemon starts. Without this,
// Linux's ~1-2s DAD completion fires RTM_NEWADDR mid-test and triggers
// TransportChanged / VPN LAN policy re-checks while fast tests are running.
func settleTentativeIPv6(t *testing.T, h *testHost) {
	t.Helper()
	inHostNamespace(t, h, func() error {
		addrs, err := rtnl.AddrList(nil, rtnl.FAMILY_V6)
		if err != nil {
			return err
		}
		for _, addr := range addrs {
			if addr.Flags&unix.IFA_F_TENTATIVE == 0 {
				continue
			}
			link, err := rtnl.LinkByIndex(addr.LinkIndex)
			if err != nil {
				continue
			}
			if err := rtnl.AddrDel(link, &addr); err != nil {
				continue
			}
			next := rtnl.Addr{IPNet: addr.IPNet, Scope: addr.Scope, Flags: unix.IFA_F_NODAD}
			if err := rtnl.AddrAdd(link, &next); err != nil {
				return err
			}
		}
		return nil
	})
}

func wantCLI(t *testing.T, h *cliHost, want int, input []byte, args ...string) []byte {
	t.Helper()
	out, err := h.run(input, args...)
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != want) || err == nil && want != 0 {
		t.Fatalf("tam %v: want exit %d, got %v and %s", args, want, err, out)
	}
	return out
}

func waitStatus(t *testing.T, h *cliHost, ready func(*ctl.Status) bool) *ctl.Status {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	var status ctl.Response
	var err error
	for time.Now().Before(until) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		status, err = ctl.Call(ctx, h.socket, ctl.Request{Op: ctl.StatusOp}, nil)
		cancel()
		if err == nil && status.Status != nil && ready(status.Status) {
			return status.Status
		}
		time.Sleep(40 * time.Millisecond)
	}
	log, _ := os.ReadFile(h.log.Name())
	t.Fatalf("status did not reach expected state: %+v (response error: %+v, socket error: %v); daemon output: %s", status.Status, status.Error, err, log)
	return nil
}

func makeImport(public roster.Key, body []byte, headers ...[]byte) []byte {
	// Match the wire format in rostersync.StageImport without using its decoder.
	out := append([]byte("TAMROST\x01"), public[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(headers)))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(body)))
	for _, header := range headers {
		out = binary.LittleEndian.AppendUint16(out, uint16(len(header)))
		out = append(out, header...)
	}
	return append(out, body...)
}

type tcpFlow struct {
	address netip.AddrPort
	family  string
	mark    int
	mask    uint32
	ids     [2]string
}

func (flow tcpFlow) conntrackIDs(t *testing.T, hosts [2]*cliHost) [2]string {
	t.Helper()
	var ids [2]string
	mark := strconv.Itoa(flow.mark)
	if flow.mask != 0 {
		mark += "/" + strconv.FormatUint(uint64(flow.mask), 10)
	}
	for i, h := range hosts {
		out := hostOutput(t, h.testHost, "conntrack", "-L", "-f", flow.family, "-p", "tcp", "-d", flow.address.Addr().String(),
			"--dport", strconv.Itoa(int(flow.address.Port())), "--mark", mark, "-o", "id")
		for _, field := range strings.Fields(out) {
			if id, ok := strings.CutPrefix(field, "id="); ok {
				if ids[i] != "" {
					t.Fatalf("multiple conntrack entries for %s on node %d: %s", flow.address, i+1, out)
				}
				ids[i] = id
			}
		}
	}
	return ids
}

func (flow tcpFlow) echo(t *testing.T, h *cliHost, timeout time.Duration, wantOK bool) {
	t.Helper()
	r := h.request(t, hostCommand{Operation: "echo-tcp", Address: flow.address.String(), TimeoutMS: timeout.Milliseconds()})
	if !r.Connected || (r.Error == "") != wantOK {
		t.Fatalf("existing TCP connection to %s: want exchange success=%t, got %+v", flow.address, wantOK, r)
	}
}

func openTCPFlow(t *testing.T, hosts [2]*cliHost, address netip.AddrPort, family string, mark int) tcpFlow {
	t.Helper()
	flow := tcpFlow{address: address, family: family, mark: mark}
	if r := hosts[1].request(t, hostCommand{Operation: "listen", Address: address.String(), Network: "tcp"}); r.Error != "" {
		t.Fatal(r)
	}
	if r := hosts[0].request(t, hostCommand{Operation: "dial-tcp", Address: address.String()}); r.Error != "" {
		t.Fatal(r)
	}
	flow.echo(t, hosts[0], exchangeTimeout, true)
	flow.ids = flow.conntrackIDs(t, hosts)
	if flow.ids[0] == "" || flow.ids[1] == "" {
		t.Fatalf("missing conntrack for %s: %v", address, flow.ids)
	}
	return flow
}

func buildTam(t *testing.T, tags ...string) string {
	t.Helper()
	var allTags []string
	for _, tag := range tags {
		for part := range strings.SplitSeq(tag, ",") {
			if part != "" {
				allTags = append(allTags, part)
			}
		}
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "-tags" {
				for part := range strings.SplitSeq(s.Value, ",") {
					if part != "" {
						allTags = append(allTags, part)
					}
				}
			}
		}
	}
	slices.Sort(allTags)
	allTags = slices.Compact(allTags)

	compile := func(dest string) {
		t.Helper()
		build := []string{"build", "-race", "-o", dest}
		if len(allTags) != 0 {
			build = append(build, "-tags", strings.Join(allTags, ","))
		}
		if out, err := exec.Command("go", append(build, "../..")...).CombinedOutput(); err != nil {
			t.Fatalf("build tam: %v %s", err, out)
		}
	}

	binDir := os.Getenv(testBinDirEnv)
	if binDir == "" {
		binaryPath := filepath.Join(t.TempDir(), "tam")
		compile(binaryPath)
		return binaryPath
	}

	// Share one compiled tam binary per tag set across unshare child processes.
	key := "default"
	if len(allTags) != 0 {
		key = strings.Join(allTags, "-")
	}
	target := filepath.Join(binDir, "tam-"+key)
	lockFile, err := os.OpenFile(target+".lock", os.O_CREATE|os.O_RDWR, 0666)
	if err != nil {
		t.Fatalf("open tam build lock: %v", err)
	}
	defer lockFile.Close()
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX); err != nil {
		t.Fatalf("lock tam build: %v", err)
	}
	defer unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
	if _, err := os.Stat(target); err == nil {
		return target
	}
	tmp := fmt.Sprintf("%s.tmp.%d", target, os.Getpid())
	compile(tmp)
	_ = os.Chmod(tmp, 0755)
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		t.Fatalf("publish tam binary: %v", err)
	}
	return target
}

func prepareCLIHosts(t *testing.T, binaryPath string, f *testnet.Network, raw []byte) [2]*cliHost {
	t.Helper()
	hosts := prepareCLIState(t, binaryPath, f, raw)
	runIP(t, "link", "add", "veth1", "type", "veth", "peer", "name", "veth2")
	for i, h := range hosts {
		name := fmt.Sprintf("veth%d", i+1)
		runIP(t, "link", "set", name, "netns", strconv.Itoa(h.command.Process.Pid))
		inHost(t, h.testHost, "ip", "link", "set", "lo", "up")
		inHost(t, h.testHost, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/24", i+1), "dev", name)
		inHost(t, h.testHost, "ip", "-6", "addr", "add", fmt.Sprintf("2001:db8::%d/64", i+1), "dev", name, "nodad")
		inHost(t, h.testHost, "ip", "link", "set", name, "up")
	}
	return hosts
}

func prepareCLIState(t *testing.T, binaryPath string, f *testnet.Network, raw []byte) [2]*cliHost {
	t.Helper()
	return [2]*cliHost{prepareCLINode(t, binaryPath, f, raw, 1), prepareCLINode(t, binaryPath, f, raw, 2)}
}

func prepareCLINode(t *testing.T, binaryPath string, f *testnet.Network, raw []byte, id int) *cliHost {
	t.Helper()
	h := newCLINode(t, binaryPath, f, raw, id)
	if r := h.request(t, hostCommand{Operation: "prepare"}); r.Error != "" {
		t.Fatal(r)
	}
	return h
}

func newCLINode(t *testing.T, binaryPath string, f *testnet.Network, raw []byte, id int) *cliHost {
	t.Helper()
	metadata, err := json.Marshal(f.Service)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{"pins": metadata, "roster": raw, "key": f.NodeSecrets[id-1][:]} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	h := &cliHost{testHost: startHost(t, dir, id), binary: binaryPath, dir: dir, socket: filepath.Join(dir, "control.sock")}
	t.Cleanup(h.stop)
	return h
}

func TestCLI(t *testing.T) {
	if !isolated(t) {
		return
	}
	binaryPath := buildTam(t)
	f, err := testnet.New([32]byte{199}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	const revokedPort, retainedPort, diagnosticPort = 4242, 4243, 4244
	f.Source.Groups[1].Members = []roster.NodeRef{from}
	destination := roster.Selector{Kind: "node", Node: &to}
	f.Source.Rules = []roster.Rule{
		{Source: roster.Selector{Kind: "group", Group: "trusted"}, Destination: destination, Rights: roster.Rights{TCP: []roster.Interval{{retainedPort, retainedPort}}}},
		{Source: roster.Selector{Kind: "node", Node: &from}, Destination: destination, Rights: roster.Rights{TCP: []roster.Interval{{revokedPort, diagnosticPort}}, UDP: []roster.Interval{{revokedPort, revokedPort}}}},
	}
	for i := range 2 {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{
			Name: "udp", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))},
			Envelope:  envelope.KeySet{Current: envelope.Secret{byte(i + 1)}},
		}}
	}
	limits := roster.DefaultLimits()
	publish := func(version uint64, parents ...roster.Revision) ([]byte, *roster.Document) {
		t.Helper()
		raw, err := f.Publish(version, parents, limits)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		return raw, doc
	}
	raw1, v1 := publish(1)
	// Rotate the only UDP path while leaving packet policy unchanged.
	keys := &f.Source.Nodes[1].Endpoints[0].Envelope
	*keys = envelope.KeySet{Current: envelope.Secret{3}, Previous: keys.Current, PreviousUntil: time.Now().Add(time.Minute).Unix()}
	raw2, v2 := publish(2, v1.Revision())
	_, v3 := publish(3, v2.Revision())
	f.Source.Rules[1].Rights.TCP = nil
	raw4, _ := publish(4, v3.Revision())
	hosts := prepareCLIHosts(t, binaryPath, f, raw1)
	for i, h := range hosts {
		h.start(t, i+1)
	}
	ready := func(version uint64) func(*ctl.Status) bool {
		return func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == version && !s.PolicyPending }
	}
	var boot [2]uint64
	for i, h := range hosts {
		boot[i] = waitStatus(t, h, ready(1)).BootEpoch
	}
	peerName := f.Source.Nodes[1].Name
	checkTCP := func(port, want int, inMesh bool, route, result string) {
		t.Helper()
		h := hosts[0]
		args := []string{"--socket", h.socket, "--json", "check", peerName, "--tcp", strconv.Itoa(port), "--timeout", "1s"}
		var raw []byte
		if !inMesh {
			raw = wantCLI(t, h, want, nil, args[3:]...)
		} else {
			command := []string{"-t", strconv.Itoa(h.command.Process.Pid), "-n", "setpriv",
				"--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", h.binary}
			cmd := exec.CommandContext(t.Context(), "nsenter", append(command, args...)...)
			cmd.Env = netnstest.WithFastRaceExit(os.Environ())
			var err error
			raw, err = cmd.CombinedOutput()
			var exit *exec.ExitError
			if err == nil && want != 0 || err != nil && (!errors.As(err, &exit) || exit.ExitCode() != want) {
				t.Fatalf("check --tcp %d: want exit %d, got %v and %s", port, want, err, raw)
			}
		}
		var checked struct {
			TCP struct {
				Allowed bool `json:"allowed"`
				Paths   [2]struct {
					Route  string `json:"route"`
					Result string `json:"result"`
				} `json:"paths"`
			} `json:"tcp"`
		}
		if err := json.Unmarshal(raw, &checked); err != nil || checked.TCP.Allowed != (want != ctl.ExitDenied) {
			t.Fatalf("invalid TCP check result: %s (%v)", raw, err)
		}
		for _, path := range checked.TCP.Paths {
			if path.Route != route || path.Result != result {
				t.Fatalf("wanted route %s and result %s: %s", route, result, raw)
			}
		}
	}
	var localStatus ctl.Response
	if err := json.Unmarshal(wantCLI(t, hosts[0], 0, nil, "status"), &localStatus); err != nil || localStatus.Status == nil || len(localStatus.Status.Peers) != 2 || localStatus.Status.Peers[1].ID != 2 {
		t.Fatalf("local status: %+v, %v", localStatus, err)
	}
	wantCLI(t, hosts[0], ctl.ExitUsage, nil, "status", peerName)
	if out := wantCLI(t, hosts[0], 0, nil, "ping", peerName, "--count", "1"); !bytes.Contains(out, []byte(`"event":"reply"`)) && !bytes.Contains(out, []byte(`"event": "reply"`)) {
		t.Fatalf("missing ping reply: %s", out)
	}
	type checkedPath struct {
		State string `json:"state"`
		Hops  []struct {
			NextHop uint8  `json:"next_hop"`
			Source  string `json:"source"`
		} `json:"hops"`
	}
	var checked struct {
		Forward  checkedPath `json:"forward"`
		Backward checkedPath `json:"backward"`
	}
	if raw := wantCLI(t, hosts[0], ctl.ExitOK, nil, "check", peerName); json.Unmarshal(raw, &checked) != nil ||
		checked.Forward.State != "complete" || checked.Backward.State != "complete" ||
		len(checked.Forward.Hops) != 1 || len(checked.Backward.Hops) != 1 ||
		checked.Forward.Hops[0].NextHop != 2 || checked.Backward.Hops[0].NextHop != 1 ||
		checked.Forward.Hops[0].Source != "snapshot" || checked.Backward.Hops[0].Source != "snapshot" {
		t.Fatalf("unexpected check result: %s", raw)
	}
	wantCLI(t, hosts[0], ctl.ExitUsage, nil, "ping")
	wantCLI(t, hosts[0], ctl.ExitUsage, nil, "ping", peerName, "--count", "0")
	wantCLI(t, hosts[0], ctl.ExitUsage, nil, "status", "unknown-name")
	lines := bytes.Split(bytes.TrimSpace(wantCLI(t, hosts[0], ctl.ExitDenied, nil, "ping", "unknown-name", "--count", "1")), []byte{'\n'})
	var failedPing struct {
		Event string       `json:"event"`
		Error *ctl.Problem `json:"error"`
	}
	if len(lines) != 2 || json.Unmarshal(lines[1], &failedPing) != nil || failedPing.Event != "summary" || failedPing.Error == nil || failedPing.Error.Code != "unknown_peer" {
		t.Fatalf("missing ping failure summary: %s", lines)
	}
	checkTCP(diagnosticPort, ctl.ExitNetwork, true, "available", "refused")
	checkTCP(diagnosticPort, ctl.ExitLocal, false, "unavailable", "not_attempted")
	inHost(t, hosts[1].testHost, "nft", "add", "table", "inet", "appcheck")
	inHost(t, hosts[1].testHost, "nft", "add", "chain", "inet", "appcheck", "input", "{ type filter hook input priority 10; }")
	inHost(t, hosts[1].testHost, "nft", "add", "rule", "inet", "appcheck", "input", "tcp", "dport", strconv.Itoa(diagnosticPort), "drop")
	checkTCP(diagnosticPort, ctl.ExitNetwork, true, "available", "timeout")
	inHost(t, hosts[1].testHost, "nft", "delete", "table", "inet", "appcheck")
	for i := range 2 {
		address, _ := f.Service.Address(2, i == 1, false)
		endpoint := netip.AddrPortFrom(address, diagnosticPort)
		if r := hosts[1].request(t, hostCommand{Operation: "listen", Address: endpoint.String(), Network: "tcp"}); r.Error != "" {
			t.Fatal(r)
		}
	}
	checkTCP(diagnosticPort, ctl.ExitOK, true, "available", "connected")
	var flows []tcpFlow
	for _, family := range []string{"ipv4", "ipv6"} {
		addr, err := f.Service.Address(2, family == "ipv6", false)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range []uint16{revokedPort, retainedPort} {
			flows = append(flows, openTCPFlow(t, hosts, netip.AddrPortFrom(addr, port), family, netpolicy.AuthorizationMark))
		}
	}
	sshDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sshDir, "ssh"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\nexit 17\n"), 0700); err != nil {
		t.Fatal(err)
	}
	client := hosts[0]
	cmd := exec.CommandContext(t.Context(), "nsenter", "-t", strconv.Itoa(client.command.Process.Pid), "-n",
		client.binary, "--socket", client.socket, "ssh", "admin@"+peerName, "printf", "--json")
	cmd.Env = append(os.Environ(), "PATH="+sshDir+":"+os.Getenv("PATH"))
	sshOut, err := cmd.CombinedOutput()
	var sshExit *exec.ExitError
	address, _ := f.Service.Address(2, false, false)
	source, _ := f.Service.Address(1, false, false)
	if !errors.As(err, &sshExit) || sshExit.ExitCode() != 17 || string(sshOut) != fmt.Sprintf("-b\n%s\n-o\nHostName=%s\n-o\nHostKeyAlias=%s.tam\n-l\nadmin\n--\n%s.tam\nprintf\n--json\n", source, address, peerName, peerName) {
		t.Fatalf("unexpected system SSH invocation: %s (%v)", sshOut, err)
	}
	var filters [2]string
	for i, h := range hosts {
		filters[i] = hostOutput(t, h.testHost, "nft", "-a", "-s", "list", "table", "inet", netpolicy.Table)
	}
	wantCLI(t, hosts[0], 0, makeImport(f.Service.NetPublic, raw2), "roster", "import")
	for i, h := range hosts {
		waitStatus(t, h, ready(2))
		if got := hostOutput(t, h.testHost, "nft", "-a", "-s", "list", "table", "inet", netpolicy.Table); got != filters[i] {
			t.Fatalf("unchanged policy replaced filters on node %d", i+1)
		}
	}
	for _, flow := range flows {
		if got := flow.conntrackIDs(t, hosts); got != flow.ids {
			t.Fatalf("unchanged policy replaced conntrack for %s: %v -> %v", flow.address, flow.ids, got)
		}
		flow.echo(t, hosts[0], exchangeTimeout, true)
	}
	other := f.Service.NetPublic
	other[0] ^= 1
	wantCLI(t, hosts[0], ctl.ExitDenied, makeImport(other, raw4, v3.HeaderBytes()), "roster", "import")
	wantCLI(t, hosts[0], ctl.ExitDenied, makeImport(f.Service.NetPublic, raw4), "roster", "import")
	bundle := makeImport(f.Service.NetPublic, raw4, v3.HeaderBytes())
	wantCLI(t, hosts[0], ctl.ExitLocal, bundle[:len(bundle)-1], "roster", "import")
	wantCLI(t, hosts[0], ctl.ExitLocal, append(bundle, 0), "roster", "import")
	endpoint := flows[0].address.String()
	if r := hosts[1].request(t, hostCommand{Operation: "listen", Address: endpoint, Network: "udp"}); r.Error != "" {
		t.Fatal(r)
	}
	if r := hosts[0].request(t, hostCommand{Operation: "exchange", Address: endpoint, Network: "udp"}); r.Error != "" {
		t.Fatal("UDP before import", r)
	}
	var imported ctl.Response
	if err := json.Unmarshal(wantCLI(t, hosts[0], 0, bundle, "roster", "import"), &imported); err != nil || imported.Revision == nil || imported.Revision.Version != 4 {
		t.Fatalf("import response: %+v, %v", imported, err)
	}
	waitStatus(t, hosts[0], ready(4))
	waitStatus(t, hosts[1], ready(4))
	checkTCP(diagnosticPort, ctl.ExitDenied, true, "available", "denied")
	wantCLI(t, hosts[0], 0, makeImport(f.Service.NetPublic, raw4), "roster", "import")
	for _, flow := range flows {
		keep := flow.address.Port() == retainedPort
		want := [2]string{}
		if keep {
			want = flow.ids
		}
		if got := flow.conntrackIDs(t, hosts); got != want {
			t.Fatalf("conntrack after revocation for %s: got %v, want %v", flow.address, got, want)
		}
		flow.echo(t, hosts[0], exchangeTimeout, keep)
		if !keep && hosts[0].request(t, hostCommand{Operation: "exchange", Address: flow.address.String(), Network: "tcp"}).Error == "" {
			t.Fatalf("revoked port %s accepts a new connection", flow.address)
		}
	}
	if r := hosts[0].request(t, hostCommand{Operation: "exchange", Address: endpoint, Network: "udp"}); r.Error != "" {
		t.Fatal("preserved port stopped working", r)
	}
	for i, h := range hosts {
		t.Logf("restart node %d with a fully applied policy", i+1)
		h.stop()
		h.start(t, i+1)
		waitStatus(t, h, func(s *ctl.Status) bool { return ready(4)(s) && s.BootEpoch == boot[i]+1 })
		for _, flow := range flows {
			if flow.address.Port() == retainedPort {
				// Keep the socket and let TCP retransmit while the tunnel recovers.
				flow.echo(t, hosts[0], 4*time.Second, true)
				if got := flow.conntrackIDs(t, hosts); got != flow.ids {
					t.Fatalf("clean restart of node %d replaced conntrack for %s: %v -> %v", i+1, flow.address, flow.ids, got)
				}
			}
		}
		wantCLI(t, hosts[0], 0, nil, "ping", "node-2", "--count", "1")
	}
	last := hosts[0]
	if err := last.process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := last.process.Wait(); err != nil || !last.process.ProcessState.Success() {
		t.Fatalf("daemon failed to stop: %v", err)
	}
	last.process = nil
	if _, err := os.Lstat(last.socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control socket remains after shutdown: %v", err)
	}
}
