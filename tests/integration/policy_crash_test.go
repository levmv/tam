//go:build linux && integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/testnet"
)

type crashPoint struct {
	stage                       string
	filtersApplied, flowsPurged bool
	pending                     bool
}

func TestPolicyCrash(t *testing.T) {
	for _, point := range []crashPoint{
		{stage: "before-target-save"},
		{stage: "target-saved", pending: true},
		{stage: "tun-drained", pending: true},
		{stage: "filters-applied", filtersApplied: true, pending: true},
		{stage: "conntrack-cleaned", filtersApplied: true, flowsPurged: true, pending: true},
		{stage: "marker-cleared", filtersApplied: true, flowsPurged: true},
	} {
		t.Run(point.stage, func(t *testing.T) {
			if isolated(t) {
				runPolicyCrash(t, point)
			}
		})
	}
}

func runPolicyCrash(t *testing.T, point crashPoint) {
	t.Helper()
	f, err := testnet.New([32]byte{73}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const revokedPort, retainedPort = 4242, 4243
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &from}, Destination: roster.Selector{Kind: "node", Node: &to},
		Rights: roster.Rights{TCP: []roster.Interval{{revokedPort, retainedPort}}, UDP: []roster.Interval{{revokedPort, revokedPort}}}}}
	for i := range 2 {
		address := netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"), Addresses: []netip.AddrPort{address}}}
	}
	limits := roster.DefaultLimits()
	raw1, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	first, err := roster.ParseDocument(raw1, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Rules[0].Rights.TCP = []roster.Interval{{retainedPort, retainedPort}}
	f.Source.Rules[0].Rights.UDP = nil
	raw2, err := f.Publish(2, []roster.Revision{first.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	target, err := roster.ParseDocument(raw2, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t, "integration", "tamtestpolicy"), f, raw1)
	source, peer := hosts[0], hosts[1]
	source.start(t, 1, "TAM_TEST_PAUSE_POLICY=2:"+point.stage)
	peer.start(t, 2)
	ready := func(version uint64) func(*ctl.Status) bool {
		return func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == version && !s.PolicyPending }
	}
	boot := waitStatus(t, source, ready(1)).BootEpoch
	waitStatus(t, peer, ready(1))
	waitMesh(t, source)
	udpAddr, err := f.Service.Address(2, false, false)
	if err != nil {
		t.Fatal(err)
	}
	udp := hostCommand{Operation: "exchange", Address: netip.AddrPortFrom(udpAddr, revokedPort).String(), Network: "udp"}
	if r := peer.request(t, hostCommand{Operation: "listen", Address: udp.Address, Network: udp.Network}); r.Error != "" {
		t.Fatalf("start UDP echo: %+v", r)
	}
	if r := source.request(t, udp); r.Error != "" {
		t.Fatalf("UDP before policy change: %+v", r)
	}
	var mesh []tcpFlow
	for _, family := range []string{"ipv4", "ipv6"} {
		address, err := f.Service.Address(2, family == "ipv6", false)
		if err != nil {
			t.Fatal(err)
		}
		for _, port := range []uint16{revokedPort, retainedPort} {
			mesh = append(mesh, openTCPFlow(t, hosts, netip.AddrPortFrom(address, port), family, netpolicy.AuthorizationMark))
		}
	}
	foreign := [2]tcpFlow{
		openTCPFlow(t, hosts, netip.MustParseAddrPort("192.0.2.2:4343"), "ipv4", 0),
		openTCPFlow(t, hosts, netip.MustParseAddrPort("[2001:db8::2]:4343"), "ipv6", 0),
	}
	filters := hostOutput(t, source.testHost, "nft", "-a", "-s", "list", "table", "inet", netpolicy.Table)
	type importResult struct {
		output []byte
		err    error
	}
	imported := make(chan importResult, 1)
	go func() {
		out, err := source.run(makeImport(f.Service.NetPublic, raw2), "roster", "import")
		imported <- importResult{out, err}
	}()
	waitPolicyStop(t, source, point.stage)
	if got := hostOutput(t, source.testHost, "nft", "-a", "-s", "list", "table", "inet", netpolicy.Table); (got != filters) != point.filtersApplied {
		t.Fatalf("unexpected filter state at %s", point.stage)
	}
	for _, flow := range mesh {
		want := flow.ids
		if point.flowsPurged && flow.address.Port() == revokedPort {
			want[0] = ""
		}
		if got := flow.conntrackIDs(t, hosts); got != want {
			t.Fatalf("conntrack at %s for %s: got %v, want %v", point.stage, flow.address, got, want)
		}
	}
	killDaemon(t, source)
	result := <-imported
	if result.err == nil {
		t.Fatalf("interrupted import succeeded: %s", result.output)
	}
	wantRevision := target.Revision()
	if point.stage == "before-target-save" {
		wantRevision = first.Revision()
	}
	checkCrashState(t, source, f.Service.NetPublic, wantRevision, boot, point.pending)

	if point.stage == "filters-applied" {
		// Interrupt the recovery too, after it resets the owned connections.
		source.start(t, 1, "TAM_TEST_PAUSE_POLICY=2:conntrack-cleaned")
		waitPolicyStop(t, source, "conntrack-cleaned")
		killDaemon(t, source)
		boot++
		checkCrashState(t, source, f.Service.NetPublic, target.Revision(), boot, true)
	}
	source.start(t, 1)
	waitStatus(t, source, func(s *ctl.Status) bool { return ready(wantRevision.Version)(s) && s.BootEpoch == boot+1 })
	if point.pending {
		for _, family := range []string{"ipv4", "ipv6"} {
			out := hostOutput(t, source.testHost, "conntrack", "-L", "-f", family, "--mark", strconv.Itoa(netpolicy.AuthorizationMark), "-o", "id")
			if strings.Contains(out, "id=") {
				t.Fatalf("pending recovery left owned %s entries: %s", family, out)
			}
		}
	}
	for _, flow := range mesh {
		want := flow.ids
		if point.pending || point.flowsPurged && flow.address.Port() == revokedPort {
			want[0] = ""
		}
		if got := flow.conntrackIDs(t, hosts); got != want {
			t.Fatalf("conntrack after recovery of %s: got %v, want %v", flow.address, got, want)
		}
	}
	for _, flow := range foreign {
		flow.echo(t, source, exchangeTimeout, true)
		if got := flow.conntrackIDs(t, hosts); got != flow.ids {
			t.Fatalf("recovery replaced unrelated conntrack for %s: %v -> %v", flow.address, flow.ids, got)
		}
	}
	waitMesh(t, source)
	waitStatus(t, peer, ready(wantRevision.Version))
	if r := source.request(t, udp); (r.Error == "") != (wantRevision == first.Revision()) {
		t.Fatalf("UDP after recovery at %s: %+v", point.stage, r)
	}
	for _, flow := range mesh {
		allowed := wantRevision == first.Revision() || flow.address.Port() == retainedPort
		flow.echo(t, source, exchangeTimeout, allowed && !point.pending)
		r := source.request(t, hostCommand{Operation: "exchange", Address: flow.address.String(), Network: "tcp"})
		if (r.Error == "") != allowed {
			t.Fatalf("new connection to %s: want access=%t, got %+v", flow.address, allowed, r)
		}
	}
}

func waitPolicyStop(t *testing.T, h *cliHost, stage string) {
	t.Helper()
	until := time.Now().Add(6 * time.Second)
	for time.Now().Before(until) {
		// The log line is written before SIGSTOP. Wait for the kernel to
		// report the stop before inspecting the filters or killing the daemon.
		var stop unix.Siginfo
		err := unix.Waitid(unix.P_PID, h.process.Process.Pid, &stop, unix.WSTOPPED|unix.WNOWAIT|unix.WNOHANG, nil)
		if err != nil && !errors.Is(err, unix.EINTR) {
			t.Fatalf("wait for policy checkpoint %s: %v", stage, err)
		}
		if stop.Signo == int32(unix.SIGCHLD) {
			log, _ := os.ReadFile(h.log.Name())
			if !strings.Contains(string(log), "policy checkpoint "+stage+"\n") {
				t.Fatalf("daemon stopped at an unexpected checkpoint: %s", log)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	log, _ := os.ReadFile(h.log.Name())
	t.Fatalf("daemon did not reach %s: %s", stage, log)
}

func killDaemon(t *testing.T, h *cliHost) {
	t.Helper()
	if err := h.process.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err := h.process.Wait()
	h.process = nil
	h.stop()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("want daemon exit via SIGKILL, got %v", err)
	}
}

func checkCrashState(t *testing.T, h *cliHost, public roster.Key, target roster.Revision, boot uint64, pending bool) {
	t.Helper()
	// Opening a store runs recovery. Use a copy so the restarted daemon sees
	// the original post-crash directory and performs that recovery itself.
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(h.dir, "state"))); err != nil {
		t.Fatal(err)
	}
	files, err := storage.OpenOS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	store, err := storage.Open(files, public, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	want := storage.State{Target: target, BootEpoch: boot, PolicyPending: pending}
	if got := store.State(); got != want {
		t.Fatalf("state after SIGKILL: got %+v, want %+v", got, want)
	}
}

func waitMesh(t *testing.T, h *cliHost) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		r, err := ctl.Call(ctx, h.socket, ctl.Request{Op: ctl.PingOp, Target: "node-2", Timeout: 1500}, nil)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			t.Fatalf("control request while bringing up link: %v", err)
		}
		if r.Echo != nil {
			return
		}
		if r.Error == nil || r.Error.Code != "timeout" {
			t.Fatalf("probe failed while bringing up link: %+v", r.Error)
		}
	}
	t.Fatal("mesh link did not become usable")
}
