//go:build linux && integration

package integration

import (
	"encoding/json/v2"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestExplicitIPv4Routes(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{108}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Rules = nil
	from := f.Source.Nodes[0].Identity.Ref()
	const coveredTransport = "45.100.2.50"
	for i := range f.Source.Nodes {
		n := &f.Source.Nodes[i]
		outer := fmt.Sprintf("192.0.2.%d", i+1)
		if i == 1 {
			outer = coveredTransport
		}
		n.Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(outer), 10000)}}}
		if i == 0 {
			continue
		}
		n.Functions.Exit = true
		to := n.Identity.Ref()
		f.Source.Rules = append(f.Source.Rules, roster.Rule{Source: roster.Selector{Kind: "node", Node: &from},
			Destination: roster.Selector{Kind: "node", Node: &to}, Rights: roster.Rights{Exit: true}})
	}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	binary := buildTam(t, "integration", "tamtestpolicy")
	var hosts [3]*cliHost
	upstream := startHost(t, t.TempDir(), 4)
	runIP(t, "link", "add", "transport", "type", "bridge")
	runIP(t, "link", "set", "transport", "up")
	inHost(t, upstream, "ip", "link", "set", "lo", "up")
	for i := range hosts {
		id := i + 1
		h := prepareCLINode(t, binary, f, raw, id)
		hosts[i] = h
		attach := func(local, peer string, localHost *testHost) {
			t.Helper()
			runIP(t, "link", "add", local, "type", "veth", "peer", "name", peer)
			runIP(t, "link", "set", peer, "netns", strconv.Itoa(h.command.Process.Pid))
			inHost(t, h.testHost, "ip", "link", "set", peer, "up")
			if localHost == nil {
				runIP(t, "link", "set", local, "master", "transport")
				runIP(t, "link", "set", local, "up")
			} else {
				runIP(t, "link", "set", local, "netns", strconv.Itoa(localHost.command.Process.Pid))
				inHost(t, localHost, "ip", "link", "set", local, "up")
			}
		}
		attach(fmt.Sprintf("transport%d", id), "meshwan", nil)
		inHost(t, h.testHost, "ip", "link", "set", "lo", "up")
		inHost(t, h.testHost, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/24", id), "dev", "meshwan")
		if i == 0 {
			inHost(t, h.testHost, "ip", "route", "add", "default", "via", "192.0.2.2")
			inHost(t, h.testHost, "ip", "route", "add", coveredTransport+"/32", "dev", "meshwan")
			continue
		}
		if i == 1 {
			inHost(t, h.testHost, "ip", "addr", "add", coveredTransport+"/32", "dev", "meshwan")
		}
		edge := fmt.Sprintf("edge%d", id)
		attach(edge, "external", upstream)
		if hostOutput(t, h.testHost, "sysctl", "-n", "net.ipv4.ip_forward") != "1\n" {
			inHost(t, h.testHost, "sysctl", "-w", "net.ipv4.ip_forward=1")
		}
		inHost(t, h.testHost, "ip", "addr", "add", fmt.Sprintf("198.51.100.%d/30", 4*id+1), "dev", "external")
		inHost(t, upstream, "ip", "addr", "add", fmt.Sprintf("198.51.100.%d/30", 4*id+2), "dev", edge)
		inHost(t, h.testHost, "ip", "route", "add", "default", "via", fmt.Sprintf("198.51.100.%d", 4*id+2))
	}
	inHost(t, upstream, "ip", "route", "add", "192.0.2.0/24", "via", "198.51.100.9", "dev", "edge2")
	for _, addr := range []string{"45.100.2.9", "45.100.2.10", "45.100.3.9"} {
		inHost(t, upstream, "ip", "addr", "add", addr+"/32", "dev", "lo")
		for _, protocol := range []string{"tcp", "udp"} {
			if r := upstream.request(t, hostCommand{Operation: "listen", Network: protocol, Address: addr + ":4242"}); r.Error != "" {
				t.Fatal(r)
			}
		}
	}
	ready := func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 1 }
	for i, h := range hosts {
		h.start(t, i+1)
	}
	for _, h := range hosts {
		waitStatus(t, h, ready)
	}
	source := hosts[0]
	const prefix, retained = "45.100.2.0/24", "45.100.2.10/32"
	target := netip.MustParseAddrPort("45.100.2.9:4242")
	narrow := netip.MustParseAddrPort("45.100.2.10:4242")
	ordinary := netip.MustParseAddrPort("45.100.3.9:4242")
	exchange := func(protocol string, addr netip.AddrPort, want bool) {
		t.Helper()
		if r := source.request(t, hostCommand{Operation: "exchange", Network: protocol, Address: addr.String()}); (r.Error == "") != want {
			t.Fatalf("%s exchange to %s: want success=%v, got %+v", protocol, addr, want, r)
		}
	}
	open := func(addr netip.AddrPort) tcpFlow {
		t.Helper()
		if r := source.request(t, hostCommand{Operation: "dial-tcp", Address: addr.String()}); r.Error != "" {
			t.Fatal(r)
		}
		flow := tcpFlow{address: addr, family: "ipv4", mark: netpolicy.ClientAuthorizationMark}
		flow.echo(t, source, exchangeTimeout, true)
		return flow
	}
	checkGateway := func(h *cliHost, addr netip.AddrPort, protocol string) {
		t.Helper()
		out := hostOutput(t, h.testHost, "conntrack", "-L", "-p", protocol, "-d", addr.Addr().String(),
			"--mark", fmt.Sprintf("%d/%d", netpolicy.ExitAuthorizationMark|1, netpolicy.ExitAuthorizationMask|0xff))
		if !strings.Contains(out, "dst="+addr.Addr().String()) {
			t.Fatalf("exit did not forward %s to %s: %s", protocol, addr, out)
		}
	}
	exchange("tcp", target, true)
	ordinaryFlow := open(ordinary)
	// Priority 104 leaves room for the running mesh rules, but collides
	// with the band needed by the explicit route.
	inHost(t, source.testHost, "ip", "-4", "rule", "add", "pref", "104", "to", "203.0.113.0/24", "lookup", "7000")
	var refusal ctl.Response
	if err := json.Unmarshal(wantCLI(t, source, ctl.ExitLocal, nil, "route", "set", prefix, "via", "node-2"), &refusal); err != nil ||
		refusal.Error == nil || refusal.Error.Code != "kernel_conflict" {
		t.Fatalf("route conflict: %+v, %v", refusal.Error, err)
	}
	waitStatus(t, source, func(s *ctl.Status) bool {
		return ready(s) && len(s.IPv4Routes) == 0
	})
	exchange("tcp", target, true)
	inHost(t, source.testHost, "ip", "-4", "rule", "del", "pref", "104", "to", "203.0.113.0/24", "lookup", "7000")
	wantCLI(t, source, ctl.ExitOK, nil, "route", "set", prefix, "via", "node-2")
	wantCLI(t, source, ctl.ExitOK, nil, "route", "set", retained, "via", "node-2")
	waitStatus(t, source, func(s *ctl.Status) bool {
		return ready(s) && len(s.IPv4Routes) == 2 && s.IPv4Routes[0].State == "ready" && s.IPv4Routes[1].State == "ready"
	})
	var listed struct {
		Version int             `json:"schema_version"`
		Routes  []ctl.IPv4Route `json:"ipv4_routes"`
	}
	if err := json.Unmarshal(wantCLI(t, source, ctl.ExitOK, nil, "route", "list"), &listed); err != nil || listed.Version != ctl.Version || len(listed.Routes) != 2 {
		t.Fatalf("route list: %+v, %v", listed, err)
	}
	routeGet := func(addr string, opts ...string) string {
		t.Helper()
		return hostOutput(t, source.testHost, append([]string{"ip", "-4", "route", "get", addr}, opts...)...)
	}
	if out := routeGet(coveredTransport, "mark", fmt.Sprintf("%#x", linuxio.TransportMark)); !strings.Contains(out, "dev meshwan ") {
		t.Fatalf("transport did not bypass the explicit prefix: %s", out)
	}
	if out := routeGet(coveredTransport); !strings.Contains(out, "dev tam0 ") {
		t.Fatalf("ordinary packets bypassed the explicit prefix: %s", out)
	}
	inHost(t, source.testHost, "ip", "-4", "route", "del", prefix, "dev", "tam0", "table", strconv.Itoa(netpolicy.RouteTable))
	for until := time.Now().Add(5 * time.Second); ; {
		if out := routeGet(target.Addr().String()); strings.Contains(out, "dev tam0 ") {
			break
		}
		if time.Now().After(until) {
			t.Fatal("the explicit route was not restored")
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitStatus(t, source, ready)
	waitMesh(t, source)
	old := open(target)
	kept := open(narrow)
	exchange("udp", target, true)
	if r := source.request(t, hostCommand{Operation: "exchange", Network: "udp", Address: "45.100.2.9:4244"}); !strings.Contains(r.Error, "connection refused") {
		t.Fatalf("expected ICMP port unreachable through the exit: %+v", r)
	}
	if r := source.request(t, hostCommand{Operation: "ip-ping", Address: target.Addr().String()}); r.Error != "" {
		t.Fatal(r)
	}
	for _, protocol := range []string{"tcp", "udp", "icmp"} {
		checkGateway(hosts[1], target, protocol)
	}

	source.stop()
	exchange("udp", target, false)
	exchange("udp", ordinary, true)
	gate := filepath.Join(source.dir, "route-gate")
	if err := os.WriteFile(gate, []byte("hold"), 0600); err != nil {
		t.Fatal(err)
	}
	source.start(t, 1, "TAM_TEST_ROUTE_GATE="+gate)
	waitStatus(t, source, ready)
	old.echo(t, source, 3*exchangeTimeout, true)

	switched := make(chan error, 1)
	go func() {
		_, err := source.run(nil, "route", "set", prefix, "via", "node-3")
		switched <- err
	}()
	for until := time.Now().Add(5 * time.Second); ; {
		if _, err := os.Stat(gate + ".ready"); err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("route processing did not reach the gate")
		}
		time.Sleep(20 * time.Millisecond)
	}
	editing := func(s *ctl.Status) bool {
		return ready(s) && len(s.IPv4Routes) == 2 && s.IPv4Routes[0].State == "ready" && s.IPv4Routes[1].State == "applying"
	}
	waitStatus(t, source, editing)
	kept.echo(t, source, exchangeTimeout, true)
	exchange("udp", target, false)
	if err := os.WriteFile(gate, []byte("fail"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-switched; err == nil {
		t.Fatal("route edit succeeded despite the injected failure")
	}
	waitStatus(t, source, editing)
	kept.echo(t, source, exchangeTimeout, true)
	exchange("udp", target, false)
	if err := os.Remove(gate); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, source, func(s *ctl.Status) bool {
		return ready(s) && len(s.IPv4Routes) == 2 && s.IPv4Routes[1].Via == 3 && s.IPv4Routes[1].State == "ready"
	})
	old.echo(t, source, exchangeTimeout, false)
	kept.echo(t, source, exchangeTimeout, true)
	ordinaryFlow.echo(t, source, exchangeTimeout, true)
	wantCLI(t, source, ctl.ExitOK, nil, "ping", "node-3", "--count", "1", "--timeout", "3s")
	exchange("tcp", target, true)
	checkGateway(hosts[2], target, "tcp")
	pair := [2]*cliHost{source, hosts[1]}
	gatewayFlow := kept
	gatewayFlow.mark = netpolicy.ExitAuthorizationMark | 1
	gatewayFlow.mask = netpolicy.ExitAuthorizationMask | 0xff
	fixtureMarks := func() [2]string {
		return [2]string{kept.conntrackIDs(t, pair)[0], gatewayFlow.conntrackIDs(t, pair)[1]}
	}
	keepIDs := fixtureMarks()
	if keepIDs[0] == "" || keepIDs[1] == "" {
		t.Fatalf("missing retained conntrack: %v", keepIDs)
	}

	first, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Rules = f.Source.Rules[:1]
	revised, err := f.Publish(2, []roster.Revision{first.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	importProxyPolicy(t, source, makeImport(f.Service.NetPublic, revised))
	importProxyPolicy(t, hosts[1], makeImport(f.Service.NetPublic, revised))
	waitStatus(t, source, func(s *ctl.Status) bool {
		return s.DataReady && s.Accepted.Version == 2 && len(s.IPv4Routes) == 2 &&
			s.IPv4Routes[0].State == "ready" && s.IPv4Routes[1].State == "exit_denied"
	})
	waitStatus(t, hosts[1], func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 2 })
	if got := fixtureMarks(); got != keepIDs {
		t.Fatalf("unrelated conntrack changed after revoking the other exit: %v -> %v", keepIDs, got)
	}
	exchange("udp", target, false)
	exchange("udp", narrow, true)
	kept.echo(t, source, 3*exchangeTimeout, true)
	wantCLI(t, source, ctl.ExitOK, nil, "route", "rm", prefix)
	exchange("udp", target, true)
	source.stop()
	source.start(t, 1, "TAM_TEST_PAUSE_POLICY=2:route-before-commit")
	readyRev2 := func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 2 }
	waitStatus(t, source, readyRev2)
	done := make(chan error, 1)
	go func() {
		_, err := source.run(nil, "route", "rm", retained)
		done <- err
	}()
	waitPolicyStop(t, source, "route-before-commit")
	exchange("udp", narrow, false)
	exchange("udp", ordinary, true)
	killDaemon(t, source)
	if err := <-done; err == nil {
		t.Fatal("interrupted route removal succeeded")
	}
	exchange("udp", narrow, false)
	source.start(t, 1)
	waitStatus(t, source, func(s *ctl.Status) bool { return s.DataReady && len(s.IPv4Routes) == 0 })
	exchange("udp", narrow, true)
}
