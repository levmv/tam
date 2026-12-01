//go:build linux && integration

package integration

import (
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestVPNThroughSelectedExit(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{47}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Name = "home"
	clientRef, exitRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	unavailableExit := f.Source.Nodes[2].Identity.Ref()
	f.Source.Nodes[1].Functions.Exit, f.Source.Nodes[2].Functions.Exit = true, true
	f.Source.Rules = []roster.Rule{
		{Source: roster.Selector{Kind: "node", Node: &clientRef}, Destination: roster.Selector{Kind: "node", Node: &exitRef},
			Rights: roster.Rights{Exit: true, Echo: true}},
		{Source: roster.Selector{Kind: "node", Node: &clientRef}, Destination: roster.Selector{Kind: "node", Node: &unavailableExit},
			Rights: roster.Rights{Exit: true}},
	}
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	binary := buildTam(t)
	client, exit := prepareCLINode(t, binary, f, raw, 1), prepareCLINode(t, binary, f, raw, 2)
	upstream := startHost(t, t.TempDir(), 3)
	link := func(left, right *testHost, names, addresses [2]string) {
		t.Helper()
		runIP(t, "link", "add", names[0], "type", "veth", "peer", "name", names[1])
		for i, h := range []*testHost{left, right} {
			runIP(t, "link", "set", names[i], "netns", strconv.Itoa(h.command.Process.Pid))
			inHost(t, h, "ip", "link", "set", "lo", "up")
			inHost(t, h, "ip", "link", "set", names[i], "up")
			inHost(t, h, "ip", "addr", "add", addresses[i], "dev", names[i])
		}
	}
	link(client.testHost, exit.testHost, [2]string{"client0", "exit0"}, [2]string{"192.0.2.1/24", "192.0.2.2/24"})
	link(exit.testHost, upstream, [2]string{"wan", "edge"}, [2]string{"198.51.100.1/30", "198.51.100.2/30"})
	container := startHost(t, t.TempDir(), 4)
	link(client.testHost, container, [2]string{"br-port", "eth0"}, [2]string{"172.31.0.1/24", "172.31.0.2/24"})
	inHost(t, client.testHost, "ip", "link", "add", "br-vpn", "type", "bridge")
	inHost(t, client.testHost, "ip", "addr", "del", "172.31.0.1/24", "dev", "br-port")
	inHost(t, client.testHost, "ip", "link", "set", "br-port", "master", "br-vpn")
	inHost(t, client.testHost, "ip", "link", "set", "br-vpn", "up")
	inHost(t, client.testHost, "ip", "addr", "add", "172.31.0.1/24", "dev", "br-vpn")
	inHost(t, container, "ip", "route", "add", "default", "via", "172.31.0.1")
	inHost(t, client.testHost, "nft", "add", "table", "ip", "container_runtime")
	inHost(t, client.testHost, "nft", "add", "chain", "ip", "container_runtime", "out", "{ type nat hook postrouting priority 100; }")
	inHost(t, client.testHost, "nft", "add", "rule", "ip", "container_runtime", "out",
		"oifname", "client0", "ip", "saddr", "172.31.0.0/24", "snat", "to", "192.0.2.1")
	inHost(t, client.testHost, "ip", "route", "add", "default", "via", "192.0.2.2")
	inHost(t, exit.testHost, "ip", "route", "add", "default", "via", "198.51.100.2")
	inHost(t, upstream, "ip", "route", "add", "192.0.2.0/24", "via", "198.51.100.1")
	for _, h := range []*testHost{exit.testHost, client.testHost} {
		if strings.TrimSpace(hostOutput(t, h, "sysctl", "-n", "net.ipv4.ip_forward")) != "1" {
			inHost(t, h, "sysctl", "-w", "net.ipv4.ip_forward=1")
		}
	}
	const public, endpoint = "45.120.2.9", "45.120.2.9:4242"
	inHost(t, upstream, "ip", "addr", "add", public+"/32", "dev", "lo")
	for _, network := range []string{"udp", "tcp"} {
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: network, Address: endpoint}); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	probe := func(network string, want bool) {
		t.Helper()
		r := client.request(t, hostCommand{Operation: "exchange", Network: network, Address: endpoint})
		if (r.Error == "") != want {
			t.Fatalf("%s to external service: want success=%t, got %q", network, want, r.Error)
		}
	}
	probe("udp", true) // The ordinary route could carry a leak.
	var bridged net.Conn
	inHostNamespace(t, container, func() error {
		var err error
		bridged, err = net.Dial("udp4", endpoint)
		return err
	})
	defer bridged.Close()
	if err := echoPayload(bridged, "before VPN", exchangeTimeout); err != nil {
		t.Fatalf("the ordinary container path could not seed a NAT binding: %v", err)
	}

	const resolver = "198.51.100.2:5300"
	var slow <-chan struct{}
	var release chan struct{}
	inHostNamespace(t, upstream, func() error {
		slow, release = startDNSUpstream(t, resolver)
		return nil
	})
	client.daemonArgs = []string{"--proxy-dns", resolver, "--bridge", "br-vpn=172.31.0.0/24"}
	exit.daemonArgs = []string{"--proxy-dns", resolver}
	exit.start(t, 2)
	client.start(t, 1)
	for _, h := range []*cliHost{exit, client} {
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 1 })
	}
	const selected = "2"
	waitVPN := func(on bool) {
		t.Helper()
		waitStatus(t, client, func(s *ctl.Status) bool {
			return s.DataReady && s.VPN != nil && s.VPN.On == on && !s.VPN.Applying && s.VPN.Exit != nil && s.VPN.Exit.NodeID == 2
		})
	}
	wantCLI(t, client, ctl.ExitUsage, nil, "vpn", "on")
	wantCLI(t, client, ctl.ExitDenied, nil, "vpn", "on", "--exit", "home")
	wantCLI(t, client, ctl.ExitOK, nil, "exit", "list")
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on", "--exit", selected)
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on")
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "status")
	waitVPN(true)
	waitMesh(t, client)
	probe("udp", true)
	if out := wantCLI(t, client, ctl.ExitOK, nil, "exit", "list"); !strings.Contains(string(out), `"state":"reachable"`) {
		t.Fatalf("exit list did not report reachable VPN tunnel: %s", out)
	}
	if err := echoPayload(bridged, "through VPN", exchangeTimeout); err != nil {
		t.Fatalf("an open container UDP socket did not move to the VPN: %v", err)
	}
	client.stop()
	probe("udp", false)
	client.start(t, 1)
	waitVPN(true)
	waitMesh(t, client)
	probe("udp", true)
	if out := wantCLI(t, client, ctl.ExitOK, nil, "exit", "list"); !strings.Contains(string(out), `"state":"reachable"`) {
		t.Fatalf("exit list did not report reachable VPN tunnel: %s", out)
	}
	probe("tcp", true)
	checkVPNConnectionsAcrossToggle(t, client, container, upstream, netip.MustParseAddrPort(endpoint))
	const lanPeer = "203.0.113.2:4242"
	inHost(t, exit.testHost, "ip", "addr", "add", "203.0.113.2/24", "dev", "exit0")
	if r := exit.request(t, hostCommand{Operation: "listen", Network: "udp", Address: lanPeer}); r.Error != "" {
		t.Fatal(r.Error)
	}
	waitLANRoute := func(device string) {
		t.Helper()
		var route string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			route = hostOutput(t, client.testHost, "ip", "route", "get", "203.0.113.2")
			if strings.Contains(route, "dev "+device+" ") {
				return
			}
		}
		t.Fatalf("expected route through %s, got %s", device, route)
	}
	waitLANRoute("tam0")
	inHost(t, client.testHost, "ip", "addr", "add", "203.0.113.1/24", "dev", "client0")
	waitLANRoute("client0")
	if r := client.request(t, hostCommand{Operation: "exchange", Network: "udp", Address: lanPeer}); r.Error != "" {
		t.Fatalf("new LAN path did not carry traffic: %s", r.Error)
	}
	inHost(t, client.testHost, "ip", "addr", "del", "203.0.113.1/24", "dev", "client0")
	waitLANRoute("tam0")
	waitStatus(t, client, func(s *ctl.Status) bool { return s.DataReady })
	probe("udp", true)
	flowMark := fmt.Sprintf("%d/%d", netpolicy.ExitAuthorizationMark|1, netpolicy.ExitAuthorizationMask|0xff)
	for _, network := range []string{"udp", "tcp"} {
		if flows := hostOutput(t, exit.testHost, "conntrack", "-L", "-p", network, "-d", public, "--mark", flowMark); !strings.Contains(flows, "dst="+public) {
			t.Fatalf("%s missed the exit's forwarding path: %s", network, flows)
		}
	}

	self, _ := f.Service.Address(1, false, false)
	localDNS := dialCatalog(t, client, "udp4", self)
	query := func(name string, typ dnsmessage.Type) dnsmessage.Message {
		return dnsmessage.Message{Header: dnsmessage.Header{ID: 201, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
	}
	for _, name := range []string{"ordinary.example.", "truncated.example."} {
		got := exchangeTestDNS(t, localDNS, query(name, dnsmessage.TypeA))
		if got.RCode != dnsmessage.RCodeSuccess || got.Truncated || len(got.Answers) != 1 {
			t.Fatalf("VPN DNS for %s: %+v", name, got)
		}
	}
	if got := exchangeTestDNS(t, localDNS, query("ordinary.example.", dnsmessage.TypeAAAA)); got.RCode != dnsmessage.RCodeSuccess ||
		len(got.Answers) != 1 || got.Answers[0].Header.Type != dnsmessage.TypeAAAA {
		t.Fatalf("VPN DNS lost the AAAA answer: %+v", got)
	}
	if got := exchangeTestDNS(t, dialCatalog(t, client, "tcp4", self), query("large.example.", dnsmessage.TypeTXT)); got.RCode != dnsmessage.RCodeSuccess || got.Truncated || len(got.Answers) != 1 {
		t.Fatalf("VPN DNS TCP retry failed: %+v", got)
	}
	aliased := exchangeTestDNS(t, localDNS, query("local-alias.example.", dnsmessage.TypeA))
	if aliased.RCode != dnsmessage.RCodeSuccess || len(aliased.Answers) != 2 ||
		aliased.Answers[0].Header.Type != dnsmessage.TypeCNAME || aliased.Answers[1].Header.Name.String() != "home.tam." {
		t.Fatalf("VPN DNS did not finish the alias locally: %+v", aliased)
	}
	if addr, ok := aliased.Answers[1].Body.(*dnsmessage.AResource); !ok || netip.AddrFrom4(addr.A) != self {
		t.Fatalf("VPN DNS used the upstream's .tam address: %+v", aliased)
	}
	dnsMark := fmt.Sprintf("%d/%d", linuxio.ProxyMark|1, netpolicy.ProxyEgressMask|0xff)
	if flows := hostOutput(t, exit.testHost, "conntrack", "-L", "-f", "ipv4", "--mark", dnsMark); !strings.Contains(flows, "dport=5300 ") {
		t.Fatalf("DNS missed the selected exit: %s", flows)
	}
	home := t.TempDir()
	sealed, err := admin.Seal(f.NetSecret, f.Service, []byte("test fixture password"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runCLIWithHome(t, client, home, true, false, sealed, ctl.ExitOK, "admin", "import")
	statusText := adminInTerminal(t, client, home, "node", "show", selected)
	if !strings.Contains(statusText, "Default-route traffic") || !strings.Contains(statusText, "  wan  ↓ ") || !strings.Contains(statusText, "  ↑ ") {
		t.Fatalf("interactive node show did not show the exit's interface counters:\n%s", statusText)
	}

	wantCLI(t, client, ctl.ExitOK, nil, "exit", "use", "3")
	waitStatus(t, client, func(s *ctl.Status) bool {
		return s.VPN != nil && s.VPN.On && s.VPN.Exit != nil && s.VPN.Exit.NodeID == 3
	})
	if flows := hostOutput(t, client.testHost, "conntrack", "-L", "-d", public, "--mark", strconv.Itoa(netpolicy.ClientAuthorizationMark)); strings.Contains(flows, "dst="+public) {
		t.Fatalf("switching the default exit retained client connections: %s", flows)
	}
	probe("udp", false)
	wantCLI(t, client, ctl.ExitOK, nil, "exit", "use", selected)
	waitVPN(true)
	probe("udp", true)

	slowQuery := query("slow.example.", dnsmessage.TypeA)
	pending, err := slowQuery.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := localDNS.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := localDNS.Write(pending); err != nil {
		t.Fatal(err)
	}
	select {
	case <-slow:
	case <-time.After(2 * time.Second):
		t.Fatal("pending DNS query never reached the exit")
	}
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Rules[0].Rights.Exit = false
	revoked, err := f.Publish(2, []roster.Revision{doc.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	importProxyPolicy(t, client, makeImport(f.Service.NetPublic, revoked))
	if flows := hostOutput(t, client.testHost, "conntrack", "-L", "-d", public, "--mark", strconv.Itoa(netpolicy.ClientAuthorizationMark)); strings.Contains(flows, "dst="+public) {
		t.Fatalf("revocation retained client connections to the old exit: %s", flows)
	}
	close(release)
	if err := localDNS.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var late [512]byte
	if _, err := localDNS.Read(late[:]); err == nil {
		t.Fatal("DNS sent a late reply from the revoked exit")
	}
	if got := exchangeTestDNS(t, localDNS, query("ordinary.example.", dnsmessage.TypeA)); got.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("DNS used a revoked exit or a direct upstream: %+v", got)
	}
	if got := catalogQuery(t, localDNS, "host-002.tam.", dnsmessage.TypeA); got.RCode != dnsmessage.RCodeSuccess || len(got.Answers) != 1 {
		t.Fatalf("loss of the exit broke .tam: %+v", got)
	}
	probe("udp", false)
	probe("tcp", false)
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	waitVPN(false)
	probe("udp", true)
	probe("tcp", true)
	client.stop()
	client.start(t, 1)
	waitVPN(false)
	probe("udp", true)
}

func checkVPNConnectionsAcrossToggle(t *testing.T, client *cliHost, container, upstream *testHost, endpoint netip.AddrPort) {
	t.Helper()
	dial := func(host *testHost, target netip.AddrPort) net.Conn {
		t.Helper()
		var conn net.Conn
		inHostNamespace(t, host, func() error {
			var err error
			conn, err = net.DialTimeout("tcp4", target.String(), 2*time.Second)
			return err
		})
		t.Cleanup(func() { _ = conn.Close() })
		if err := echoPayload(conn, "connection ready", 2*time.Second); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	marked := func(conn net.Conn) bool {
		t.Helper()
		local := conn.LocalAddr().(*net.TCPAddr)
		out := hostOutput(t, client.testHost, "conntrack", "-L", "-f", "ipv4", "-p", "tcp", "-s", local.IP.String(),
			"-d", endpoint.Addr().String(), "--sport", strconv.Itoa(local.Port), "--dport", strconv.Itoa(int(endpoint.Port())),
			"--mark", strconv.Itoa(netpolicy.ClientAuthorizationMark))
		return strings.Contains(out, "dst="+endpoint.Addr().String())
	}
	checkNoDirectReply := func(conn net.Conn) {
		t.Helper()
		if err := echoPayload(conn, "paused", 150*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("old TCP while VPN is off: want timeout, got %v", err)
		}
	}

	local, bridged := dial(client.testHost, endpoint), dial(container, endpoint)
	inHost(t, client.testHost, "nft", "add", "table", "inet", "vpn_resume_test")
	inHost(t, client.testHost, "nft", "add", "chain", "inet", "vpn_resume_test", "uplink", "{ type filter hook postrouting priority 120; }")
	for _, conn := range []net.Conn{local, bridged} {
		inHost(t, client.testHost, "nft", "add", "rule", "inet", "vpn_resume_test", "uplink", "oifname", "client0", "ip", "daddr",
			endpoint.Addr().String(), "tcp", "dport", strconv.Itoa(int(endpoint.Port())), "ct", "original", "proto-src",
			strconv.Itoa(conn.LocalAddr().(*net.TCPAddr).Port), "counter")
	}
	checkUplink := func() {
		t.Helper()
		out := hostOutput(t, client.testHost, "nft", "list", "chain", "inet", "vpn_resume_test", "uplink")
		if strings.Count(out, "packets 0 bytes 0") != 2 {
			t.Fatalf("paused TCP escaped through the ordinary uplink:\n%s", out)
		}
	}
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	for _, conn := range []net.Conn{local, bridged} {
		if !marked(conn) {
			t.Fatal("vpn off discarded a resumable TCP entry")
		}
		checkNoDirectReply(conn)
	}
	checkUplink()
	for _, host := range []*testHost{client.testHost, container} {
		conn := dial(host, endpoint)
		if marked(conn) {
			t.Fatal("a new connection while VPN is off used the tunnel")
		}
		_ = conn.Close()
	}
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on")
	for _, conn := range []net.Conn{local, bridged} {
		if err := conn.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var reply [len("paused")]byte
		if _, err := io.ReadFull(conn, reply[:]); err != nil || string(reply[:]) != "paused" {
			t.Fatalf("old TCP did not resume through the original exit: got %q, %v", reply, err)
		}
	}

	const explicitPrefix = "45.120.2.10/32"
	explicit := netip.MustParseAddrPort("45.120.2.10:4242")
	inHost(t, upstream, "ip", "addr", "add", explicitPrefix, "dev", "lo")
	if r := upstream.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: explicit.String()}); r.Error != "" {
		t.Fatal(r.Error)
	}
	wantCLI(t, client, ctl.ExitOK, nil, "route", "set", explicitPrefix, "via", "2")
	routed := dial(client.testHost, explicit)
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	client.stop()
	// Exercise restart on both sides of the deadline.
	file := filepath.Join(client.dir, "state", "vpn")
	setDeadline := func(when time.Time) {
		t.Helper()
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var state map[string]any
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
		state["resume_until"] = when
		raw, err = json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	setDeadline(time.Now().Add(time.Minute))
	client.start(t, 1)
	waitStatus(t, client, func(s *ctl.Status) bool { return s.DataReady && s.VPN != nil && !s.VPN.On })
	if !marked(local) || !marked(bridged) {
		t.Fatal("daemon restart cleared paused TCP entries before their deadline")
	}
	client.stop()
	setDeadline(time.Now().Add(-time.Second))
	client.start(t, 1)
	waitStatus(t, client, func(s *ctl.Status) bool { return s.DataReady && s.VPN != nil && !s.VPN.On })
	for until := time.Now().Add(5 * time.Second); marked(local) || marked(bridged); {
		if time.Now().After(until) {
			t.Fatal("expired TCP entries remained while VPN was off")
		}
		time.Sleep(100 * time.Millisecond)
	}
	checkNoDirectReply(bridged)
	checkUplink()
	if err := echoPayload(routed, "explicit route after VPN expiry", 2*time.Second); err != nil {
		t.Fatalf("VPN expiry interrupted an explicit route: %v", err)
	}
	_ = routed.Close()
	wantCLI(t, client, ctl.ExitOK, nil, "route", "rm", explicitPrefix)
	_ = local.Close()
	_ = bridged.Close()
	inHost(t, client.testHost, "nft", "delete", "table", "inet", "vpn_resume_test")

	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on")
	waitMesh(t, client)
	local = dial(client.testHost, endpoint)
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	if !marked(local) {
		t.Fatal("TCP entry missing before changing the exit")
	}
	wantCLI(t, client, ctl.ExitOK, nil, "exit", "use", "3")
	if marked(local) {
		t.Fatal("changing the exit while VPN was off retained the old TCP entry")
	}
	_ = local.Close()
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on", "--exit", "2")
}

func TestVPNIPv6ExitAndLiveSwitching(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{48}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Name = "home"
	f.Source.Nodes[1].Name = "exit-v6"
	f.Source.Nodes[2].Name = "exit-v4"
	clientRef := f.Source.Nodes[0].Identity.Ref()
	exitV6Ref := f.Source.Nodes[1].Identity.Ref()
	exitV4Ref := f.Source.Nodes[2].Identity.Ref()
	f.Source.Nodes[1].Functions = roster.Functions{Exit: true, ExitIPv6: true}
	f.Source.Nodes[2].Functions = roster.Functions{Exit: true}
	f.Source.Rules = []roster.Rule{
		{Source: roster.Selector{Kind: "node", Node: &clientRef}, Destination: roster.Selector{Kind: "node", Node: &exitV6Ref},
			Rights: roster.Rights{Exit: true, Echo: true}},
		{Source: roster.Selector{Kind: "node", Node: &clientRef}, Destination: roster.Selector{Kind: "node", Node: &exitV4Ref},
			Rights: roster.Rights{Exit: true, Echo: true}},
	}
	endpoints := []string{"192.0.2.1:10000", "192.0.2.2:10000", "198.18.0.3:10000"}
	for i, ep := range endpoints {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{
			Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(ep)},
		}}
	}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	binary := buildTam(t)
	client := prepareCLINode(t, binary, f, raw, 1)
	exitV6 := prepareCLINode(t, binary, f, raw, 2)
	exitV4 := prepareCLINode(t, binary, f, raw, 3)
	upstream := startHost(t, t.TempDir(), 4)

	link := func(left, right *testHost, names, v4, v6 [2]string) {
		t.Helper()
		runIP(t, "link", "add", names[0], "type", "veth", "peer", "name", names[1])
		for i, h := range []*testHost{left, right} {
			runIP(t, "link", "set", names[i], "netns", strconv.Itoa(h.command.Process.Pid))
			inHost(t, h, "ip", "link", "set", "lo", "up")
			inHost(t, h, "ip", "link", "set", names[i], "up")
			if v4[i] != "" {
				inHost(t, h, "ip", "addr", "add", v4[i], "dev", names[i])
			}
			if v6[i] != "" {
				inHost(t, h, "ip", "-6", "addr", "add", v6[i], "dev", names[i], "nodad")
			}
		}
	}
	link(client.testHost, exitV6.testHost, [2]string{"client0", "exit0"},
		[2]string{"192.0.2.1/24", "192.0.2.2/24"},
		[2]string{})
	link(client.testHost, exitV4.testHost, [2]string{"client1", "exit1"},
		[2]string{"198.18.0.1/24", "198.18.0.3/24"},
		[2]string{})
	link(client.testHost, upstream, [2]string{"direct0", "direct1"},
		[2]string{},
		[2]string{"2606:4700:cafe:3::1/64", "2606:4700:cafe:3::2/64"})
	link(exitV6.testHost, upstream, [2]string{"wan0", "edge0"},
		[2]string{"198.51.100.1/30", "198.51.100.2/30"},
		[2]string{"2606:4700:cafe:2::1/64", "2606:4700:cafe:2::2/64"})
	link(exitV4.testHost, upstream, [2]string{"wan1", "edge1"},
		[2]string{"203.0.113.1/30", "203.0.113.2/30"},
		[2]string{})

	inHost(t, client.testHost, "ip", "route", "add", "default", "via", "192.0.2.2")
	inHost(t, client.testHost, "ip", "-6", "route", "add", "default", "via", "2606:4700:cafe:3::2", "dev", "direct0", "src", "2606:4700:cafe:3::1")
	inHost(t, exitV6.testHost, "ip", "route", "add", "default", "via", "198.51.100.2")
	inHost(t, exitV6.testHost, "ip", "-6", "route", "add", "default", "via", "2606:4700:cafe:2::2", "dev", "wan0", "src", "2606:4700:cafe:2::1")
	inHost(t, exitV4.testHost, "ip", "route", "add", "default", "via", "203.0.113.2")
	inHost(t, upstream, "ip", "route", "add", "192.0.2.0/24", "via", "198.51.100.1")
	inHost(t, upstream, "ip", "route", "add", "198.18.0.0/24", "via", "203.0.113.1")
	for _, h := range []*testHost{exitV6.testHost, exitV4.testHost} {
		if strings.TrimSpace(hostOutput(t, h, "sysctl", "-n", "net.ipv4.ip_forward")) != "1" {
			inHost(t, h, "sysctl", "-w", "net.ipv4.ip_forward=1")
		}
	}
	ipv6ForwardReady := strings.TrimSpace(hostOutput(t, exitV6.testHost, "sysctl", "-n", "net.ipv6.conf.all.forwarding")) == "1"
	var ipv6ForwardSkip string
	if !ipv6ForwardReady {
		cmd := exec.CommandContext(t.Context(), "nsenter", "-t", strconv.Itoa(exitV6.testHost.command.Process.Pid), "-n", "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
		if out, err := cmd.CombinedOutput(); err == nil {
			ipv6ForwardReady = true
		} else {
			ipv6ForwardSkip = fmt.Sprintf("IPv6 forwarding cannot be enabled in test namespace: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}

	const public4, endpoint4 = "45.120.2.9", "45.120.2.9:4242"
	const public6, endpoint6 = "2606:4700:cafe:9::9", "[2606:4700:cafe:9::9]:4242"
	inHost(t, upstream, "ip", "addr", "add", public4+"/32", "dev", "lo")
	inHost(t, upstream, "ip", "-6", "addr", "add", public6+"/128", "dev", "lo", "nodad")
	for _, ep := range []string{endpoint4, endpoint6} {
		for _, network := range []string{"udp", "tcp"} {
			if r := upstream.request(t, hostCommand{Operation: "listen", Network: network, Address: ep}); r.Error != "" {
				t.Fatal(r.Error)
			}
		}
	}

	probe := func(network, ep string, want bool) {
		t.Helper()
		r := client.request(t, hostCommand{Operation: "exchange", Network: network, Address: ep})
		if (r.Error == "") != want {
			t.Fatalf("%s to %s: want success=%t, got %q", network, ep, want, r.Error)
		}
	}
	probeUnreachable := func(ep string) {
		t.Helper()
		r := client.request(t, hostCommand{Operation: "exchange", Network: "tcp", Address: ep})
		if r.Error == "" || (!strings.Contains(r.Error, "no route to host") && !strings.Contains(r.Error, "network is unreachable")) {
			t.Fatalf("tcp to %s on IPv4-only exit: want immediate unreachable error, got %q", ep, r.Error)
		}
	}

	// Both direct IPv4 and direct IPv6 reach upstream before VPN is enabled.
	probe("udp", endpoint4, true)
	probe("udp", endpoint6, true)

	exitV6.start(t, 2)
	exitV4.start(t, 3)
	client.start(t, 1)
	for _, h := range []*cliHost{exitV4, client} {
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 1 })
	}
	if ipv6ForwardReady {
		waitStatus(t, exitV6, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 1 })
	} else {
		// Without net.ipv6.conf.all.forwarding=1, exit-v6 must fail closed on policy.
		waitStatus(t, exitV6, func(s *ctl.Status) bool {
			for _, issue := range s.Issues {
				if issue.Component == "policy" && strings.Contains(issue.Message, "IPv6 forwarding is disabled") {
					return true
				}
			}
			return false
		})
	}

	// Enable VPN via the IPv6-capable exit.
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on", "--exit", "exit-v6")
	waitStatus(t, client, func(s *ctl.Status) bool {
		return s.DataReady && s.VPN != nil && s.VPN.On && s.VPN.IPv6 && !s.VPN.Applying &&
			s.VPN.Exit != nil && s.VPN.Exit.NodeID == 2
	})
	if out := wantCLI(t, client, ctl.ExitOK, nil, "exit", "list"); !strings.Contains(string(out), `"name":"exit-v6"`) ||
		!strings.Contains(string(out), `"ipv6":true`) {
		t.Fatalf("exit list did not advertise ipv6 on exit-v6: %s", out)
	}
	if routes6 := hostOutput(t, client.testHost, "ip", "-6", "route", "show", "table", "17432"); !strings.Contains(routes6, "default dev tam0") ||
		!strings.Contains(routes6, "unreachable default") {
		t.Fatalf("VPN IPv6 table missing tam0 or unreachable fallback:\n%s", routes6)
	}

	if ipv6ForwardReady {
		waitMesh(t, client)
		probe("udp", endpoint4, true)
		probe("tcp", endpoint4, true)
		probe("udp", endpoint6, true)
		probe("tcp", endpoint6, true)

		exitFlowMark := fmt.Sprintf("%d/%d", netpolicy.ExitAuthorizationMark|1, netpolicy.ExitAuthorizationMask|0xff)
		for _, proto := range []string{"udp", "tcp"} {
			if flows := hostOutput(t, exitV6.testHost, "conntrack", "-L", "-f", "ipv6", "-p", proto, "-d", public6, "--mark", exitFlowMark); !strings.Contains(flows, "dst="+public6) {
				t.Fatalf("IPv6 %s missed exit-v6 forwarding path: %s", proto, flows)
			}
		}
		if flows := hostOutput(t, client.testHost, "conntrack", "-L", "-f", "ipv6", "-d", public6, "--mark", strconv.Itoa(netpolicy.ClientAuthorizationMark)); !strings.Contains(flows, "dst="+public6) {
			t.Fatalf("client missing IPv6 ClientAuthorizationMark: %s", flows)
		}
	}

	// Stopping the client daemon must block direct IPv6 egress as well as IPv4 (kill switch).
	client.stop()
	probe("udp", endpoint4, false)
	probe("udp", endpoint6, false)
	client.start(t, 1)
	waitStatus(t, client, func(s *ctl.Status) bool {
		return s.DataReady && s.VPN != nil && s.VPN.On && s.VPN.IPv6 && !s.VPN.Applying &&
			s.VPN.Exit != nil && s.VPN.Exit.NodeID == 2
	})
	if ipv6ForwardReady {
		waitMesh(t, client)
		probe("tcp", endpoint6, true)
	}

	// Live switch to IPv4-only exit: default ::/0 -> tam0 must disappear cleanly,
	// IPv6 conntrack must clear, IPv6 must fail immediately with ENETUNREACH, and IPv4 must work.
	wantCLI(t, client, ctl.ExitOK, nil, "exit", "use", "exit-v4")
	waitStatus(t, client, func(s *ctl.Status) bool {
		return s.DataReady && s.VPN != nil && s.VPN.On && !s.VPN.IPv6 && !s.VPN.Applying &&
			s.VPN.Exit != nil && s.VPN.Exit.NodeID == 3
	})
	if routes6 := hostOutput(t, client.testHost, "ip", "-6", "route", "show", "table", "17432"); strings.Contains(routes6, "dev tam0") ||
		!strings.Contains(routes6, "unreachable default") {
		t.Fatalf("IPv4-only exit retained default dev tam0 in IPv6 VPN table:\n%s", routes6)
	}
	if flows := hostOutput(t, client.testHost, "conntrack", "-L", "-f", "ipv6", "-d", public6, "--mark", strconv.Itoa(netpolicy.ClientAuthorizationMark)); strings.Contains(flows, "dst="+public6) {
		t.Fatalf("switching to IPv4-only exit retained IPv6 client conntrack: %s", flows)
	}
	probeUnreachable(endpoint6)
	wantCLI(t, client, ctl.ExitOK, nil, "ping", "exit-v4", "--count", "1", "--timeout", "5s")
	probe("udp", endpoint4, true)
	probe("tcp", endpoint4, true)

	// Live switch back to IPv6 exit restores default dev tam0 (and IPv6 data when forwarding is enabled).
	wantCLI(t, client, ctl.ExitOK, nil, "exit", "use", "exit-v6")
	waitStatus(t, client, func(s *ctl.Status) bool {
		return s.DataReady && s.VPN != nil && s.VPN.On && s.VPN.IPv6 && !s.VPN.Applying &&
			s.VPN.Exit != nil && s.VPN.Exit.NodeID == 2
	})
	if ipv6ForwardReady {
		probe("udp", endpoint6, true)
		probe("tcp", endpoint6, true)
	}

	// Live roster update disabling ExitIPv6 on exit-v6 while VPN stays on must
	// drop IPv6 to unreachable and clear IPv6 conntrack while keeping IPv4 VPN working.
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Nodes[1].Functions.ExitIPv6 = false
	v2, err := f.Publish(2, []roster.Revision{doc.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if ipv6ForwardReady {
		importProxyPolicy(t, exitV6, makeImport(f.Service.NetPublic, v2))
		waitStatus(t, exitV6, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 2 })
	}
	importProxyPolicy(t, client, makeImport(f.Service.NetPublic, v2))
	waitStatus(t, client, func(s *ctl.Status) bool {
		return s.DataReady && s.Accepted.Version == 2 && s.VPN != nil && s.VPN.On && !s.VPN.IPv6
	})
	if routes6 := hostOutput(t, client.testHost, "ip", "-6", "route", "show", "table", "17432"); strings.Contains(routes6, "dev tam0") ||
		!strings.Contains(routes6, "unreachable default") {
		t.Fatalf("disabling ExitIPv6 in roster left default dev tam0 in IPv6 VPN table:\n%s", routes6)
	}
	if flows := hostOutput(t, client.testHost, "conntrack", "-L", "-f", "ipv6", "-d", public6, "--mark", strconv.Itoa(netpolicy.ClientAuthorizationMark)); strings.Contains(flows, "dst="+public6) {
		t.Fatalf("disabling ExitIPv6 in roster retained IPv6 client conntrack: %s", flows)
	}
	probeUnreachable(endpoint6)
	if ipv6ForwardReady {
		probe("udp", endpoint4, true)
		probe("tcp", endpoint4, true)
	}

	// Turning VPN off restores direct IPv4 and direct IPv6.
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	waitStatus(t, client, func(s *ctl.Status) bool { return s.DataReady && s.VPN != nil && !s.VPN.On && !s.VPN.Applying })
	probe("udp", endpoint4, true)
	probe("udp", endpoint6, true)

	if !ipv6ForwardReady {
		t.Skipf("%s (client IPv6 VPN route/conntrack switching, ENETUNREACH/EHOSTUNREACH fallback, fail-closed exit conflict, and rev-2 client downgrade all passed; live exit-side IPv6 forwarding requires writable net.ipv6.conf.all.forwarding=1)", ipv6ForwardSkip)
	}
}
