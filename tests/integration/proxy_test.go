//go:build linux && integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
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

func TestLocalProxyPortConflict(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{223}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	host := hosts[0]
	const address = "127.0.0.1:1080"
	var blocker net.Listener
	inHostNamespace(t, host.testHost, func() error {
		blocker, err = net.Listen("tcp4", address)
		return err
	})
	defer blocker.Close()
	for i, h := range hosts {
		h.start(t, i+1)
	}
	const message = "TCP 127.0.0.1:1080 is already in use"
	issue := ctl.Issue{Component: "local_proxy", Code: "address_in_use", Message: message}
	waitStatus(t, host, func(s *ctl.Status) bool {
		return s.State == "ready" && s.DataReady && slices.Contains(s.Issues, issue)
	})
	waitMesh(t, host)
	out, err := exec.CommandContext(t.Context(), host.binary, "--socket", host.socket, "status").CombinedOutput()
	if err != nil || !bytes.HasPrefix(out, []byte(f.Source.Nodes[0].Name+"  ·  Mesh ready\n")) ||
		!bytes.Contains(out, []byte("Local SOCKS5/HTTP proxy: "+message+"\n")) || !bytes.Contains(out, []byte(f.Source.Nodes[1].Name)) {
		t.Fatalf("tam status: %v\n%s", err, out)
	}
	waitStatus(t, hosts[1], func(s *ctl.Status) bool {
		for _, peer := range s.Peers {
			if peer.ID == 1 && peer.UsableLinks > 0 {
				return s.DataReady
			}
		}
		return false
	})
	home := t.TempDir()
	sealed, err := admin.Seal(f.NetSecret, f.Service, []byte("test fixture password"), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runCLIWithHome(t, hosts[1], home, true, false, sealed, ctl.ExitOK, "admin", "import")
	peer := f.Source.Nodes[0].Name
	out = runCLIWithHome(t, hosts[1], home, false, false, nil, ctl.ExitDenied, "node", "show", "1")
	if bytes.Contains(out, []byte("Proxy failed")) {
		t.Fatalf("locked node show leaked the remote error:\n%s", out)
	}
	out = runCLIWithHome(t, hosts[1], home, true, false, nil, ctl.ExitOK, "node", "show", peer)
	if !bytes.Contains(out, []byte("Proxy failed")) {
		t.Fatalf("node show did not show the fresh remote error:\n%s", out)
	}
	out = runCLIWithHome(t, hosts[1], home, true, false, nil, ctl.ExitOK, "network")
	if !bytes.Contains(out, []byte("! "+peer)) || !bytes.Contains(out, []byte("Proxy failed")) {
		t.Fatalf("network dashboard did not show the fresh remote error:\n%s", out)
	}

	// Releasing the port alone must restore the listener and clear the error.
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, host, func(s *ctl.Status) bool {
		return s.DataReady && !slices.ContainsFunc(s.Issues, func(i ctl.Issue) bool { return i.Component == "local_proxy" })
	})
	r := host.request(t, hostCommand{Operation: "probe-http-connect", Proxy: address, Address: "site.example:4242"})
	if r.Error != "" || r.HTTPStatus != http.StatusProxyAuthRequired {
		t.Fatalf("recovered listener did not ask for an exit: %+v", r)
	}
}

func TestProxyExit(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{222}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	clientRef, exitRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{
		{Source: roster.Selector{Kind: "node", Node: &clientRef}, Destination: roster.Selector{Kind: "node", Node: &exitRef},
			Rights: roster.Rights{Exit: true, TCP: []roster.Interval{{1080, 1081}}}},
		{Source: roster.Selector{Kind: "node", Node: &exitRef}, Destination: roster.Selector{Kind: "node", Node: &clientRef},
			Rights: roster.Rights{Exit: true}},
	}
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Functions.Exit = true
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	source, exit := hosts[0], hosts[1]
	edge := startHost(t, t.TempDir(), 3)
	runIP(t, "link", "add", "wan", "type", "veth", "peer", "name", "edge")
	runIP(t, "link", "set", "wan", "netns", strconv.Itoa(exit.command.Process.Pid))
	runIP(t, "link", "set", "edge", "netns", strconv.Itoa(edge.command.Process.Pid))
	inHost(t, exit.testHost, "ip", "addr", "add", "198.51.100.1/30", "dev", "wan")
	inHost(t, exit.testHost, "ip", "link", "set", "wan", "up")
	inHost(t, edge, "ip", "addr", "add", "198.51.100.2/30", "dev", "edge")
	inHost(t, edge, "ip", "link", "set", "edge", "up")
	inHost(t, edge, "ip", "link", "set", "lo", "up")
	const target = "45.101.2.3"
	const owned = "45.101.2.4"
	const target6 = "2606:4700:200::3"
	const owned6 = "2606:4700:200::4"
	const blackhole6 = "2606:4700:200::98"
	const dns = "198.51.100.2:5300"
	inHost(t, exit.testHost, "ip", "-6", "addr", "add", "2606:4700:100::1/64", "dev", "wan", "nodad")
	inHost(t, edge, "ip", "-6", "addr", "add", "2606:4700:100::2/64", "dev", "edge", "nodad")
	inHost(t, exit.testHost, "ip", "addr", "add", owned+"/32", "dev", "wan")
	inHost(t, exit.testHost, "ip", "-6", "addr", "add", owned6+"/128", "dev", "wan", "nodad")
	inHost(t, exit.testHost, "ip", "route", "add", target+"/32", "via", "198.51.100.2")
	inHost(t, exit.testHost, "ip", "-6", "route", "add", target6+"/128", "via", "2606:4700:100::2", "src", "2606:4700:100::1")
	inHost(t, exit.testHost, "ip", "-6", "route", "add", blackhole6+"/128", "via", "2606:4700:100::2", "src", "2606:4700:100::1")
	inHost(t, edge, "ip", "addr", "add", target+"/32", "dev", "lo")
	inHost(t, edge, "ip", "-6", "addr", "add", target6+"/128", "dev", "lo", "nodad")
	inHost(t, edge, "ip", "-6", "route", "add", "blackhole", blackhole6+"/128")
	target6Addr := netip.AddrPortFrom(netip.MustParseAddr(target6), 4242)
	owned6Addr := netip.AddrPortFrom(netip.MustParseAddr(owned6), 4242)
	for _, addr := range []string{target + ":4242", target6Addr.String()} {
		if r := edge.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: addr}); r.Error != "" {
			t.Fatal(r)
		}
	}
	for _, addr := range []string{owned + ":4242", owned6Addr.String()} {
		if r := exit.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: addr}); r.Error != "" {
			t.Fatal(r)
		}
	}
	if r := edge.request(t, hostCommand{Operation: "proxy-dns", Address: dns}); r.Error != "" {
		t.Fatal(r)
	}
	if got := hostOutput(t, exit.testHost, "sysctl", "-n", "net.ipv4.ip_forward"); strings.TrimSpace(got) != "1" {
		inHost(t, exit.testHost, "sysctl", "-w", "net.ipv4.ip_forward=1")
	}
	exit.daemonArgs = []string{"--proxy-dns", dns, "--exit-max-mbps", "80"}
	source.start(t, 1)
	exit.start(t, 2)
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady && s.State == "ready" })
	}
	waitMesh(t, source)

	wantCLI(t, exit, ctl.ExitOK, nil, "route", "set", target+"/32", "via", "node-1")
	if got := hostOutput(t, exit.testHost, "ip", "route", "get", target); !strings.Contains(got, "dev tam0 ") {
		t.Fatal(got)
	}
	if got := hostOutput(t, exit.testHost, "ip", "route", "get", target, "mark", fmt.Sprintf("%#x", linuxio.ProxyMark|1)); !strings.Contains(got, "dev wan ") {
		t.Fatal(got)
	}
	if got := hostOutput(t, exit.testHost, "ip", "-6", "route", "get", target6, "mark", fmt.Sprintf("%#x", linuxio.ProxyMark|1)); !strings.Contains(got, "dev wan ") {
		t.Fatal(got)
	}
	ordinary, _ := f.Service.Address(2, true, false)
	service, _ := f.Service.Address(2, true, true)
	ordinaryPort := netip.AddrPortFrom(ordinary, 1080).String()
	if r := exit.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: ordinaryPort}); r.Error != "" {
		t.Fatal(r)
	}
	if r := source.request(t, hostCommand{Operation: "exchange", Network: "tcp", Address: ordinaryPort}); r.Error != "" {
		t.Fatal(r)
	}
	if r := source.request(t, hostCommand{Operation: "dial-tcp", Address: netip.AddrPortFrom(service, 1081).String()}); r.Error == "" {
		t.Fatal("ordinary allow opened a service address on another port")
	}
	check := func(h *cliHost, user, destination string, ok bool, code uint8) {
		t.Helper()
		command := hostCommand{Operation: "dial-socks", Proxy: "127.0.0.1:1080", User: user, Address: destination}
		r := h.request(t, command)
		if r.Connected != ok || r.ProxyCode != code || ok && r.Error != "" {
			t.Fatalf("SOCKS %s via %s: %+v", destination, user, r)
		}
		if ok {
			(tcpFlow{address: netip.MustParseAddrPort(destination)}).echo(t, h, 2*time.Second, true)
		}
	}
	checkHTTP := func(user, destination string, status int) {
		t.Helper()
		r := source.request(t, hostCommand{Operation: "probe-http-connect", Proxy: "127.0.0.1:1080", User: user, Address: destination})
		if r.Error != "" || r.HTTPStatus != status {
			t.Fatalf("HTTP CONNECT %s via %q: %+v", destination, user, r)
		}
	}
	name := "site.example:4242"
	check(source, "", name, false, 2)
	checkHTTP("", name, http.StatusProxyAuthRequired)
	wantCLI(t, source, ctl.ExitDenied, nil, "exit", "use", "no-such-exit")
	wantCLI(t, source, ctl.ExitOK, nil, "exit", "use", "node-1")
	checkHTTP("node-2", name, http.StatusOK)
	wantCLI(t, source, ctl.ExitOK, nil, "exit", "use", f.Source.Nodes[1].Name)
	source.stop()
	source.start(t, 1)
	waitStatus(t, source, func(s *ctl.Status) bool {
		return s.DataReady && s.CurrentExit != nil && s.CurrentExit.NodeID == 2 && s.CurrentExit.State == "allowed"
	})
	waitMesh(t, source)
	checkHTTP("", name, http.StatusOK)
	checkHTTP("", "deep.example:4242", http.StatusOK)
	checkHTTP("", "over-limit.example:4242", http.StatusBadGateway)
	check(source, "", target+":4242", true, 0)
	wantCLI(t, source, ctl.ExitOK, nil, "exit", "use", "node-1")
	checkHTTP("", target+":4242", http.StatusBadGateway)
	(tcpFlow{address: netip.MustParseAddrPort(target + ":4242")}).echo(t, source, time.Second, true)
	wantCLI(t, source, ctl.ExitOK, nil, "exit", "use", "node-2")
	checkHTTP("unknown-exit", name, http.StatusForbidden)
	check(source, "node-2", target+":4242", true, 0)
	check(exit, "node-2", target+":4242", true, 0)
	check(source, "node-2", target6Addr.String(), true, 0)
	check(exit, "node-2", target6Addr.String(), true, 0)
	checkHTTP("", target6Addr.String(), http.StatusOK)
	checkHTTP("", "site6.example:4242", http.StatusOK)
	checkHTTP("", "multi6.example:4242", http.StatusOK)
	checkHTTP("", "dual.example:4242", http.StatusOK)
	checkHTTP("", "fallback.example:4242", http.StatusOK)
	// IPv6 proxy egress must keep working while VPN is enabled on the exit itself.
	wantCLI(t, exit, ctl.ExitOK, nil, "vpn", "on", "--exit", "node-1")
	checkHTTP("", target6Addr.String(), http.StatusOK)
	checkHTTP("", "site6.example:4242", http.StatusOK)
	wantCLI(t, exit, ctl.ExitOK, nil, "vpn", "off")
	// HTTP CONNECT with early data and immediate CloseWrite (FIN) must still succeed.
	inHostNamespace(t, source.testHost, func() error {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:1080", time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		tcpConn := conn.(*net.TCPConn)
		if err := tcpConn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			return err
		}
		const early = "early bytes before close-write"
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", target6Addr.String(), target6Addr.String(), early)
		if _, err := io.WriteString(tcpConn, req); err != nil {
			return err
		}
		if err := tcpConn.CloseWrite(); err != nil {
			return err
		}
		reader := bufio.NewReader(tcpConn)
		resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("HTTP CONNECT with early CloseWrite: status %d", resp.StatusCode)
		}
		got, err := io.ReadAll(reader)
		if err != nil || string(got) != early {
			return fmt.Errorf("HTTP CONNECT with early CloseWrite echo: %q, %v", got, err)
		}
		return nil
	})
	// Resetting a client socket during a stalled CONNECT must cancel the exit's dial promptly.
	blackhole6Addr := netip.AddrPortFrom(netip.MustParseAddr(blackhole6), 4242).String()
	inHostNamespace(t, source.testHost, func() error {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:1080", time.Second)
		if err != nil {
			return err
		}
		tcpConn := conn.(*net.TCPConn)
		defer tcpConn.Close()
		_, err = io.WriteString(tcpConn, "CONNECT "+blackhole6Addr+" HTTP/1.1\r\nHost: "+blackhole6Addr+"\r\n\r\n")
		if err != nil {
			return err
		}
		for until := time.Now().Add(2 * time.Second); ; {
			if got := hostOutput(t, exit.testHost, "ss", "-nt", "state", "syn-sent", "dst", "["+blackhole6+"]", "dport", "=", "4242"); strings.Contains(got, blackhole6Addr) {
				break
			}
			if time.Now().After(until) {
				return errors.New("exit never started stalled IPv6 connect")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := tcpConn.SetLinger(0); err != nil {
			return err
		}
		return tcpConn.Close()
	})
	for until := time.Now().Add(2 * time.Second); ; {
		if got := hostOutput(t, exit.testHost, "ss", "-nt", "state", "syn-sent", "dst", "["+blackhole6+"]", "dport", "=", "4242"); !strings.Contains(got, blackhole6Addr) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("exit kept stalled IPv6 connect open after client disconnected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if r := source.request(t, hostCommand{Operation: "half-close", Address: target + ":4242"}); r.Error != "" {
		t.Fatalf("SOCKS half-close: %+v", r)
	}
	check(source, "node-2", owned+":4242", false, 2)
	check(source, "node-2", owned6Addr.String(), false, 2)
	check(source, "node-2", "127.0.0.1:4242", false, 2)
	check(source, "node-2", "[::1]:4242", false, 2)
	check(source, "node-2", "[2001:db8::1]:4242", false, 2)
	check(source, "node-2", "[fe80::1]:4242", false, 2)
	check(source, "node-2", "[fd42:44::2]:4242", false, 2)
	check(source, "node-2", "blocked.tam:4242", false, 2)
	check(source, "node-2", "blocked.example:4242", false, 2)
	check(source, "unknown-exit", target+":4242", false, 2)
	r := source.request(t, hostCommand{Operation: "dial-socks", Proxy: "127.0.0.1:1080", User: f.Source.Nodes[1].Name, Address: name})
	if !r.Connected || r.Error != "" {
		t.Fatalf("connect using DNS on the exit: %+v", r)
	}
	r = source.request(t, hostCommand{Operation: "dial-socks", Proxy: "127.0.0.1:1080", User: f.Source.Nodes[1].Name, Address: "dual.example:4242"})
	if !r.Connected || r.Error != "" {
		t.Fatalf("connect dual-stack name using DNS on the exit: %+v", r)
	}
	echo := func(ok bool) {
		t.Helper()
		r := source.request(t, hostCommand{Operation: "echo-tcp", Address: name, TimeoutMS: 1500})
		if !r.Connected || (r.Error == "") != ok {
			t.Fatalf("named SOCKS connection: %+v", r)
		}
	}
	echoDual := func(ok bool) {
		t.Helper()
		r := source.request(t, hostCommand{Operation: "echo-tcp", Address: "dual.example:4242", TimeoutMS: 1500})
		if !r.Connected || (r.Error == "") != ok {
			t.Fatalf("dual-stack SOCKS connection: %+v", r)
		}
	}
	echo(true)
	echoDual(true)
	proxyFlows := func(family string, id int, protocol string) string {
		t.Helper()
		mark := fmt.Sprintf("%d/%d", linuxio.ProxyMark|id, netpolicy.ProxyEgressMask|0xff)
		return hostOutput(t, exit.testHost, "conntrack", "-L", "-f", family, "-p", protocol, "--mark", mark)
	}
	if flows := proxyFlows("ipv4", 1, "udp"); !strings.Contains(flows, "dst=198.51.100.2 ") || !strings.Contains(flows, "dport=5300 ") {
		t.Fatalf("DNS flow missing the remote caller's mark: %s", flows)
	}
	for _, id := range []int{1, 2} {
		if flows := proxyFlows("ipv4", id, "tcp"); !strings.Contains(flows, "dst="+target+" ") {
			t.Fatalf("IPv4 TCP flow missing node %d's mark: %s", id, flows)
		}
		if flows := proxyFlows("ipv6", id, "tcp"); !strings.Contains(flows, "dst="+target6+" ") {
			t.Fatalf("IPv6 TCP flow missing node %d's mark: %s", id, flows)
		}
	}

	first, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	parent := first.Revision()
	routed := netip.MustParseAddrPort(target + ":4244")
	if r := edge.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: routed.String()}); r.Error != "" {
		t.Fatal(r)
	}
	if r := edge.request(t, hostCommand{Operation: "listen", Network: "udp", Address: routed.String()}); r.Error != "" {
		t.Fatal(r)
	}
	wantCLI(t, source, ctl.ExitOK, nil, "route", "set", target+"/32", "via", "node-2")
	if r := source.request(t, hostCommand{Operation: "dial-tcp", Address: routed.String()}); r.Error != "" {
		t.Fatal(r)
	}
	routeFlow := tcpFlow{address: routed}
	routeFlow.echo(t, source, time.Second, true)
	for _, tc := range []struct{ signed, effective uint32 }{{1, 1}, {40, 40}, {100, 80}, {0, 80}} {
		f.Source.Nodes[1].ExitMaxMbps = tc.signed
		updated, err := f.Publish(parent.Version+1, []roster.Revision{parent}, limits)
		if err != nil {
			t.Fatal(err)
		}
		document, err := roster.ParseDocument(updated, f.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		parent = document.Revision()
		bundle := makeImport(f.Service.NetPublic, updated)
		importProxyPolicy(t, exit, bundle)
		importProxyPolicy(t, source, bundle)
		got := waitStatus(t, exit, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == parent.Version }).ExitBandwidth
		want := ctl.ExitBandwidth{EffectiveMbps: tc.effective, RosterMbps: tc.signed, LocalMbps: 80}
		if got == nil || *got != want {
			t.Fatalf("exit bandwidth after roster update: got %+v, want %+v", got, want)
		}
		if text := hostOutput(t, exit.testHost, "nft", "list", "limit", "inet", netpolicy.Table, "exit_total_bytes"); !strings.Contains(text, fmt.Sprintf("rate %d bytes/second ", tc.effective*roster.ExitBytesPerMbps)) {
			t.Fatalf("wrong bandwidth installed in the kernel: %s", text)
		}
		echo(true)
		echoDual(true)
		routeFlow.echo(t, source, time.Second, true)
		if tc.effective == 1 {
			inHostNamespace(t, source.testHost, func() error {
				socket, err := net.ListenUDP("udp4", nil)
				if err != nil {
					return err
				}
				defer socket.Close()
				var packet [1200]byte
				for range 256 {
					if _, err := socket.WriteToUDPAddrPort(packet[:], routed); err != nil {
						return err
					}
				}
				return nil
			})
			waitStatus(t, exit, func(s *ctl.Status) bool {
				for _, drop := range s.ExitRejections {
					if drop.NodeID == 1 && drop.Reason == "bandwidth" && drop.Packets > 0 {
						return true
					}
				}
				return false
			})
		}
	}
	f.Source.Rules[0].Rights.Exit = false
	revised, err := f.Publish(parent.Version+1, []roster.Revision{parent}, limits)
	if err != nil {
		t.Fatal(err)
	}
	bundle := makeImport(f.Service.NetPublic, revised)
	pending := make(chan hostReply, 1)
	go func() {
		defer close(pending)
		pending <- source.request(t, hostCommand{Operation: "dial-socks", Proxy: "127.0.0.1:1080", User: "node-2", Address: "hang.example:4242"})
	}()
	for until := time.Now().Add(2 * time.Second); ; {
		if got := hostOutput(t, exit.testHost, "ss", "-un", "dst", "198.51.100.2", "dport", "=", "5300"); strings.Contains(got, dns) {
			break
		}
		if time.Now().After(until) {
			t.Fatal("SOCKS did not begin the external DNS lookup")
		}
		time.Sleep(10 * time.Millisecond)
	}
	importProxyPolicy(t, exit, bundle)
	for _, protocol := range []string{"tcp", "udp"} {
		if flows := proxyFlows("ipv4", 1, protocol); strings.Contains(flows, "mark=") {
			t.Fatalf("gateway retained IPv4 %s accounting for the revoked caller: %s", protocol, flows)
		}
	}
	if flows := proxyFlows("ipv6", 1, "tcp"); strings.Contains(flows, "mark=") {
		t.Fatalf("gateway retained IPv6 tcp accounting for the revoked caller: %s", flows)
	}
	if flows := proxyFlows("ipv4", 2, "tcp"); !strings.Contains(flows, "dst="+target+" ") {
		t.Fatalf("gateway removed IPv4 accounting for its own connection: %s", flows)
	}
	if flows := proxyFlows("ipv6", 2, "tcp"); !strings.Contains(flows, "dst="+target6+" ") {
		t.Fatalf("gateway removed IPv6 accounting for its own connection: %s", flows)
	}
	if got := hostOutput(t, exit.testHost, "ss", "-nt", "state", "established", "dst", target, "dport", "=", "4242"); strings.Count(got, target+":4242") != 1 {
		t.Fatalf("gateway did not close only the withdrawn IPv4 connection: %s", got)
	}
	if got := hostOutput(t, exit.testHost, "ss", "-nt", "state", "established", "dst", "["+target6+"]", "dport", "=", "4242"); strings.Count(got, "["+target6+"]:4242") != 1 {
		t.Fatalf("gateway did not close only the withdrawn IPv6 connection: %s", got)
	}
	if got := hostOutput(t, exit.testHost, "ss", "-un", "dst", "198.51.100.2", "dport", "=", "5300"); strings.Contains(got, dns) {
		t.Fatalf("gateway kept the revoked DNS socket: %s", got)
	}
	importProxyPolicy(t, source, bundle)
	if r, ok := <-pending; !ok || r.Connected {
		t.Fatalf("revoked SOCKS request became active: %+v", r)
	}
	echo(false)
	echoDual(false)
	check(source, "node-2", target+":4242", false, 2)
	check(source, "node-2", target6Addr.String(), false, 2)
	check(source, "", name, false, 2)
	checkHTTP("", name, http.StatusForbidden)
	waitStatus(t, source, func(s *ctl.Status) bool {
		return s.CurrentExit != nil && s.CurrentExit.NodeID == 2 && s.CurrentExit.State == "exit_denied"
	})
	if r := source.request(t, hostCommand{Operation: "dial-tcp", Address: netip.AddrPortFrom(service, 1080).String()}); r.Error == "" {
		t.Fatal("ordinary port rights opened the service after exit was revoked")
	}
	if r := source.request(t, hostCommand{Operation: "exchange", Network: "tcp", Address: ordinaryPort}); r.Error != "" {
		t.Fatal(r)
	}
}

func importProxyPolicy(t *testing.T, h *cliHost, bundle []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		r, err := ctl.Call(ctx, h.socket, ctl.Request{Op: ctl.ImportOp}, io.NopCloser(bytes.NewReader(bundle)))
		if err == nil && r.Error == nil {
			return
		}
		if err != nil || r.Error.Code != "busy" || ctx.Err() != nil {
			t.Fatalf("import at node %s: %+v, %v", h.dir, r.Error, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func probeHTTPConnect(server, user, destination string) (int, error) {
	c, err := net.DialTimeout("tcp", server, time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(c, "CON"); err != nil {
		return 0, err
	}
	request := fmt.Sprintf("NECT %s HTTP/1.1\r\nHost: %s\r\n", destination, destination)
	if user != "" {
		request += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":")) + "\r\n"
	}
	const early = "first tunnel bytes"
	// Send the first tunnel bytes with the end of the headers.
	if _, err := io.WriteString(c, request+"\r\n"+early); err != nil {
		return 0, err
	}
	reader := bufio.NewReader(c)
	response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusProxyAuthRequired && response.Header.Get("Proxy-Authenticate") == "" {
		return response.StatusCode, errors.New("missing proxy authentication challenge")
	}
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil
	}
	got := make([]byte, len(early))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != early {
		return response.StatusCode, fmt.Errorf("echo of early tunnel bytes: %q, %v", got, err)
	}
	return response.StatusCode, nil
}

func testProxyHalfClose(connection *net.TCPConn) error {
	if err := connection.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	data := []byte("continue after write EOF")
	if _, err := connection.Write(data); err != nil {
		return err
	}
	if err := connection.CloseWrite(); err != nil {
		return err
	}
	got, err := io.ReadAll(connection)
	if err == nil && !bytes.Equal(got, data) {
		return fmt.Errorf("echo after half-close: %q", got)
	}
	return err
}

func dialTestSOCKS(server, user, address string) (net.Conn, uint8, error) {
	c, err := net.DialTimeout("tcp", server, time.Second)
	if err != nil {
		return nil, 0, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = c.Close()
		}
	}()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, 0, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || len(host) == 0 || len(host) > 255 {
		return nil, 0, errors.New("bad test target")
	}
	var reply [4]byte
	method := byte(0)
	if user != "" {
		method = 2
	}
	if _, err := c.Write([]byte{5, 1, method}); err != nil {
		return nil, 0, err
	}
	if _, err := io.ReadFull(c, reply[:2]); err != nil || reply[0] != 5 || reply[1] != method {
		return nil, 0, fmt.Errorf("SOCKS method selection: %x, %v", reply[:2], err)
	}
	if method == 2 {
		auth := append([]byte{1, byte(len(user))}, user...)
		if _, err := c.Write(append(auth, 1, 'x')); err != nil {
			return nil, 0, err
		}
		if _, err := io.ReadFull(c, reply[:2]); err != nil || reply[0] != 1 || reply[1] != 0 {
			return nil, 0, fmt.Errorf("SOCKS username selection: %x, %v", reply[:2], err)
		}
	}
	request := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		kind := byte(1)
		if ip.Is6() {
			kind = 4
		}
		request = append(append(request, kind), ip.AsSlice()...)
	} else {
		request = append(append(request, 3, byte(len(host))), host...)
	}
	for _, b := range binary.BigEndian.AppendUint16(request, uint16(n)) {
		if _, err := c.Write([]byte{b}); err != nil {
			return nil, 0, err
		}
	}
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return nil, 0, err
	}
	if reply[0] != 5 || reply[3] != 1 && reply[3] != 4 {
		return nil, 0, fmt.Errorf("bad SOCKS reply: %x", reply)
	}
	size := int64(6)
	if reply[3] == 4 {
		size = 18
	}
	if _, err := io.CopyN(io.Discard, c, size); err != nil {
		return nil, 0, err
	}
	if reply[1] != 0 {
		return nil, reply[1], nil
	}
	ok = true
	_ = c.SetDeadline(time.Time{})
	return c, 0, nil
}

func runTestProxyDNS(socket net.PacketConn) {
	var raw [512]byte
	for {
		n, from, err := socket.ReadFrom(raw[:])
		if err != nil {
			return
		}
		var request dnsmessage.Message
		if request.Unpack(raw[:n]) != nil || len(request.Questions) != 1 {
			continue
		}
		q := request.Questions[0]
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true},
			Questions: request.Questions}
		a := func(name dnsmessage.Name, address [4]byte) dnsmessage.Resource {
			return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.AResource{A: address}}
		}
		aaaa := func(name dnsmessage.Name, address string) dnsmessage.Resource {
			return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(address).As16()}}
		}
		alias := func(from, to dnsmessage.Name) dnsmessage.Resource {
			return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: from, Class: dnsmessage.ClassINET},
				Body: &dnsmessage.CNAMEResource{CNAME: to}}
		}
		switch q.Name.String() {
		case "lan.example.":
			response.Answers = []dnsmessage.Resource{a(q.Name, netip.MustParseAddr(proxyLANIPv4).As4())}
		case "lan6.example.":
			if q.Type == dnsmessage.TypeAAAA {
				response.Answers = []dnsmessage.Resource{aaaa(q.Name, proxyLANIPv6)}
			}
		case "site6.example.":
			if q.Type == dnsmessage.TypeAAAA {
				response.Answers = []dnsmessage.Resource{aaaa(q.Name, "2606:4700:200::3")}
			}
		case "multi6.example.":
			if q.Type == dnsmessage.TypeAAAA {
				response.Answers = []dnsmessage.Resource{aaaa(q.Name, "2606:4700:200::98"), aaaa(q.Name, "2606:4700:200::3")}
			}
		case "dual.example.":
			if q.Type == dnsmessage.TypeAAAA {
				response.Answers = []dnsmessage.Resource{aaaa(q.Name, "2606:4700:200::3")}
			} else {
				response.Answers = []dnsmessage.Resource{a(q.Name, [4]byte{45, 101, 2, 3})}
			}
		case "fallback.example.":
			if q.Type == dnsmessage.TypeAAAA {
				response.Answers = []dnsmessage.Resource{aaaa(q.Name, "2606:4700:200::99")}
			} else {
				response.Answers = []dnsmessage.Resource{a(q.Name, [4]byte{45, 101, 2, 3})}
			}
		case "site.example.":
			response.Answers = []dnsmessage.Resource{alias(q.Name, dnsmessage.MustNewName("origin.example."))}
		case "deep.example.":
			from := q.Name
			for i := 1; i <= 8; i++ {
				to := dnsmessage.MustNewName(fmt.Sprintf("alias-%d.example.", i))
				response.Answers = append(response.Answers, alias(from, to))
				from = to
			}
		case "over-limit.example.":
			response.Answers = []dnsmessage.Resource{alias(q.Name, dnsmessage.MustNewName("deep.example."))}
		case "origin.example.", "alias-8.example.":
			response.Answers = []dnsmessage.Resource{a(q.Name, [4]byte{127, 0, 0, 1}), a(q.Name, [4]byte{45, 101, 2, 3})}
		case "blocked.example.":
			response.Answers = []dnsmessage.Resource{alias(q.Name, dnsmessage.MustNewName("hidden.tam."))}
		case "hang.example.":
			continue
		default:
			response.RCode = dnsmessage.RCodeNameError
		}
		if out, err := response.Pack(); err == nil {
			_, _ = socket.WriteTo(out, from)
		}
	}
}
