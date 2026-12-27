//go:build linux && integration

package integration

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestContainerBridge(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{203}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Name, f.Source.Nodes[1].Name = "vps", "home"
	f.Source.Nodes[0].Functions.Exit = true
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	vpsRef, homeRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	vpsSelector := roster.Selector{Kind: "node", Node: &vpsRef}
	homeSelector := roster.Selector{Kind: "node", Node: &homeRef}
	const published, retained, denied, server = 4441, 4442, 4443, 4242
	f.Source.Rules = []roster.Rule{
		{Source: vpsSelector, Destination: homeSelector, Rights: roster.Rights{TCP: []roster.Interval{{published, retained}}}},
		{Source: homeSelector, Destination: vpsSelector, Rights: roster.Rights{
			TCP: []roster.Interval{{server, server}}, UDP: []roster.Interval{{server, server}}, Echo: true, Exit: true}},
	}
	first, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, first)
	vps, home := hosts[0], hosts[1]
	container := &cliHost{testHost: startHost(t, t.TempDir(), 3)}
	outside := startHost(t, t.TempDir(), 4)
	prepareForwarding := func(h *testHost, key string) error {
		t.Helper()
		if strings.TrimSpace(hostOutput(t, h, "sysctl", "-n", key)) == "1" {
			return nil
		}
		cmd := exec.Command("nsenter", "-t", strconv.Itoa(h.command.Process.Pid), "-n", "sysctl", "-w", key+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	for _, h := range hosts {
		if err := prepareForwarding(h.testHost, "net.ipv4.ip_forward"); err != nil {
			t.Fatal(err)
		}
	}
	ipv6Forwarding := prepareForwarding(home.testHost, "net.ipv6.conf.all.forwarding")
	ipv6 := ipv6Forwarding == nil
	inHostNamespace(t, vps.testHost, func() error {
		_, release := startDNSUpstream(t, "192.0.2.1:5300")
		close(release)
		return nil
	})
	home.daemonArgs = []string{"--proxy-dns", "192.0.2.1:5300", "--bridge", "br-test=172.30.10.0/24", "--bridge", "overlap=" + f.Service.IPv4.String()}
	if ipv6 {
		home.daemonArgs = append(home.daemonArgs, "--bridge", "br-test=fd11:30:10::/64")
	}
	for i, h := range hosts {
		h.start(t, i+1)
	}
	ready := func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 1 }
	for _, h := range hosts {
		waitStatus(t, h, ready)
	}
	issue := func(s *ctl.Status, code, message string) bool {
		return slices.ContainsFunc(s.Issues, func(i ctl.Issue) bool { return i.Code == code && strings.Contains(i.Message, message) })
	}
	waitStatus(t, home, func(s *ctl.Status) bool {
		return ready(s) && issue(s, "bridge_unavailable", "bridge is missing") && issue(s, "bridge_unavailable", "overlaps")
	})
	vps4, _ := f.Service.Address(1, false, false)
	// Seed a conflicting NAT binding before the bridge exists, and an
	// unrelated flow that must survive the activation.
	for i, destination := range []string{vps4.String(), "45.120.1.3"} {
		port := strconv.Itoa(34000 + i)
		inHost(t, home.testHost, "conntrack", "-I", "-p", "udp", "-s", "172.30.10.2", "-d", destination,
			"--sport", port, "--dport", "4242", "--reply-src", destination, "--reply-dst", "192.0.2.2",
			"--reply-port-src", "4242", "--reply-port-dst", port, "--timeout", "120")
	}
	attach := func(a *testHost, local string, b *testHost, remote string) {
		t.Helper()
		runIP(t, "link", "add", local, "type", "veth", "peer", "name", remote)
		for i, h := range []*testHost{a, b} {
			name := []string{local, remote}[i]
			runIP(t, "link", "set", name, "netns", strconv.Itoa(h.command.Process.Pid))
			inHost(t, h, "ip", "link", "set", name, "up")
		}
	}
	attach(home.testHost, "container-port", container.testHost, "eth0")
	inHost(t, home.testHost, "ip", "link", "add", "br-test", "type", "bridge")
	inHost(t, home.testHost, "ip", "link", "set", "container-port", "master", "br-test")
	inHost(t, home.testHost, "ip", "link", "set", "br-test", "up")
	inHost(t, container.testHost, "ip", "link", "set", "lo", "up")
	inHost(t, home.testHost, "ip", "addr", "add", "172.30.10.1/24", "dev", "br-test")
	inHost(t, container.testHost, "ip", "addr", "add", "172.30.10.2/24", "dev", "eth0")
	inHost(t, container.testHost, "ip", "route", "add", "default", "via", "172.30.10.1")
	t.Run("IPv6Forwarding", func(t *testing.T) {
		if !ipv6 {
			t.Skipf("IPv6 forwarding cannot be enabled on the bridge host: %v", ipv6Forwarding)
		}
		inHost(t, home.testHost, "ip", "-6", "addr", "add", "fd11:30:10::1/64", "dev", "br-test", "nodad")
		inHost(t, container.testHost, "ip", "-6", "addr", "add", "fd11:30:10::2/64", "dev", "eth0", "nodad")
		inHost(t, container.testHost, "ip", "-6", "route", "add", "default", "via", "fd11:30:10::1")
	})
	waitStatus(t, home, func(s *ctl.Status) bool {
		return ready(s) && !issue(s, "bridge_unavailable", "br-test")
	})
	wantCLI(t, home, ctl.ExitOK, nil, "ping", "vps", "--count", "1", "--timeout", "5s")
	for i, destination := range []string{vps4.String(), "45.120.1.3"} {
		flows := hostOutput(t, home.testHost, "conntrack", "-L", "-p", "udp", "-d", destination, "--sport", strconv.Itoa(34000+i))
		if strings.Contains(flows, "src=172.30.10.2") != (i == 1) {
			t.Fatalf("unexpected NAT cleanup for %s: %s", destination, flows)
		}
	}
	inHost(t, home.testHost, "nft", "add", "table", "inet", "runtime")
	inHost(t, home.testHost, "nft", "add", "chain", "inet", "runtime", "nat_in", "{ type nat hook prerouting priority -100; }")
	inHost(t, home.testHost, "nft", "add", "chain", "inet", "runtime", "nat_out", "{ type nat hook postrouting priority 100; }")
	inHost(t, home.testHost, "nft", "add", "chain", "inet", "runtime", "mss_check", "{ type filter hook forward priority 1; }")
	inHost(t, home.testHost, "nft", "add", "rule", "inet", "runtime", "nat_out", "ip saddr 172.30.10.0/24 oifname != br-test snat ip to 192.0.2.2")
	listen := func(h *testHost, protocol string, address netip.AddrPort) {
		t.Helper()
		if r := h.request(t, hostCommand{Operation: "listen", Network: protocol, Address: address.String()}); r.Error != "" {
			t.Fatal(r)
		}
	}
	exchange := func(h *testHost, protocol string, address netip.AddrPort, wantOK bool) {
		t.Helper()
		if r := h.request(t, hostCommand{Operation: "exchange", Network: protocol, Address: address.String()}); (r.Error == "") != wantOK {
			t.Fatalf("%s to %s: want success=%t, got %+v", protocol, address, wantOK, r)
		}
	}
	var publications [2]tcpFlow
	for _, v6 := range []bool{false, true} {
		if v6 && !ipv6 {
			continue
		}
		containerIP, family, match, mss := "172.30.10.2", "ipv4", "ip", 1240
		if v6 {
			containerIP, family, match, mss = "fd11:30:10::2", "ipv6", "ip6", 1220
		}
		for _, field := range []string{"iifname", "oifname"} {
			inHost(t, home.testHost, "nft", "add", "rule", "inet", "runtime", "mss_check",
				fmt.Sprintf("%s tam0 meta nfproto %s tcp flags & syn == syn tcp option maxseg size > %d counter", field, family, mss))
			inHost(t, home.testHost, "nft", "add", "rule", "inet", "runtime", "mss_check",
				fmt.Sprintf("%s tam0 meta nfproto %s tcp flags & syn == syn tcp option maxseg size %d counter", field, family, mss))
		}
		vpsIP, _ := f.Service.Address(1, v6, false)
		homeIP, _ := f.Service.Address(2, v6, false)
		for _, protocol := range []string{"tcp", "udp"} {
			address := netip.AddrPortFrom(vpsIP, server)
			listen(vps.testHost, protocol, address)
			exchange(container.testHost, protocol, address, true)
			conn := dialCatalog(t, container, protocol, homeIP)
			if result := catalogQuery(t, conn, "vps.tam.", dnsmessage.TypeA); len(result.Answers) != 1 {
				t.Fatal("container catalog lookup failed", result)
			}
			q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
			if result := exchangeTestDNS(t, conn, dnsmessage.Message{Header: dnsmessage.Header{ID: 123, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}); len(result.Answers) != 1 {
				t.Fatal("container external DNS lookup failed", result)
			}
		}
		for j, port := range []uint16{published, retained, denied} {
			backend := netip.AddrPortFrom(netip.MustParseAddr(containerIP), uint16(8080+j))
			listen(container.testHost, "tcp", backend)
			inHost(t, home.testHost, "nft", "add", "rule", "inet", "runtime", "nat_in",
				fmt.Sprintf("%s daddr %s tcp dport %d dnat %s to %s", match, homeIP, port, match, backend))
			address := netip.AddrPortFrom(homeIP, port)
			exchange(vps.testHost, "tcp", address, port != denied)
			exchange(vps.testHost, "tcp", backend, false)
			if !v6 && j < len(publications) {
				flow := tcpFlow{address: address}
				if r := vps.request(t, hostCommand{Operation: "dial-tcp", Address: address.String()}); r.Error != "" {
					t.Fatal(r)
				}
				flow.echo(t, vps, exchangeTimeout, true)
				publications[j] = flow
			}
		}
	}
	counters := hostOutput(t, home.testHost, "nft", "list", "chain", "inet", "runtime", "mss_check")
	for line := range strings.SplitSeq(counters, "\n") {
		if !strings.Contains(line, "counter packets ") {
			continue
		}
		aboveLimit := strings.Contains(line, "maxseg size >")
		seen := !strings.Contains(line, "counter packets 0 bytes 0")
		if aboveLimit == seen {
			t.Fatalf("expected forwarded SYN options to be clamped in both directions: %s", counters)
		}
	}
	attach(home.testHost, "outside", outside, "wan2")
	inHost(t, home.testHost, "ip", "addr", "add", "198.51.100.5/30", "dev", "outside")
	inHost(t, outside, "ip", "addr", "add", "198.51.100.6/30", "dev", "wan2")
	home4, _ := f.Service.Address(2, false, false)
	inHost(t, outside, "ip", "route", "add", home4.String()+"/32", "via", "198.51.100.5")
	inHost(t, home.testHost, "nft", "add", "rule", "inet", "runtime", "nat_in",
		"ip daddr 198.51.100.5 tcp dport 4441 dnat ip to 172.30.10.2:8080")
	exchange(outside, "tcp", netip.AddrPortFrom(home4, published), false)
	exchange(outside, "tcp", netip.MustParseAddrPort("198.51.100.5:4441"), true)
	// A priority-80 rule can steal the translation. Its packet must get
	// dropped in this namespace, with a diagnostic instead of a silent timeout.
	inHost(t, home.testHost, "nft", "add", "chain", "inet", "runtime", "early", "{ type nat hook postrouting priority 80; }")
	inHost(t, home.testHost, "nft", "add", "rule", "inet", "runtime", "early", "ip saddr 172.30.10.0/24 oifname tam0 snat ip to 192.0.2.2")
	target := netip.AddrPortFrom(vps4, server)
	exchange(container.testHost, "tcp", target, false)
	waitStatus(t, home, func(s *ctl.Status) bool { return ready(s) && issue(s, "bridge_nat_conflict", "unexpected source") })
	inHost(t, home.testHost, "nft", "delete", "chain", "inet", "runtime", "early")
	exchange(container.testHost, "tcp", target, true)

	attach(vps.testHost, "internet", outside, "wan")
	inHost(t, vps.testHost, "ip", "addr", "add", "198.51.100.1/30", "dev", "internet")
	inHost(t, outside, "ip", "addr", "add", "198.51.100.2/30", "dev", "wan")
	inHost(t, outside, "ip", "addr", "add", "45.120.1.2/32", "dev", "lo")
	inHost(t, outside, "ip", "link", "set", "lo", "up")
	inHost(t, vps.testHost, "ip", "route", "add", "45.120.1.2/32", "via", "198.51.100.2")
	public := netip.MustParseAddrPort("45.120.1.2:4242")
	listen(outside, "tcp", public)
	wantCLI(t, home, ctl.ExitOK, nil, "route", "set", "45.120.1.2/32", "via", "vps")
	exchange(container.testHost, "tcp", public, true)
	for _, h := range hosts {
		inHost(t, h.testHost, "nft", "add", "table", "ip", "no_pmtud")
		for _, chain := range []string{"forward", "output"} {
			inHost(t, h.testHost, "nft", "add", "chain", "ip", "no_pmtud", chain, "{ type filter hook "+chain+" priority -5; }")
			inHost(t, h.testHost, "nft", "add", "rule", "ip", "no_pmtud", chain, "icmp type destination-unreachable icmp code frag-needed drop")
		}
	}
	inHostNamespace(t, container.testHost, func() error {
		conn, err := net.DialTimeout("tcp", public.String(), time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		payload := bytes.Repeat([]byte("mesh"), 32<<10)
		if _, err := conn.Write(payload); err != nil {
			return err
		}
		response := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, response); err != nil {
			return err
		}
		if !bytes.Equal(payload, response) {
			return fmt.Errorf("payload changed across the container exit")
		}
		return nil
	})

	firstDocument, err := roster.ParseDocument(first, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Rules[0].Rights.TCP = []roster.Interval{{retained, retained}}
	second, err := f.Publish(2, []roster.Revision{firstDocument.Revision()}, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		importProxyPolicy(t, h, makeImport(f.Service.NetPublic, second))
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 2 })
	}
	publications[0].echo(t, vps, exchangeTimeout, false)
	publications[1].echo(t, vps, exchangeTimeout, true)
	home.stop()
	home.start(t, 2)
	waitStatus(t, home, func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == 2 })
	wantCLI(t, home, ctl.ExitOK, nil, "ping", "vps", "--count", "1", "--timeout", "5s")
	exchange(container.testHost, "tcp", public, true)
	wantCLI(t, home, ctl.ExitOK, nil, "route", "set", "172.0.0.0/11", "via", "vps")
	waitStatus(t, home, func(s *ctl.Status) bool {
		return s.DataReady && issue(s, "bridge_unavailable", "br-test (172.30.10.0/24): subnet overlaps")
	})
	exchange(container.testHost, "tcp", public, false)
	wantCLI(t, home, ctl.ExitOK, nil, "route", "rm", "172.0.0.0/11")
	waitStatus(t, home, func(s *ctl.Status) bool { return s.DataReady && !issue(s, "bridge_unavailable", "br-test") })
	exchange(container.testHost, "tcp", public, true)
}
