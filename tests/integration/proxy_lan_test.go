//go:build linux && integration

package integration

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

const (
	proxyLANIPv4 = "192.168.44.2"
	proxyLANIPv6 = "fd42:44::2"
)

func TestProxyLAN(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{223}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	client, server := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Nodes[1].Functions.Lan = true
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &client}, Destination: roster.Selector{Kind: "node", Node: &server},
		Rights: roster.Rights{Lan: true}}}
	for i := range f.Source.Nodes {
		address := netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen: netip.MustParseAddrPort("0.0.0.0:10000"), Addresses: []netip.AddrPort{address}}}
	}
	limits := roster.DefaultLimits()
	var parents []roster.Revision
	publish := func(version uint64) []byte {
		t.Helper()
		raw, err := f.Publish(version, parents, limits)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		parents = []roster.Revision{doc.Revision()}
		return raw
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, publish(1))
	source, gateway := hosts[0], hosts[1]
	lan := startHost(t, t.TempDir(), 3)
	runIP(t, "link", "add", "lan0", "type", "veth", "peer", "name", "edge0")
	runIP(t, "link", "set", "lan0", "netns", strconv.Itoa(gateway.command.Process.Pid))
	runIP(t, "link", "set", "edge0", "netns", strconv.Itoa(lan.command.Process.Pid))
	inHost(t, gateway.testHost, "ip", "link", "set", "lan0", "up")
	inHost(t, gateway.testHost, "ip", "addr", "add", "192.168.44.1/24", "dev", "lan0")
	inHost(t, gateway.testHost, "ip", "-6", "addr", "add", "fd42:44::1/64", "dev", "lan0", "nodad")
	inHost(t, lan, "ip", "link", "set", "edge0", "up")
	inHost(t, lan, "ip", "link", "set", "lo", "up")
	inHost(t, lan, "ip", "addr", "add", proxyLANIPv4+"/24", "dev", "edge0")
	inHost(t, lan, "ip", "-6", "addr", "add", proxyLANIPv6+"/64", "dev", "edge0", "nodad")
	const public = "45.101.2.3"
	inHost(t, lan, "ip", "addr", "add", public+"/32", "dev", "lo")
	inHost(t, gateway.testHost, "ip", "route", "add", public+"/32", "via", proxyLANIPv4)
	v4 := netip.AddrPortFrom(netip.MustParseAddr(proxyLANIPv4), 4242)
	v6 := netip.AddrPortFrom(netip.MustParseAddr(proxyLANIPv6), 4242)
	internet := netip.AddrPortFrom(netip.MustParseAddr(public), 4242)
	for _, addr := range []netip.AddrPort{v4, v6, internet} {
		if r := lan.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: addr.String()}); r.Error != "" {
			t.Fatal(r)
		}
	}
	dns := proxyLANIPv4 + ":5300"
	if r := lan.request(t, hostCommand{Operation: "proxy-dns", Address: dns}); r.Error != "" {
		t.Fatal(r)
	}
	gateway.daemonArgs = []string{"--proxy-dns", dns}
	source.start(t, 1)
	gateway.start(t, 2)
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady && s.State == "ready" })
	}
	waitMesh(t, source)
	service, _ := f.Service.Address(2, true, true)
	meshProxy := netip.AddrPortFrom(service, roster.ProxyPort).String()
	localProxy := "127.0.0.1:1080"
	checkSOCKS := func(server, user, addr string, expect uint8) {
		t.Helper()
		r := source.request(t, hostCommand{Operation: "dial-socks", Proxy: server, User: user, Address: addr})
		if r.Error != "" || r.Connected != (expect == 0) || r.ProxyCode != expect {
			t.Fatalf("SOCKS %s via %s: %+v", addr, server, r)
		}
	}
	checkHTTP := func(addr string, expect int) {
		t.Helper()
		r := source.request(t, hostCommand{Operation: "probe-http-connect", Proxy: localProxy, User: "node-2", Address: addr})
		if r.Error != "" || r.HTTPStatus != expect {
			t.Fatalf("HTTP CONNECT %s: %+v", addr, r)
		}
	}
	wantCLI(t, source, ctl.ExitDenied, nil, "exit", "use", "node-2")
	inHost(t, source.testHost, "ip", "route", "add", proxyLANIPv4+"/32", "dev", "tam0", "src", "10.77.0.1")
	if r := source.request(t, hostCommand{Operation: "exchange", Network: "tcp", Address: v4.String()}); r.Error == "" {
		t.Fatal("LAN traffic crossed TUN without CONNECT")
	}
	inHost(t, source.testHost, "ip", "route", "del", proxyLANIPv4+"/32", "dev", "tam0")
	checkSOCKS(localProxy, "node-2", v4.String(), 0)
	checkSOCKS(meshProxy, "", v6.String(), 0)
	checkHTTP("lan.example:4242", http.StatusOK)
	checkHTTP("lan6.example:4242", http.StatusOK)
	for _, blocked := range []string{internet.String(), "[::ffff:" + public + "]:4242", "[2606:4700:4700::1111]:4242", "192.168.44.1:4242", "[fd42:44::1]:4242",
		"10.77.0.2:4242", netip.AddrPortFrom(service, 4242).String(), "[fe80::1]:4242", "[2001:db8::1]:4242"} {
		checkSOCKS(meshProxy, "", blocked, 2)
	}
	v4Flow := tcpFlow{address: v4}
	v6Flow := tcpFlow{address: v6}
	v4Flow.echo(t, source, time.Second, true)
	v6Flow.echo(t, source, time.Second, true)

	apply := func(version uint64) {
		t.Helper()
		bundle := makeImport(f.Service.NetPublic, publish(version))
		importProxyPolicy(t, gateway, bundle)
		importProxyPolicy(t, source, bundle)
	}
	f.Source.Nodes[1].Functions.Exit = true
	f.Source.Rules[0].Rights.Exit = true
	apply(2)
	wantCLI(t, source, ctl.ExitUsage, nil, "route", "set", proxyLANIPv4+"/32", "via", "node-2")
	checkSOCKS(localProxy, "node-2", internet.String(), 0)
	const namedPublic = "site.example:4242"
	checkSOCKS(localProxy, "node-2", namedPublic, 0)
	publicFlow := tcpFlow{address: internet}
	publicFlow.echo(t, source, time.Second, true)
	v4Flow.echo(t, source, time.Second, true)
	v6Flow.echo(t, source, time.Second, true)
	f.Source.Rules[0].Rights.Lan = false
	apply(3)
	v4Flow.echo(t, source, time.Second, false)
	v6Flow.echo(t, source, time.Second, false)
	publicFlow.echo(t, source, time.Second, true)
	checkSOCKS(meshProxy, "", v4.String(), 2)
	if r := source.request(t, hostCommand{Operation: "echo-tcp", Address: namedPublic, TimeoutMS: 1000}); !r.Connected || r.Error == "" {
		t.Fatalf("named connection retained its old grants: %+v", r)
	}
	checkHTTP(namedPublic, http.StatusOK)
}
