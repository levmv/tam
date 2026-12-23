//go:build linux && integration

package integration

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/ctl"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestExitDNS(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{181}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	clientRef, exitRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Nodes[1].Functions.Exit = true
	f.Source.DNSAliases = []roster.DNSAlias{{Name: "app.example", Node: exitRef}}
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &clientRef},
		Destination: roster.Selector{Kind: "node", Node: &exitRef}, Rights: roster.Rights{Exit: true, TCP: []roster.Interval{{443, 443}}}}}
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
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	client, exit := hosts[0], hosts[1]
	runIP(t, "link", "add", "dnsedge", "type", "veth", "peer", "name", "wan")
	runIP(t, "link", "set", "wan", "netns", strconv.Itoa(exit.command.Process.Pid))
	runIP(t, "addr", "add", "198.51.100.2/30", "dev", "dnsedge")
	runIP(t, "link", "set", "dnsedge", "up")
	inHost(t, exit.testHost, "ip", "addr", "add", "198.51.100.1/30", "dev", "wan")
	inHost(t, exit.testHost, "ip", "link", "set", "wan", "up")
	if forwarding := hostOutput(t, exit.testHost, "sysctl", "-n", "net.ipv4.ip_forward"); strings.TrimSpace(forwarding) != "1" {
		inHost(t, exit.testHost, "sysctl", "-w", "net.ipv4.ip_forward=1")
	}
	const upstream = "198.51.100.2:5300"
	seen, release := startDNSUpstream(t, upstream)
	client.daemonArgs = []string{"--no-system-dns"}
	exit.daemonArgs = []string{"--proxy-dns", upstream}
	var foreign *net.UDPConn
	inHostNamespace(t, exit.testHost, func() error {
		var err error
		foreign, err = net.ListenUDP("udp4", &net.UDPAddr{Port: 53})
		return err
	})
	defer foreign.Close()
	client.start(t, 1)
	exit.start(t, 2)
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady })
	}
	waitStatus(t, client, func(s *ctl.Status) bool { return s.DataReady && s.SystemDNS == "disabled" })
	waitMesh(t, client)
	exit4, _ := f.Service.Address(2, false, false)
	exit6, _ := f.Service.Address(2, true, false)
	udp := dialCatalog(t, client, "udp", exit4)
	query := func(name string, typ dnsmessage.Type, flags bool) dnsmessage.Message {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 201, RecursionDesired: true, CheckingDisabled: flags},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}}}
		if flags {
			var h dnsmessage.ResourceHeader
			_ = h.SetEDNS0(1232, 0, true)
			q.Additionals = []dnsmessage.Resource{{Header: h, Body: &dnsmessage.OPTResource{}}}
		}
		return q
	}
	blockedQuery := query("ordinary.example.", dnsmessage.TypeA, false)
	blocked, err := blockedQuery.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(blocked); err != nil {
		t.Fatal(err)
	}
	if err := foreign.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var buf [512]byte
	if _, _, err := foreign.ReadFromUDP(buf[:]); err == nil {
		t.Fatal("exit right exposed another DNS listener on port 53")
	}
	_ = foreign.Close()
	waitStatus(t, exit, func(s *ctl.Status) bool {
		return s.DataReady && !slices.ContainsFunc(s.Issues, func(issue ctl.Issue) bool { return issue.Component == "dns" })
	})
	udp = dialCatalog(t, client, "udp", exit4)
	tcp := dialCatalog(t, client, "tcp", exit6)

	client4, _ := f.Service.Address(1, false, false)
	local := dialCatalog(t, client, "udp", client4)
	checkAlias := func() {
		t.Helper()
		got := catalogQuery(t, local, "app.example.", dnsmessage.TypeA)
		if got.RCode != dnsmessage.RCodeSuccess || !got.Authoritative || len(got.Answers) != 1 ||
			got.Answers[0].Body.(*dnsmessage.AResource).A != exit4.As4() {
			t.Fatalf("the client did not resolve the mesh alias locally: %+v", got)
		}
	}
	checkAlias()
	wantCLI(t, client, ctl.ExitOK, nil, "exit", "use", "2")
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "on")
	checkAlias()
	if got := exchangeTestDNS(t, local, query("_acme-challenge.app.example.", dnsmessage.TypeTXT, false)); got.RCode != dnsmessage.RCodeSuccess ||
		got.Authoritative || len(got.Answers) != 1 || got.Answers[0].Header.Type != dnsmessage.TypeTXT {
		t.Fatalf("the VPN stopped forwarding the DNS challenge: %+v", got)
	}
	wantCLI(t, client, ctl.ExitOK, nil, "vpn", "off")
	checkAlias()
	if got := exchangeTestDNS(t, udp, query("app.example.", dnsmessage.TypeA, false)); got.RCode != dnsmessage.RCodeSuccess ||
		got.Authoritative || len(got.Answers) != 1 || got.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{198, 51, 100, 19} {
		t.Fatalf("the exit disclosed its own alias: %+v", got)
	}
	for _, tc := range []struct {
		conn net.Conn
		typ  dnsmessage.Type
	}{{udp, dnsmessage.TypeA}, {tcp, dnsmessage.TypeAAAA}} {
		got := exchangeTestDNS(t, tc.conn, query("ordinary.example.", tc.typ, true))
		if got.RCode != dnsmessage.RCodeSuccess || !got.RecursionAvailable || !got.CheckingDisabled ||
			len(got.Answers) != 2 || got.Answers[0].Header.Type != tc.typ || got.Answers[1].Header.Type != 46 {
			t.Fatalf("DNS records or flags were lost: %+v", got)
		}
		if sig := got.Answers[1].Body.(*dnsmessage.UnknownResource); !bytes.Equal(sig.Data, []byte{0, byte(tc.typ), 8, 2}) {
			t.Fatalf("opaque DNSSEC record changed: %x", sig.Data)
		}
	}
	if got := exchangeTestDNS(t, udp, query("truncated.example.", dnsmessage.TypeA, false)); got.Truncated || len(got.Answers) != 1 {
		t.Fatalf("upstream TCP retry failed: %+v", got)
	}
	if got := exchangeTestDNS(t, udp, query("alias.example.", dnsmessage.TypeA, true)); got.RCode != dnsmessage.RCodeSuccess ||
		len(got.Answers) != 2 || got.Answers[0].Header.Type != dnsmessage.TypeCNAME ||
		got.Answers[1].Header.Type != 46 || len(got.Additionals) != 0 {
		t.Fatalf("external alias exposed records in .tam: %+v", got)
	}
	if got := exchangeTestDNS(t, udp, query("large.example.", dnsmessage.TypeTXT, false)); !got.Truncated || len(got.Answers) != 0 {
		t.Fatalf("oversized UDP answer was not truncated: %+v", got)
	}
	if got := exchangeTestDNS(t, tcp, query("large.example.", dnsmessage.TypeTXT, false)); got.Truncated || len(got.Answers) != 1 {
		t.Fatalf("TCP did not return the full answer: %+v", got)
	}
	if got := exchangeTestDNS(t, udp, query("loop.example.", dnsmessage.TypeA, false)); got.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("CNAME loop was accepted: %+v", got)
	}
	if got := exchangeTestDNS(t, udp, query("missing.example.", dnsmessage.TypeA, false)); got.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("upstream NXDOMAIN was lost: %+v", got)
	}
	if got := catalogQuery(t, udp, "host-002.tam.", dnsmessage.TypeA); got.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("exit disclosed its catalog: %+v", got)
	}
	mark := fmt.Sprintf("%d/%d", linuxio.ProxyMark|1, netpolicy.ProxyEgressMask|0xff)
	if flows := hostOutput(t, exit.testHost, "conntrack", "-L", "-f", "ipv4", "--mark", mark); !strings.Contains(flows, "dport=5300 ") {
		t.Fatalf("upstream queries missed the shared exit budget: %s", flows)
	}
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	portGrant := roster.Rights{TCP: []roster.Interval{{53, 53}}, UDP: []roster.Interval{{53, 53}}}
	f.Source.Rules[0].Rights.TCP, f.Source.Rules[0].Rights.UDP = portGrant.TCP, portGrant.UDP
	withPorts, err := f.Publish(2, []roster.Revision{doc.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	bundle := makeImport(f.Service.NetPublic, withPorts)
	importProxyPolicy(t, exit, bundle)
	importProxyPolicy(t, client, bundle)
	alsoAllowed := dialCatalog(t, client, "tcp", exit6)
	if got := exchangeTestDNS(t, alsoAllowed, query("ordinary.example.", dnsmessage.TypeA, false)); got.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("recursion with a separate port grant failed: %+v", got)
	}
	slowQuery := query("slow.example.", dnsmessage.TypeA, false)
	slow, err := slowQuery.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(slow); err != nil {
		t.Fatal(err)
	}
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("slow query never reached upstream")
	}
	slowQuery.ID++
	repeated, err := slowQuery.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := udp.Write(repeated); err != nil {
		t.Fatal(err)
	}
	select {
	case <-seen:
		t.Fatal("duplicate query was forwarded while the first request was open")
	case <-time.After(100 * time.Millisecond):
	}
	doc, err = roster.ParseDocument(withPorts, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Rules[0].Rights = portGrant
	revised, err := f.Publish(3, []roster.Revision{doc.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	bundle = makeImport(f.Service.NetPublic, revised)
	importProxyPolicy(t, exit, bundle)
	close(release)
	if err := udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := udp.Read(buf[:]); err == nil {
		t.Fatalf("revoked caller received a late answer: %x", buf[:n])
	}
	importProxyPolicy(t, client, bundle)
	if got := catalogQuery(t, alsoAllowed, "ordinary.example.", dnsmessage.TypeA); got.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("the existing port grant allowed recursion after revocation: %+v", got)
	}
	for _, network := range []string{"udp", "tcp"} {
		if got := catalogQuery(t, dialCatalog(t, client, network, exit4), "ordinary.example.", dnsmessage.TypeA); got.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("ordinary %s port grant opened DNS recursion: %+v", network, got)
		}
	}
}

func startDNSUpstream(t *testing.T, address string) (<-chan struct{}, chan struct{}) {
	t.Helper()
	return startDNSUpstreamFor(t, address, [4]byte{198, 51, 100, 19})
}

func startDNSUpstreamFor(t *testing.T, address string, ipv4 [4]byte) (<-chan struct{}, chan struct{}) {
	t.Helper()
	return startDNSUpstreamObserved(t, address, ipv4, nil)
}

func startDNSUpstreamObserved(t *testing.T, address string, ipv4 [4]byte, onQuery func(string)) (<-chan struct{}, chan struct{}) {
	t.Helper()
	udp, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udp.Close() })
	tcp, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tcp.Close() })
	seen, release := make(chan struct{}, 1), make(chan struct{})
	answer := func(raw []byte, stream bool) []byte {
		var in dnsmessage.Message
		if in.Unpack(raw) != nil || len(in.Questions) != 1 {
			return nil
		}
		q := in.Questions[0]
		if onQuery != nil {
			onQuery(strings.ToLower(q.Name.String()))
		}
		out := dnsmessage.Message{Header: dnsmessage.Header{ID: in.ID, Response: true, AuthenticData: true,
			RecursionDesired: in.RecursionDesired, RecursionAvailable: true, CheckingDisabled: in.CheckingDisabled}, Questions: in.Questions}
		resource := func(name dnsmessage.Name, body dnsmessage.ResourceBody) dnsmessage.Resource {
			return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 30}, Body: body}
		}
		a := &dnsmessage.AResource{A: ipv4}
		switch q.Name.String() {
		case "missing.example.":
			out.RCode = dnsmessage.RCodeNameError
		case "alias.example.":
			hidden := dnsmessage.MustNewName("hidden.tam.")
			out.Answers = []dnsmessage.Resource{resource(q.Name, &dnsmessage.CNAMEResource{CNAME: hidden}), resource(hidden, a)}
			var signature [20]byte
			binary.BigEndian.PutUint16(signature[:2], uint16(dnsmessage.TypeCNAME))
			signature[19] = 1
			out.Answers = append(out.Answers, resource(q.Name, &dnsmessage.UnknownResource{Type: 46, Data: signature[:]}))
			out.Additionals = []dnsmessage.Resource{resource(hidden, a)}
		case "local-alias.example.":
			middle := dnsmessage.MustNewName("middle.example.")
			visible := dnsmessage.MustNewName("home.tam.")
			out.Answers = []dnsmessage.Resource{resource(q.Name, &dnsmessage.CNAMEResource{CNAME: visible}), resource(visible, a)}
			out.Additionals = []dnsmessage.Resource{resource(middle, a), resource(visible, a)}
		case "_acme-challenge.app.example.":
			out.Answers = []dnsmessage.Resource{resource(q.Name, &dnsmessage.TXTResource{TXT: []string{"challenge-value"}})}
		case "large.example.":
			part := strings.Repeat("x", 200)
			out.Answers = []dnsmessage.Resource{resource(q.Name, &dnsmessage.TXTResource{TXT: []string{part, part, part}})}
		case "loop.example.":
			next := dnsmessage.MustNewName("cycle.example.")
			out.Answers = []dnsmessage.Resource{resource(q.Name, &dnsmessage.CNAMEResource{CNAME: next}),
				resource(next, &dnsmessage.CNAMEResource{CNAME: q.Name})}
		case "truncated.example.":
			out.Truncated = !stream
			if stream {
				out.Answers = []dnsmessage.Resource{resource(q.Name, a)}
			}
		default:
			var body dnsmessage.ResourceBody = a
			if q.Type == dnsmessage.TypeAAAA {
				body = &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::19").As16()}
			}
			out.Answers = []dnsmessage.Resource{resource(q.Name, body)}
			if len(in.Additionals) == 1 && in.Additionals[0].Header.DNSSECAllowed() {
				out.Answers = append(out.Answers, resource(q.Name, &dnsmessage.UnknownResource{Type: 46, Data: []byte{0, byte(q.Type), 8, 2}}))
			}
		}
		raw, _ = out.Pack()
		return raw
	}
	go func() {
		var buf [4096]byte
		for {
			n, from, err := udp.ReadFrom(buf[:])
			if err != nil {
				return
			}
			out := answer(buf[:n], false)
			if bytes.Contains(buf[:n], []byte("slow")) {
				go func() {
					select {
					case seen <- struct{}{}:
					case <-t.Context().Done():
						return
					}
					select {
					case <-release:
						_, _ = udp.WriteTo(out, from)
					case <-t.Context().Done():
					}
				}()
				continue
			}
			_, _ = udp.WriteTo(out, from)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(time.Second))
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				raw := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, raw); err != nil {
					return
				}
				out := answer(raw, true)
				_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
			}()
		}
	}()
	return seen, release
}
