//go:build linux && integration

package integration

import (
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
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestMeshDNSCatalog(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{183}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Name, f.Source.Nodes[1].Name, f.Source.Nodes[2].Name = "laptop", "home", "hidden"
	for i := range 2 {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	laptopRef, homeRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.DNSAliases = []roster.DNSAlias{{Name: "app.example", Node: homeRef}}
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &laptopRef},
		Destination: roster.Selector{Kind: "node", Node: &homeRef},
		Rights:      roster.Rights{TCP: []roster.Interval{{53, 53}}, UDP: []roster.Interval{{53, 53}}}}}
	limits := roster.DefaultLimits()
	var parent roster.Revision
	publish := func() []byte {
		t.Helper()
		var parents []roster.Revision
		if parent.Version != 0 {
			parents = []roster.Revision{parent}
		}
		raw, err := f.Publish(parent.Version+1, parents, limits)
		if err != nil {
			t.Fatal(err)
		}
		document, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		parent = document.Revision()
		return raw
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, publish())
	runIP(t, "link", "add", "dnsedge", "type", "veth", "peer", "name", "wan")
	runIP(t, "link", "set", "wan", "netns", strconv.Itoa(hosts[0].command.Process.Pid))
	runIP(t, "addr", "add", "198.51.100.2/30", "dev", "dnsedge")
	runIP(t, "link", "set", "dnsedge", "up")
	inHost(t, hosts[0].testHost, "ip", "addr", "add", "198.51.100.1/30", "dev", "wan")
	inHost(t, hosts[0].testHost, "ip", "link", "set", "wan", "up")
	const upstream = "198.51.100.2:5300"
	startDNSUpstream(t, upstream)
	hosts[0].daemonArgs = []string{"--proxy-dns", upstream}
	var blocker *net.UDPConn
	inHostNamespace(t, hosts[0].testHost, func() error {
		var err error
		blocker, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: 53})
		return err
	})
	defer blocker.Close()
	for i, h := range hosts {
		h.start(t, i+1)
	}
	ready := func(h *cliHost) {
		waitStatus(t, h, func(s *ctl.Status) bool {
			return s.DataReady && s.Accepted.Version == parent.Version
		})
	}
	for _, h := range hosts {
		ready(h)
	}
	waitMesh(t, hosts[0])
	laptop4, _ := f.Service.Address(1, false, false)
	laptop6, _ := f.Service.Address(1, true, false)
	home4, _ := f.Service.Address(2, false, false)
	home6, _ := f.Service.Address(2, true, false)

	udp := dialCatalog(t, hosts[0], "udp", laptop4)
	dnsIssue := func(issue ctl.Issue) bool { return issue.Component == "dns" && issue.Code == "address_in_use" }
	waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.DataReady && slices.ContainsFunc(s.Issues, dnsIssue) })
	checkAddress := func(conn net.Conn, name string, addr netip.Addr) {
		t.Helper()
		typ := dnsmessage.TypeA
		if addr.Is6() {
			typ = dnsmessage.TypeAAAA
		}
		response := catalogQuery(t, conn, name, typ)
		if response.RCode != dnsmessage.RCodeSuccess || !response.Authoritative || len(response.Answers) != 1 {
			t.Fatalf("unexpected address response for %s: %+v", name, response)
		}
		a := response.Answers[0]
		var got netip.Addr
		switch rr := a.Body.(type) {
		case *dnsmessage.AResource:
			got = netip.AddrFrom4(rr.A)
		case *dnsmessage.AAAAResource:
			got = netip.AddrFrom16(rr.AAAA)
		}
		if got != addr || a.Header.TTL != 30 {
			t.Fatalf("%s: got %s with TTL %d, want %s with TTL 30", name, got, a.Header.TTL, addr)
		}
	}
	checkNegative := func(conn net.Conn, name string, typ dnsmessage.Type, want dnsmessage.RCode) {
		t.Helper()
		response := catalogQuery(t, conn, name, typ)
		if response.RCode != want || !response.Authoritative || len(response.Answers) != 0 || len(response.Authorities) != 1 {
			t.Fatalf("unexpected negative response for %s: %+v", name, response)
		}
		soa, ok := response.Authorities[0].Body.(*dnsmessage.SOAResource)
		if !ok || soa.MinTTL != 30 || response.Authorities[0].Header.TTL != 30 || soa.Serial != uint32(parent.Version) {
			t.Fatalf("unexpected negative cache record: %+v", response.Authorities[0])
		}
	}
	checkPTR := func(conn net.Conn, addr netip.Addr, want string) {
		t.Helper()
		name := reverseAddrName(addr)
		response := catalogQuery(t, conn, name, dnsmessage.TypePTR)
		if response.RCode != dnsmessage.RCodeSuccess || !response.Authoritative || len(response.Answers) != 1 {
			t.Fatalf("unexpected PTR response for %s (%s): %+v", addr, name, response)
		}
		ptr, ok := response.Answers[0].Body.(*dnsmessage.PTRResource)
		if !ok || ptr.PTR.String() != want || response.Answers[0].Header.TTL != 30 {
			t.Fatalf("PTR %s: got %+v, want %s with TTL 30", addr, response.Answers[0], want)
		}
	}
	checkAddress(udp, "GiT.internal.HoME.TaM.", home4)
	if err := blocker.Close(); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.DataReady && !slices.ContainsFunc(s.Issues, dnsIssue) })
	tcp := dialCatalog(t, hosts[0], "tcp", laptop6)
	checkAddress(tcp, "node-2.tam.", home6)
	checkAddress(dialCatalog(t, hosts[0], "udp", laptop6), "node-2.tam.", home6)
	checkAddress(udp, "laptop.tam.", laptop6)
	checkAddress(udp, "ApP.example.", home4)
	checkAddress(tcp, "app.example.", home6)
	checkPTR(udp, laptop4, "laptop.tam.")
	checkPTR(tcp, laptop6, "laptop.tam.")
	checkPTR(udp, home4, "home.tam.")
	checkPTR(tcp, home6, "home.tam.")
	hidden4, _ := f.Service.Address(3, false, false)
	hidden6, _ := f.Service.Address(3, true, false)
	homeService6, _ := f.Service.Address(2, true, true)
	for _, addr := range []netip.Addr{hidden4, hidden6, homeService6} {
		checkNegative(udp, reverseAddrName(addr), dnsmessage.TypePTR, dnsmessage.RCodeNameError)
	}
	checkNegative(tcp, reverseAddrName(home4), dnsmessage.TypeA, dnsmessage.RCodeSuccess)
	// RFC 8020 empty non-terminal above a visible IPv6 PTR must return NOERROR + SOA.
	home6Parent := reverseAddrName(home6)
	home6Parent = home6Parent[strings.IndexByte(home6Parent, '.')+1:]
	checkNegative(tcp, home6Parent, dnsmessage.TypePTR, dnsmessage.RCodeSuccess)
	if got := catalogQuery(t, tcp, "app.example.", dnsmessage.TypeTXT); got.RCode != dnsmessage.RCodeSuccess ||
		len(got.Answers) != 0 || !got.Authoritative {
		t.Fatalf("the alias returned a public record for its exact name: %+v", got)
	}
	checkAddress(tcp, "laptop.tam.", laptop4)
	for _, name := range []string{"hidden.tam.", "node-3.tam."} {
		checkNegative(udp, name, dnsmessage.TypeA, dnsmessage.RCodeNameError)
	}
	checkNegative(udp, "_ssh._tcp.home.tam.", dnsmessage.TypeSRV, dnsmessage.RCodeSuccess)
	checkNegative(tcp, "tam.", dnsmessage.TypeA, dnsmessage.RCodeSuccess)
	if response := catalogQuery(t, tcp, "tam.", dnsmessage.TypeSOA); len(response.Answers) != 1 || response.Answers[0].Header.Type != dnsmessage.TypeSOA {
		t.Fatalf("missing zone SOA: %+v", response)
	}
	for _, network := range []string{"udp", "tcp"} {
		remote := dialCatalog(t, hosts[0], network, home4)
		for _, q := range []struct {
			name string
			typ  dnsmessage.Type
		}{{"home.tam.", dnsmessage.TypeA}, {reverseAddrName(home4), dnsmessage.TypePTR}, {reverseAddrName(home6), dnsmessage.TypePTR}} {
			response := catalogQuery(t, remote, q.name, q.typ)
			if response.RCode != dnsmessage.RCodeRefused || response.Authoritative || len(response.Answers) != 0 {
				t.Fatalf("%s remote caller obtained catalog data for %s: %+v", network, q.name, response)
			}
		}
	}
	external := func(conn net.Conn, name string, typ dnsmessage.Type) dnsmessage.Message {
		t.Helper()
		return exchangeTestDNS(t, conn, dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 73, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
		})
	}
	if response := external(udp, "_acme-challenge.app.example.", dnsmessage.TypeTXT); response.RCode != dnsmessage.RCodeSuccess ||
		response.Authoritative || len(response.Answers) != 1 || response.Answers[0].Header.Type != dnsmessage.TypeTXT {
		t.Fatalf("the alias shadowed its DNS challenge: %+v", response)
	}
	if response := external(udp, "ordinary.example.", dnsmessage.TypeA); response.RCode != dnsmessage.RCodeSuccess ||
		!response.RecursionAvailable || response.AuthenticData || len(response.Answers) != 1 {
		t.Fatalf("unexpected external answer: %+v", response)
	}
	for _, probe := range []struct {
		conn net.Conn
		typ  dnsmessage.Type
		want netip.Addr
	}{{udp, dnsmessage.TypeA, home4}, {tcp, dnsmessage.TypeAAAA, home6}} {
		response := external(probe.conn, "local-alias.example.", probe.typ)
		if response.RCode != dnsmessage.RCodeSuccess || response.Authoritative || response.AuthenticData ||
			len(response.Answers) != 2 || len(response.Additionals) != 0 || response.Answers[0].Header.Type != dnsmessage.TypeCNAME {
			t.Fatalf("unexpected local alias answer: %+v", response)
		}
		var got netip.Addr
		switch body := response.Answers[1].Body.(type) {
		case *dnsmessage.AResource:
			got = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			got = netip.AddrFrom16(body.AAAA)
		}
		if got != probe.want {
			t.Fatalf("alias resolved to %s, want %s", got, probe.want)
		}
	}
	if response := external(udp, "alias.example.", dnsmessage.TypeA); response.RCode != dnsmessage.RCodeNameError ||
		len(response.Answers) != 2 || response.Answers[1].Header.Type != 46 || len(response.Authorities) != 1 || len(response.Additionals) != 0 {
		t.Fatalf("unexpected hidden alias answer: %+v", response)
	}
	inHost(t, hosts[0].testHost, "ip", "route", "add", "198.51.100.2/32", "dev", "tam0")
	if response := external(udp, "ordinary.example.", dnsmessage.TypeA); response.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("upstream route through tam0 was accepted: %+v", response)
	}
	checkAddress(udp, "home.tam.", home4)
	inHost(t, hosts[0].testHost, "ip", "route", "del", "198.51.100.2/32", "dev", "tam0")
	physical := netip.MustParseAddr("192.0.2.1")
	inHostNamespace(t, hosts[1].testHost, func() error {
		c, err := net.DialTimeout("tcp", netip.AddrPortFrom(physical, 53).String(), time.Second)
		if err == nil {
			_ = c.Close()
			t.Error("DNS accepts connections on the physical address")
		}
		return nil
	})

	apply := func() {
		t.Helper()
		bundle := makeImport(f.Service.NetPublic, publish())
		wantCLI(t, hosts[0], ctl.ExitOK, bundle, "roster", "import")
		ready(hosts[0])
	}
	f.Source.Nodes[1].Name = "studio"
	apply()
	checkNegative(tcp, "home.tam.", dnsmessage.TypeA, dnsmessage.RCodeNameError)
	checkAddress(tcp, "studio.tam.", home4)
	checkAddress(tcp, "node-2.tam.", home6)
	checkPTR(tcp, home4, "studio.tam.")
	checkPTR(tcp, home6, "studio.tam.")
	f.Source.Rules = nil
	apply()
	checkNegative(tcp, "studio.tam.", dnsmessage.TypeA, dnsmessage.RCodeNameError)
	checkNegative(tcp, "node-2.tam.", dnsmessage.TypeAAAA, dnsmessage.RCodeNameError)
	checkNegative(tcp, reverseAddrName(home4), dnsmessage.TypePTR, dnsmessage.RCodeNameError)
	checkNegative(tcp, reverseAddrName(home6), dnsmessage.TypePTR, dnsmessage.RCodeNameError)
	if got := external(tcp, "app.example.", dnsmessage.TypeA); got.RCode != dnsmessage.RCodeSuccess ||
		got.Authoritative || len(got.Answers) != 1 || got.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{198, 51, 100, 19} {
		t.Fatalf("the alias survived the TCP permission revocation: %+v", got)
	}
}

func reverseAddrName(addr netip.Addr) string {
	if addr.Is4() {
		a := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", a[3], a[2], a[1], a[0])
	}
	const hex = "0123456789abcdef"
	a := addr.As16()
	var b strings.Builder
	for i := 15; i >= 0; i-- {
		b.WriteByte(hex[a[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hex[a[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString("ip6.arpa.")
	return b.String()
}

func dialCatalog(t *testing.T, h *cliHost, network string, addr netip.Addr) net.Conn {
	t.Helper()
	var c net.Conn
	inHostNamespace(t, h.testHost, func() error {
		var err error
		c, err = net.DialTimeout(network, netip.AddrPortFrom(addr, 53).String(), time.Second)
		return err
	})
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func catalogQuery(t *testing.T, conn net.Conn, name string, typ dnsmessage.Type) dnsmessage.Message {
	t.Helper()
	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 160, RecursionDesired: true, AuthenticData: true}, Questions: []dnsmessage.Question{q}}
	response := exchangeTestDNS(t, conn, query)
	if response.RecursionAvailable {
		t.Fatalf("unexpected recursion for %s: %+v", name, response)
	}
	return response
}

func exchangeTestDNS(t *testing.T, conn net.Conn, query dnsmessage.Message) dnsmessage.Message {
	t.Helper()
	request, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, tcp := conn.(*net.TCPConn)
	if tcp {
		request = append(binary.BigEndian.AppendUint16(nil, uint16(len(request))), request...)
	}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1232)
	var n int
	if tcp {
		if _, err := io.ReadFull(conn, buf[:2]); err != nil {
			t.Fatal(err)
		}
		size := int(binary.BigEndian.Uint16(buf[:2]))
		buf = make([]byte, size)
		n, err = io.ReadFull(conn, buf[:size])
	} else {
		n, err = conn.Read(buf[:])
	}
	var response dnsmessage.Message
	if err != nil || response.Unpack(buf[:n]) != nil {
		t.Fatalf("invalid catalog response: %v: %x", err, buf[:n])
	}
	if response.ID != query.ID || !response.Response || response.AuthenticData ||
		len(response.Questions) != 1 || response.Questions[0] != query.Questions[0] {
		t.Fatalf("unexpected header or question: %+v", response)
	}
	return response
}
