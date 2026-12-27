package daemon

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

func TestCatalogMalformedQuestion(t *testing.T) {
	question := dnsmessage.Question{Name: dnsmessage.MustNewName("host.tam."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: 25}, Questions: []dnsmessage.Question{question, question}}
	multiple, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	// The name points to its own first byte, immediately after the DNS header.
	loop := []byte{0, 25, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}
	for name, packet := range map[string][]byte{"two questions": multiple, "compression loop": loop, "short question": loop[:15]} {
		t.Run(name, func(t *testing.T) {
			var c *dnsCatalog
			response := c.response(packet, true)
			if response == nil || response.ID != 25 || response.RCode != dnsmessage.RCodeFormatError || len(response.Questions) != 0 {
				t.Fatalf("unexpected response to malformed query: %+v", response)
			}
		})
	}
}

func packDNSQuery(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	raw, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMeshReverseZonesAndPTR(t *testing.T) {
	netPublic := roster.Key{1}
	service := roster.Service{
		NetPublic:   netPublic,
		AdminPublic: roster.Key{2},
		NetID:       roster.NetID(keys.NetID([32]byte(netPublic))),
		IPv4:        netip.MustParsePrefix("10.4.7.0/24"),
		IPv6:        netip.MustParsePrefix("fd0f:2cd8:6576::/48"),
	}
	wantZones := [2]string{"7.4.10.in-addr.arpa", "6.7.5.6.8.d.c.2.f.0.d.f.ip6.arpa"}
	if got := meshReverseZones(service); got != wantZones {
		t.Fatalf("meshReverseZones = %v, want %v", got, wantZones)
	}
	if got := meshReverseZones(roster.Service{}); got != ([2]string{}) {
		t.Fatalf("meshReverseZones(empty) = %v, want empty", got)
	}
	for _, tc := range []struct {
		addr string
		want string
	}{
		{"10.4.7.2", "2.7.4.10.in-addr.arpa."},
		{"fd0f:2cd8:6576:2::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.2.0.0.0.6.7.5.6.8.d.c.2.f.0.d.f.ip6.arpa."},
		{"fd0f:2cd8:6576:2a::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.2.0.0.6.7.5.6.8.d.c.2.f.0.d.f.ip6.arpa."},
	} {
		if got := reverseDNSName(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Fatalf("reverseDNSName(%s) = %q, want %q", tc.addr, got, tc.want)
		}
	}

	policy := &rostersync.Policy{
		Revision: roster.Revision{Version: 7},
		Service:  service,
		View: roster.NodeView{
			Names: []roster.Name{
				{NodeID: 1, Name: "pcone"},
				{NodeID: 2, Name: "n37"},
				{NodeID: 42, Name: "studio"},
				{NodeID: 254, Name: "edge"},
			},
			Outbound: []roster.Grant{
				{Node: roster.NodeRef{NodeID: 2}, Rights: roster.Rights{TCP: []roster.Interval{{22, 22}}}},
			},
		},
		Services: &roster.NodeServices{
			DNSAliases: []roster.DNSAlias{
				{Name: "2.7.4.10.in-addr.arpa", Node: roster.NodeRef{NodeID: 42}},
				{Name: "sub.app.7.4.10.in-addr.arpa", Node: roster.NodeRef{NodeID: 2}},
			},
		},
	}
	c := newDNSCatalog(policy)

	for _, tc := range []struct {
		id   uint8
		want string
	}{
		{1, "pcone.tam."},
		{2, "n37.tam."},
		{42, "studio.tam."},
		{254, "edge.tam."},
	} {
		for _, ipv6 := range []bool{false, true} {
			addr, err := service.Address(tc.id, ipv6, false)
			if err != nil {
				t.Fatal(err)
			}
			qname := reverseDNSName(addr)
			if tc.id == 42 {
				qname = strings.ToUpper(qname)
			}
			resp := c.response(packDNSQuery(t, qname, dnsmessage.TypePTR), true)
			if resp == nil || resp.RCode != dnsmessage.RCodeSuccess || !resp.Authoritative || len(resp.Answers) != 1 {
				t.Fatalf("PTR %s (%s): unexpected response %+v", addr, qname, resp)
			}
			ptr, ok := resp.Answers[0].Body.(*dnsmessage.PTRResource)
			if !ok || ptr.PTR.String() != tc.want || resp.Answers[0].Header.TTL != catalogTTL {
				t.Fatalf("PTR %s: got %+v, want %s", addr, resp.Answers[0], tc.want)
			}
			// Non-PTR query on an existing reverse name yields NODATA + zone SOA.
			nodata := c.response(packDNSQuery(t, qname, dnsmessage.TypeTXT), true)
			wantOwner := wantZones[0] + "."
			if ipv6 {
				wantOwner = wantZones[1] + "."
			}
			if nodata == nil || nodata.RCode != dnsmessage.RCodeSuccess || !nodata.Authoritative ||
				len(nodata.Answers) != 0 || len(nodata.Authorities) != 1 || nodata.Authorities[0].Header.Name.String() != wantOwner {
				t.Fatalf("NODATA %s: unexpected response %+v", qname, nodata)
			}
		}
	}

	// RFC 8020: every intermediate parent (empty non-terminal) between a visible
	// IPv6 PTR and the zone apex must return NOERROR + SOA, never NXDOMAIN.
	n37v6, err := service.Address(2, true, false)
	if err != nil {
		t.Fatal(err)
	}
	v6Suffix := "." + wantZones[1] + "."
	v6Full := reverseDNSName(n37v6)
	for parent := v6Full; ; {
		dot := strings.IndexByte(parent, '.')
		parent = parent[dot+1:]
		if parent == wantZones[1]+"." {
			break
		}
		if !strings.HasSuffix(parent, v6Suffix) {
			t.Fatalf("unexpected parent %q", parent)
		}
		resp := c.response(packDNSQuery(t, parent, dnsmessage.TypePTR), true)
		if resp == nil || resp.RCode != dnsmessage.RCodeSuccess || !resp.Authoritative ||
			len(resp.Answers) != 0 || len(resp.Authorities) != 1 || resp.Authorities[0].Header.Name.String() != wantZones[1]+"." {
			t.Fatalf("RFC 8020 ENT %s: got %+v, want authoritative NOERROR with zone SOA", parent, resp)
		}
	}

	// Explicit DNS aliases inside a reverse zone preserve A/AAAA while local PTR stays intact.
	studio4, _ := service.Address(42, false, false)
	n37v4, _ := service.Address(2, false, false)
	if resp := c.response(packDNSQuery(t, "2.7.4.10.in-addr.arpa.", dnsmessage.TypeA), true); resp == nil ||
		resp.RCode != dnsmessage.RCodeSuccess || !resp.Authoritative || len(resp.Answers) != 1 ||
		resp.Answers[0].Body.(*dnsmessage.AResource).A != studio4.As4() {
		t.Fatalf("alias A on PTR name: unexpected response %+v", resp)
	}
	if resp := c.response(packDNSQuery(t, "2.7.4.10.in-addr.arpa.", dnsmessage.TypePTR), true); resp == nil ||
		resp.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 1 ||
		resp.Answers[0].Body.(*dnsmessage.PTRResource).PTR.String() != "n37.tam." {
		t.Fatalf("local PTR alongside alias: unexpected response %+v", resp)
	}
	if resp := c.response(packDNSQuery(t, "sub.app.7.4.10.in-addr.arpa.", dnsmessage.TypeA), true); resp == nil ||
		resp.RCode != dnsmessage.RCodeSuccess || !resp.Authoritative || len(resp.Answers) != 1 ||
		resp.Answers[0].Body.(*dnsmessage.AResource).A != n37v4.As4() {
		t.Fatalf("alias A inside reverse zone: unexpected response %+v", resp)
	}
	if resp := c.response(packDNSQuery(t, "sub.app.7.4.10.in-addr.arpa.", dnsmessage.TypePTR), true); resp == nil ||
		resp.RCode != dnsmessage.RCodeSuccess || !resp.Authoritative || len(resp.Answers) != 0 || len(resp.Authorities) != 1 {
		t.Fatalf("alias PTR NODATA inside reverse zone: unexpected response %+v", resp)
	}
	if resp := c.response(packDNSQuery(t, "app.7.4.10.in-addr.arpa.", dnsmessage.TypeA), true); resp == nil ||
		resp.RCode != dnsmessage.RCodeSuccess || !resp.Authoritative || len(resp.Answers) != 0 || len(resp.Authorities) != 1 {
		t.Fatalf("alias ENT inside reverse zone: unexpected response %+v", resp)
	}

	serviceAddr, err := service.Address(2, true, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		wantOwner string
	}{
		{"3.7.4.10.in-addr.arpa.", wantZones[0] + "."},
		{"0.7.4.10.in-addr.arpa.", wantZones[0] + "."},
		{"255.7.4.10.in-addr.arpa.", wantZones[0] + "."},
		{"02.7.4.10.in-addr.arpa.", wantZones[0] + "."},
		{"extra.2.7.4.10.in-addr.arpa.", wantZones[0] + "."},
		{reverseDNSName(serviceAddr), wantZones[1] + "."},
		{reverseDNSName(netip.MustParseAddr("fd0f:2cd8:6576:3::1")), wantZones[1] + "."},
		{"3.0.0.0." + wantZones[1] + ".", wantZones[1] + "."},
		{reverseDNSName(netip.MustParseAddr("fd0f:2cd8:6576:102::1")), wantZones[1] + "."},
		{reverseDNSName(netip.MustParseAddr("fd0f:2cd8:6576:2::99")), wantZones[1] + "."},
	} {
		resp := c.response(packDNSQuery(t, tc.name, dnsmessage.TypePTR), true)
		if resp == nil || resp.RCode != dnsmessage.RCodeNameError || !resp.Authoritative ||
			len(resp.Answers) != 0 || len(resp.Authorities) != 1 {
			t.Fatalf("NXDOMAIN %s: unexpected response %+v", tc.name, resp)
		}
		soa, ok := resp.Authorities[0].Body.(*dnsmessage.SOAResource)
		if !ok || resp.Authorities[0].Header.Name.String() != tc.wantOwner || soa.Serial != 7 || soa.MinTTL != catalogTTL {
			t.Fatalf("NXDOMAIN %s: unexpected SOA %+v", tc.name, resp.Authorities[0])
		}
	}

	// Zone apex SOA and NODATA (also verify wire Pack/Unpack round-trip).
	for _, zone := range wantZones {
		fqdn := zone + "."
		soaResp := c.response(packDNSQuery(t, fqdn, dnsmessage.TypeSOA), true)
		if soaResp == nil {
			t.Fatalf("apex SOA %s: nil response", fqdn)
		}
		raw, err := soaResp.Pack()
		if err != nil {
			t.Fatalf("apex SOA %s: pack failed: %v", fqdn, err)
		}
		var unpacked dnsmessage.Message
		if err := unpacked.Unpack(raw); err != nil {
			t.Fatalf("apex SOA %s: unpack failed: %v", fqdn, err)
		}
		if unpacked.RCode != dnsmessage.RCodeSuccess || !unpacked.Authoritative ||
			len(unpacked.Answers) != 1 || unpacked.Answers[0].Header.Name.String() != fqdn || unpacked.Answers[0].Header.Type != dnsmessage.TypeSOA {
			t.Fatalf("apex SOA %s: unexpected response %+v", fqdn, unpacked)
		}
		ptrResp := c.response(packDNSQuery(t, fqdn, dnsmessage.TypePTR), true)
		if ptrResp == nil || ptrResp.RCode != dnsmessage.RCodeSuccess || !ptrResp.Authoritative ||
			len(ptrResp.Answers) != 0 || len(ptrResp.Authorities) != 1 || ptrResp.Authorities[0].Header.Name.String() != fqdn {
			t.Fatalf("apex PTR %s: unexpected response %+v", fqdn, ptrResp)
		}
	}

	// Remote callers are refused and reverse zones stay owned (never forwarded).
	for _, qname := range []string{"2.7.4.10.in-addr.arpa.", reverseDNSName(n37v6)} {
		if !c.ownsZone(qname) || !c.ownsZone(strings.TrimSuffix(qname, ".")) {
			t.Fatalf("catalog and proxy spellings of %q must both be local", qname)
		}
		resp := c.response(packDNSQuery(t, qname, dnsmessage.TypePTR), false)
		if resp == nil || resp.RCode != dnsmessage.RCodeRefused || resp.Authoritative {
			t.Fatalf("remote %s: unexpected response %+v", qname, resp)
		}
	}
	for _, outside := range []string{
		"2.8.4.10.in-addr.arpa.", "2.17.4.10.in-addr.arpa.", "1.1.1.1.in-addr.arpa.",
		reverseDNSName(netip.MustParseAddr("fd00::1")),
	} {
		if c.ownsZone(outside) {
			t.Fatalf("ownsZone(%q) = true, want false", outside)
		}
		resp := c.response(packDNSQuery(t, outside, dnsmessage.TypePTR), true)
		if resp == nil || resp.RCode != dnsmessage.RCodeRefused {
			t.Fatalf("outside %s: unexpected response %+v", outside, resp)
		}
	}

	// Mobile catalog exposes PTR only for TCP-visible destinations and keeps hidden IPs local (NXDOMAIN).
	mobile := newMobileDNSCatalog(policy)
	if resp := mobile.response(packDNSQuery(t, "2.7.4.10.in-addr.arpa.", dnsmessage.TypePTR), true); resp == nil ||
		resp.RCode != dnsmessage.RCodeSuccess || len(resp.Answers) != 1 || resp.Answers[0].Body.(*dnsmessage.PTRResource).PTR.String() != "n37.tam." {
		t.Fatalf("mobile PTR visible: unexpected response %+v", resp)
	}
	for _, hidden := range []string{"1.7.4.10.in-addr.arpa.", "42.7.4.10.in-addr.arpa."} {
		if resp := mobile.response(packDNSQuery(t, hidden, dnsmessage.TypePTR), true); resp == nil ||
			resp.RCode != dnsmessage.RCodeNameError || !resp.Authoritative {
			t.Fatalf("mobile PTR hidden %s: unexpected response %+v", hidden, resp)
		}
	}
}

func TestFilterDNSAnswerMeshReverseZones(t *testing.T) {
	netPublic := roster.Key{1}
	service := roster.Service{
		NetPublic:   netPublic,
		AdminPublic: roster.Key{2},
		NetID:       roster.NetID(keys.NetID([32]byte(netPublic))),
		IPv4:        netip.MustParsePrefix("10.4.7.0/24"),
		IPv6:        netip.MustParsePrefix("fd0f:2cd8:6576::/48"),
	}
	policy := &rostersync.Policy{
		Revision: roster.Revision{Version: 3},
		Service:  service,
		View:     roster.NodeView{Names: []roster.Name{{NodeID: 2, Name: "n37"}}},
	}
	c := newDNSCatalog(policy)
	// Match wire names against the rootless zones used by the proxy.
	reverse := meshReverseZones(service)
	n37v6, _ := service.Address(2, true, false)

	for _, tc := range []struct {
		name      string
		target    string
		wantLocal dnsmessage.RCode
		wantPTR   string
	}{
		{"visible IPv4 PTR", "2.7.4.10.IN-ADDR.ARPA.", dnsmessage.RCodeSuccess, "n37.tam."},
		{"visible IPv6 PTR", reverseDNSName(n37v6), dnsmessage.RCodeSuccess, "n37.tam."},
		{"hidden IPv4 PTR", "3.7.4.10.in-addr.arpa.", dnsmessage.RCodeNameError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			qName := dnsmessage.MustNewName("ptr-alias.example.")
			targetName := dnsmessage.MustNewName(tc.target)
			spoofed := dnsmessage.MustNewName("spoofed.evil.")
			answer := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: 9, Response: true, RecursionDesired: true, RecursionAvailable: true},
				Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}},
				Answers: []dnsmessage.Resource{
					{Header: dnsmessage.ResourceHeader{Name: qName, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: targetName}},
					{Header: dnsmessage.ResourceHeader{Name: targetName, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.PTRResource{PTR: spoofed}},
				},
				Additionals: []dnsmessage.Resource{
					{Header: dnsmessage.ResourceHeader{Name: targetName, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.PTRResource{PTR: spoofed}},
				},
			}
			wire, err := answer.Pack()
			if err != nil {
				t.Fatal(err)
			}

			// Local caller: replaces spoofed target PTR with local catalog answer.
			localWire, err := filterDNSAnswer(answer, wire, c, reverse)
			if err != nil {
				t.Fatalf("local filterDNSAnswer: %v", err)
			}
			var localMsg dnsmessage.Message
			if err := localMsg.Unpack(localWire); err != nil {
				t.Fatal(err)
			}
			if localMsg.RCode != tc.wantLocal || localMsg.Authoritative || len(localMsg.Additionals) != 0 {
				t.Fatalf("local filtered answer: %+v", localMsg)
			}
			if tc.wantPTR != "" {
				if len(localMsg.Answers) != 2 || localMsg.Answers[1].Body.(*dnsmessage.PTRResource).PTR.String() != tc.wantPTR {
					t.Fatalf("local PTR = %+v, want %s", localMsg.Answers, tc.wantPTR)
				}
			} else if len(localMsg.Answers) != 1 || len(localMsg.Authorities) != 1 {
				t.Fatalf("local hidden PTR = %+v, want CNAME + SOA", localMsg)
			}

			// Exit caller (catalog == nil): strips spoofed target PTR without disclosing exit catalog.
			exitWire, err := filterDNSAnswer(answer, wire, nil, reverse)
			if err != nil {
				t.Fatalf("exit filterDNSAnswer: %v", err)
			}
			var exitMsg dnsmessage.Message
			if err := exitMsg.Unpack(exitWire); err != nil {
				t.Fatal(err)
			}
			if exitMsg.RCode != dnsmessage.RCodeSuccess || len(exitMsg.Answers) != 1 ||
				exitMsg.Answers[0].Header.Type != dnsmessage.TypeCNAME || len(exitMsg.Authorities) != 0 || len(exitMsg.Additionals) != 0 {
				t.Fatalf("exit filtered answer: %+v", exitMsg)
			}
		})
	}

	// Unrelated external answer injecting a mesh reverse RR must be rejected on both local and exit nodes.
	qName := dnsmessage.MustNewName("ordinary.example.")
	injected := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 10, Response: true},
		Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: qName, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}}},
		},
		Additionals: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("2.7.4.10.in-addr.arpa."), Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("spoofed.evil.")}},
		},
	}
	wire, err := injected.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, cat := range []*dnsCatalog{c, nil} {
		if _, err := filterDNSAnswer(injected, wire, cat, reverse); err != errDNSAnswer {
			t.Fatalf("injected reverse RR (catalog=%v): err = %v, want errDNSAnswer", cat != nil, err)
		}
	}
}
