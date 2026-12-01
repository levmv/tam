package daemon

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

func FuzzDNSCatalog(f *testing.F) {
	netPublic := roster.Key{1}
	service := roster.Service{
		NetPublic:   netPublic,
		AdminPublic: roster.Key{2},
		NetID:       roster.NetID(keys.NetID([32]byte(netPublic))),
		IPv4:        netip.MustParsePrefix("10.4.7.0/24"),
		IPv6:        netip.MustParsePrefix("fd0f:2cd8:6576::/48"),
	}
	policy := &rostersync.Policy{
		Revision: roster.Revision{Version: 7},
		Service:  service,
		View: roster.NodeView{
			Names: []roster.Name{
				{NodeID: 1, Name: "pcone"},
				{NodeID: 2, Name: "n37"},
				{NodeID: 42, Name: "studio"},
			},
		},
		Services: &roster.NodeServices{
			DNSAliases: []roster.DNSAlias{
				{Name: "app.example", Node: roster.NodeRef{NodeID: 2}},
				{Name: "2.7.4.10.in-addr.arpa", Node: roster.NodeRef{NodeID: 42}},
			},
		},
	}
	catalog := newDNSCatalog(policy)
	reverse := catalog.reverseZoneNames()

	addQuery := func(name string, typ dnsmessage.Type, local bool) {
		raw, err := (&dnsmessage.Message{
			Header:    dnsmessage.Header{ID: 17, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}},
		}).Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw, local)
	}
	addQuery("n37.tam.", dnsmessage.TypeA, true)
	addQuery("n37.tam.", dnsmessage.TypeAAAA, true)
	addQuery("node-2.tam.", dnsmessage.TypeA, true)
	addQuery("tam.", dnsmessage.TypeSOA, true)
	addQuery("2.7.4.10.in-addr.arpa.", dnsmessage.TypePTR, true)
	addQuery("app.example.", dnsmessage.TypeA, true)
	addQuery("external.example.", dnsmessage.TypeA, false)

	// EDNS0 query seed.
	var optHeader dnsmessage.ResourceHeader
	if err := optHeader.SetEDNS0(1232, 0, true); err != nil {
		f.Fatal(err)
	}
	if raw, err := (&dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 19, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: optHeader, Body: &dnsmessage.OPTResource{}}},
	}).Pack(); err == nil {
		f.Add(raw, true)
	}

	// Upstream CNAME-to-mesh response seed for filterDNSAnswer.
	qName := dnsmessage.MustNewName("alias.example.")
	meshTarget := dnsmessage.MustNewName("n37.tam.")
	if raw, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 21, Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: qName, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: meshTarget}},
			{Header: dnsmessage.ResourceHeader{Name: meshTarget, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 1}}},
		},
	}).Pack(); err == nil {
		f.Add(raw, true)
	}

	// Compression pointer loop and empty packet.
	f.Add([]byte{0, 25, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1}, true)
	f.Add([]byte{}, true)

	f.Fuzz(func(t *testing.T, raw []byte, local bool) {
		if len(raw) > 4096 {
			return
		}
		for _, cat := range []*dnsCatalog{catalog, nil} {
			resp := cat.response(raw, local)
			if resp == nil {
				continue
			}
			if !resp.Response {
				t.Fatal("catalog returned a non-response DNS header")
			}
			if _, err := resp.Pack(); err != nil {
				t.Fatalf("catalog produced unpackable DNS response: %v", err)
			}
		}

		var key dnsQueryKey
		if limit, ok := dnsForwardOptions(&key, raw); ok {
			if limit < 512 || limit > meshDNSUDP {
				t.Fatalf("dnsForwardOptions returned out-of-range UDP limit %d", limit)
			}
		}

		var msg dnsmessage.Message
		if err := msg.Unpack(raw); err == nil && len(msg.Questions) > 0 {
			for _, cat := range []*dnsCatalog{catalog, nil} {
				if out, err := filterDNSAnswer(msg, raw, cat, reverse); err == nil && len(out) == 0 {
					t.Fatal("filterDNSAnswer returned empty wire packet without error")
				}
			}
		}
	})
}
