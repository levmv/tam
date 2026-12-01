package roster

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestCanonicalTextFields(t *testing.T) {
	var key Key
	valid, _ := key.MarshalText()
	for _, text := range [][]byte{append(bytes.Clone(valid), '='), []byte(strings.Repeat("/", len(valid))), append(bytes.Clone(valid), '\n')} {
		if err := key.UnmarshalText(text); err == nil {
			t.Fatal("noncanonical text field accepted")
		}
	}
	badBits := bytes.Clone(valid)
	badBits[len(badBits)-1] = 'B'
	if err := key.UnmarshalText(badBits); err == nil {
		t.Fatal("nonzero residual base64 bits accepted")
	}
	var wrapped WrappedKey
	for _, length := range []int{79, 81} {
		if err := wrapped.UnmarshalText([]byte(base64.RawURLEncoding.EncodeToString(make([]byte, length)))); err == nil {
			t.Fatal("invalid WrappedKey size accepted")
		}
	}
}

func TestSourceNamesReferencesAndIntervals(t *testing.T) {
	for _, name := range []string{"", "A", "1host", "host-", "a_b", "node-1", "node-000123", strings.Repeat("a", 64), "хост"} {
		if ValidNodeName(name) {
			t.Fatalf("invalid node name accepted: %s", name)
		}
	}
	for _, name := range []string{"a", "node-a", strings.Repeat("a", 63)} {
		if !ValidNodeName(name) {
			t.Fatalf("valid node name rejected: %s", name)
		}
	}
	for _, mutate := range []func(*fixture){
		func(f *fixture) { f.source.Nodes[1].Name = f.source.Nodes[0].Name },
		func(f *fixture) { f.source.Nodes[1].Identity.DHPublic = f.source.Nodes[0].Identity.DHPublic },
		func(f *fixture) { f.source.Groups = []Group{{Name: "members"}} },
		func(f *fixture) {
			f.source.Groups = []Group{{Name: "test", Members: []NodeRef{{NodeID: 1, DHPublic: Key{1}}}}}
		},
		func(f *fixture) { f.source.Nodes[0].ConnectRelays.Mode = RelayMode(3) },
		func(f *fixture) { f.source.Nodes[0].ConnectRelays.Mode = RelayList },
		func(f *fixture) {
			f.source.Nodes[0].ConnectRelays = RelaySelection{Mode: RelayAll, Nodes: []NodeRef{f.source.Nodes[1].Identity.Ref()}}
		},
		func(f *fixture) {
			e := f.source.Nodes[0].Endpoints[0]
			e.Name = "udp-extra"
			f.source.Nodes[0].Endpoints = append(f.source.Nodes[0].Endpoints, e)
		},
		func(f *fixture) {
			f.source.Nodes[0].Endpoints[0].Addresses = []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:1234")}
		},
		func(f *fixture) { f.source.Nodes[0].Functions.ExitIPv6 = true },
	} {
		f := testFixture(t, 2)
		mutate(&f)
		if err := ValidateSource(f.source, f.service); err == nil {
			t.Fatal("invalid source accepted")
		}
	}
	f := testFixture(t, 2)
	f.source.Groups = []Group{{Name: "trusted", Members: []NodeRef{f.source.Nodes[0].Identity.Ref()}}}
	f.source.Rules = []Rule{{Source: Selector{Kind: "group", Group: "trusted"}, Destination: Selector{Kind: "members"}, Rights: Rights{TCP: []Interval{{1, 65535}}, Echo: true, Lan: true}}}
	if err := ValidateSource(f.source, f.service); err != nil {
		t.Fatal(err)
	}
	// Disabled service grants remain in the source so re-enabling the service
	// restores them. Filtering applies to compiled views, not to source parsing.
	for _, intervals := range [][]Interval{{{0, 1}}, {{2, 1}}, {{1, 2}, {3, 4}}, {{1, 4}, {2, 3}}, {{5, 6}, {1, 2}}} {
		if err := ValidateRights(Rights{TCP: intervals}, MaxRuleIntervals); err == nil {
			t.Fatal("noncanonical intervals accepted")
		}
	}
	if err := ValidateRights(Rights{TCP: []Interval{{1, 1}, {3, 65535}}}, MaxRuleIntervals); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRights(Rights{TCP: make([]Interval, 129)}, MaxRuleIntervals); err != ErrSize {
		t.Fatal("rule interval count exceeded")
	}
}

func richView(t testing.TB) (fixture, NodeView) {
	f := testFixture(t, 2)
	view := f.views[0]
	peer := f.source.Nodes[1].Identity
	view.Peers = []Peer{{Identity: peer}}
	view.Admissions = []Admission{{Node: peer.Ref(), Profiles: []Profile{UDP}}}
	view.Outbound = []Grant{{Node: peer.Ref(), Rights: Rights{TCP: []Interval{{22, 22}}}}}
	view.Names = append(view.Names, Name{2, "host-b"})
	view.Dial = []Dial{{Node: peer.Ref(), Endpoints: []DialEndpoint{{Name: "udp4", Profile: UDP, Addresses: f.source.Nodes[1].Endpoints[0].Addresses}}}}
	view.LSAAuthors = []uint8{1, 2}
	return f, view
}

func TestViewsDoNotInferAdmissionOrExposeIncomingNames(t *testing.T) {
	f, view := richView(t)
	if err := ValidateView(view, f.service); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*NodeView){
		func(v *NodeView) { v.Admissions = nil },
		func(v *NodeView) { v.Self.Identity.SignPublic = Key{1} },
		func(v *NodeView) { v.Inbound = v.Outbound; v.Outbound = nil },
		func(v *NodeView) {
			v.Outbound[0].Rights.Exit = true
			v.Inbound = v.Outbound
			v.Self.Functions.Exit = false
		},
		func(v *NodeView) { v.LSAAuthors = []uint8{1, 3} },
		func(v *NodeView) { v.Background = []NodeRef{v.Peers[0].Identity.Ref()} },
		func(v *NodeView) {
			v.LSAGrants = []LSAGrant{{Recipient: v.Peers[0].Identity.Ref(), Authors: []uint8{1, 2}}}
		},
		func(v *NodeView) { v.Self.Functions.ExitIPv6 = true },
		func(v *NodeView) { v.Peers[0].ExitIPv6 = true },
	} {
		f, v := richView(t)
		mutate(&v)
		if err := ValidateView(v, f.service); err == nil {
			t.Fatal("inconsistent or overexposing view accepted")
		}
	}
	f, view = richView(t)
	view.Names = make([]Name, MaxMembers+1)
	if err := ValidateView(view, f.service); err != ErrSize {
		t.Fatal("programmatic view exceeded the name budget before validation")
	}
	f, view = richView(t)
	view.Inbound = view.Outbound
	view.Outbound = nil
	view.Dial = nil
	view.Names = view.Names[:1]
	if err := ValidateView(view, f.service); err != nil {
		t.Fatal("incoming-only view required the sender's name/endpoints")
	}
	encoded, err := EncodeView(view, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	ip := f.source.Nodes[1].Endpoints[0].Addresses[0].Addr().As4()
	if bytes.Contains(encoded, []byte("host-b")) || bytes.Contains(encoded, ip[:]) {
		t.Fatal("incoming-only view disclosed a name/endpoint")
	}
}

func TestNetworkPinsAndAddressClassification(t *testing.T) {
	f := testFixture(t, 1)
	for _, mutate := range []func(*Service){func(s *Service) { s.AdminPublic[0] ^= 1 }, func(s *Service) { s.NetPublic[0] ^= 1 }, func(s *Service) { s.NetID[0] ^= 1 }, func(s *Service) { s.IPv4 = netip.MustParsePrefix("10.88.0.0/24") }, func(s *Service) { s.IPv6 = netip.MustParsePrefix("fd11:2222:3333::/48") }} {
		next := f.service
		mutate(&next)
		if CheckNetwork(next, f.service) != ErrNetwork {
			t.Fatal("network pin changed")
		}
	}
	for _, test := range []struct {
		six, service bool
		want         string
	}{{false, false, "10.77.0.10"}, {true, false, "fd01:2345:6789:a::1"}, {true, true, "fd01:2345:6789:a::2"}} {
		a, err := f.service.Address(10, test.six, test.service)
		if err != nil || a.String() != test.want {
			t.Fatalf("address mismatch: %s %v", a, err)
		}
		if id, ok := f.service.NodeAddress(a, test.service); !ok || id != 10 {
			t.Fatal("address did not map to its node")
		}
	}
	for _, address := range []string{"10.77.0.0", "10.77.0.255", "10.78.0.1", "fd01:2345:6789:101::1", "fd01:2345:6789:1::2", "fd01:2345:6789:1::3", "fd01:2345:6789:ff::1", "::ffff:10.77.0.1"} {
		if _, ok := f.service.NodeAddress(netip.MustParseAddr(address), false); ok {
			t.Fatal("reserved/foreign address mapped to a node")
		}
	}
}

func TestLocalByteBudgetsAndDescriptorArithmetic(t *testing.T) {
	f := testFixture(t, 1)
	limits := DefaultLimits()
	encoded, err := EncodeSource(f.source, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	limits.Source = len(encoded)
	if _, err := DecodeSource(encoded, f.service, limits); err != nil {
		t.Fatal(err)
	}
	limits.Source--
	if _, err := DecodeSource(encoded, f.service, limits); err != ErrSize {
		t.Fatal("source exceeded local byte budget")
	}
	if _, err := EncodeSource(f.source, f.service, limits); !errors.Is(err, ErrSize) {
		t.Fatal("encoder exceeded local byte budget")
	}
	for _, mutate := range []func(*Limits){func(l *Limits) { l.Source = 0 }, func(l *Limits) { l.Body = MaxBodyBytes + 1 }, func(l *Limits) { l.View = MaxViewBytes + 1 }, func(l *Limits) { l.Module = -1 }} {
		l := DefaultLimits()
		mutate(&l)
		if l.Validate() != ErrSize {
			t.Fatal("unlimited or excessive local budget accepted")
		}
	}
	for _, typ := range []uint8{NodeViewSection, NodeServicesSection, SourceSection} {
		limit := DefaultLimits().sectionLimit(typ)
		recipient := uint8(1)
		if typ == SourceSection {
			recipient = 0
		}
		d := Descriptor{Recipient: recipient, KeyHash: Key{1}, Type: typ, PayloadVersion: 1, PlainLength: uint32(limit)}
		if err := d.Validate(DefaultLimits()); err != nil {
			t.Fatal(err)
		}
		for _, length := range []uint32{0, uint32(limit + 1), ^uint32(0)} {
			d.PlainLength = length
			if d.Validate(DefaultLimits()) != ErrSize {
				t.Fatal("section byte ceiling bypassed")
			}
		}
	}
}

func TestExitIPv6CodecRoundTrip(t *testing.T) {
	f, view := richView(t)
	f.source.Nodes[0].Functions = Functions{Exit: true, ExitIPv6: true}
	rawSource, err := EncodeSource(f.source, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	decodedSource, err := DecodeSource(rawSource, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !decodedSource.Nodes[0].Functions.Exit || !decodedSource.Nodes[0].Functions.ExitIPv6 {
		t.Fatalf("source round-trip lost ExitIPv6: %+v", decodedSource.Nodes[0].Functions)
	}

	view.Self.Functions = Functions{Exit: true, ExitIPv6: true}
	view.Outbound[0].Rights.Exit = true
	view.Peers[0].ExitIPv6 = true
	rawView, err := EncodeView(view, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	decodedView, err := DecodeView(rawView, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !decodedView.Self.Functions.Exit || !decodedView.Self.Functions.ExitIPv6 || !decodedView.Peers[0].ExitIPv6 {
		t.Fatalf("view round-trip lost ExitIPv6: self=%+v peer=%+v", decodedView.Self.Functions, decodedView.Peers[0])
	}
}
