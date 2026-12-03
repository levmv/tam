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

func TestMobileScopeCodecAndLegacyMigration(t *testing.T) {
	f := testFixture(t, 3)
	ref := func(i int) NodeRef { return f.source.Nodes[i].Identity.Ref() }
	listener := MobileListener{Socket: "/run/tam/mobile.sock", URL: "wss://entry.example.test/mobile"}
	f.source.MobileEntries = []MobileEntry{{Node: ref(0), MobileListener: listener}}
	f.source.MobileClients = []MobileClient{
		{Name: "friend", Entry: ref(0), Exit: ref(1), Mesh: false, Secret: [16]byte{1}, Salt: [16]byte{11}},
		{Name: "home", Entry: ref(0), Mesh: true, Secret: [16]byte{2}, Salt: [16]byte{12}},
		{Name: "paused", Entry: ref(0), Secret: [16]byte{3}, Salt: [16]byte{13}},
		{Name: "phone", Entry: ref(0), Exit: ref(2), Mesh: true, Secret: [16]byte{4}, Salt: [16]byte{14}},
	}
	limits := DefaultLimits()
	rawSource, err := EncodeSource(f.source, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	decodedSource, err := DecodeSource(rawSource, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	if decodedSource.PayloadVersion != SourceVersion || len(decodedSource.MobileClients) != len(f.source.MobileClients) {
		t.Fatalf("unexpected decoded v4 source: %+v", decodedSource)
	}
	for i, want := range f.source.MobileClients {
		if got := decodedSource.MobileClients[i]; got != want {
			t.Fatalf("client %d mismatch: got %+v want %+v", i, got, want)
		}
	}

	// Verify NodeServices v2 mobile round-trip and unchanged tag 0 for DNS-only modules.
	view := f.views[0]
	dnsOnly, err := EncodeNodeServices(NodeServices{DNSAliases: []DNSAlias{{Name: "app.example.net", Node: ref(0)}}}, view, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	if dnsOnly[len(dnsOnly)-1] != 0 {
		t.Fatalf("DNS-only NodeServices did not preserve mobile tag 0: got %d", dnsOnly[len(dnsOnly)-1])
	}
	mobileView := &MobileView{
		MobileListener: listener,
		Verifiers: []MobileVerifier{
			{Salt: [16]byte{11}, Digest: Key{1}, Exit: ref(1), Mesh: false},
			{Salt: [16]byte{12}, Digest: Key{2}, Mesh: true},
			{Salt: [16]byte{13}, Digest: Key{3}},
			{Salt: [16]byte{14}, Digest: Key{4}, Exit: ref(2), Mesh: true},
		},
	}
	rawServices, err := EncodeNodeServices(NodeServices{Mobile: mobileView}, view, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	decodedServices, err := decodeNodeServices(rawServices, view, f.service, limits)
	if err != nil || decodedServices.Mobile == nil || len(decodedServices.Mobile.Verifiers) != len(mobileView.Verifiers) {
		t.Fatalf("NodeServices v2 round-trip failed: %v %+v", err, decodedServices)
	}
	for i, want := range mobileView.Verifiers {
		if got := decodedServices.Mobile.Verifiers[i]; got != want {
			t.Fatalf("verifier %d mismatch: got %+v want %+v", i, got, want)
		}
	}

	// Duplicate (Salt, Digest) with differing scope must be rejected.
	dup := *mobileView
	dup.Verifiers = []MobileVerifier{
		{Salt: [16]byte{11}, Digest: Key{1}, Exit: ref(1), Mesh: false},
		{Salt: [16]byte{11}, Digest: Key{1}, Exit: ref(2), Mesh: true},
	}
	if err := validateMobileView(dup, f.service); err != ErrValue {
		t.Fatalf("duplicate verifier credential accepted: %v", err)
	}

	// Reserved flag bits and mobileFlagExit with zero NodeRef must be rejected
	// even when all other fields (Salt, Digest, Secret) are valid.
	validSalt := bytes.Repeat([]byte{7}, 16)
	validDigest := bytes.Repeat([]byte{8}, 32)
	for _, badFlags := range []byte{4, mobileFlagExit} {
		raw, err := encodeBinary(limits.Module, func(w *codecWriter) {
			w.raw([]byte("tmx\x00"))
			w.u16(NodeServicesVersion)
			w.dnsAliases(nil)
			w.u8(2)
			w.mobileListener(listener)
			w.u8(1)
			w.raw(validSalt)
			w.raw(validDigest)
			w.u8(badFlags)
			if badFlags&mobileFlagExit != 0 {
				w.ref(NodeRef{})
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeNodeServices(raw, view, f.service, limits); err != ErrValue {
			t.Fatalf("invalid NodeServices mobile flags %d accepted: %v", badFlags, err)
		}
		rawBadSource, err := encodeBinary(limits.Source, func(w *codecWriter) {
			w.raw([]byte(sourcePayloadMagic))
			w.u16(SourceVersion)
			w.count(len(f.source.Nodes), MaxMembers, false)
			for _, n := range f.source.Nodes {
				w.local(LocalNode{Identity: n.Identity, Name: n.Name, Functions: n.Functions, ExitMaxMbps: n.ExitMaxMbps, Endpoints: n.Endpoints})
				w.u8(uint8(n.ConnectRelays.Mode))
			}
			w.count(0, MaxGroups, false)
			w.dictionary(nil, nil, MaxRules, MaxRuleIntervals)
			w.count(0, MaxRules, false)
			w.count(1, MaxMembers, true)
			w.ref(ref(0))
			w.mobileListener(listener)
			w.count(1, MaxMobileClients, true)
			w.label("phone")
			w.ref(ref(0))
			w.u8(badFlags)
			if badFlags&mobileFlagExit != 0 {
				w.ref(NodeRef{})
			}
			w.raw(validSalt)
			w.raw(bytes.Repeat([]byte{9}, 16))
			w.dnsAliases(nil)
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeSource(rawBadSource, f.service, limits); err != ErrValue {
			t.Fatalf("invalid Source mobile flags %d accepted: %v", badFlags, err)
		}
	}

	// Legacy NodeServices mobile tag 1 migrates entry.Exit + Mesh=true onto every verifier.
	legacyServices, err := encodeBinary(limits.Module, func(w *codecWriter) {
		w.raw([]byte("tmx\x00"))
		w.u16(NodeServicesVersion)
		w.dnsAliases(nil)
		w.u8(1)
		w.mobileListener(listener)
		w.ref(ref(2))
		w.u8(2)
		w.raw(bytes.Repeat([]byte{1}, 16))
		w.raw(bytes.Repeat([]byte{2}, 32))
		w.raw(bytes.Repeat([]byte{3}, 16))
		w.raw(bytes.Repeat([]byte{4}, 32))
	})
	if err != nil {
		t.Fatal(err)
	}
	migratedServices, err := decodeNodeServices(legacyServices, view, f.service, limits)
	if err != nil || migratedServices.Mobile == nil || len(migratedServices.Mobile.Verifiers) != 2 {
		t.Fatalf("legacy NodeServices tag 1 failed: %v %+v", err, migratedServices)
	}
	for i, v := range migratedServices.Mobile.Verifiers {
		if v.Exit != ref(2) || !v.Mesh {
			t.Fatalf("legacy verifier %d did not migrate exit/mesh: %+v", i, v)
		}
	}

	// Legacy Source v3 migrates entry.Exit onto each client with Mesh=true, both
	// directly and inside a signed Document opened with LocalNetworkKey.
	encodeLegacyV3 := func(exit NodeRef, withClient bool) []byte {
		t.Helper()
		raw, err := encodeBinary(limits.Source, func(w *codecWriter) {
			w.raw([]byte(sourcePayloadMagic))
			w.u16(LegacySourceVersion)
			w.count(len(f.source.Nodes), MaxMembers, false)
			for _, n := range f.source.Nodes {
				w.local(LocalNode{Identity: n.Identity, Name: n.Name, Functions: n.Functions, ExitMaxMbps: n.ExitMaxMbps, Endpoints: n.Endpoints})
				w.u8(uint8(n.ConnectRelays.Mode))
			}
			w.count(0, MaxGroups, false)
			w.dictionary(nil, nil, MaxRules, MaxRuleIntervals)
			w.count(0, MaxRules, false)
			w.count(1, MaxMembers, true)
			w.ref(ref(0))
			w.ref(exit)
			w.mobileListener(listener)
			if withClient {
				w.count(1, MaxMobileClients, true)
				w.label("phone")
				w.ref(ref(0))
				w.raw(bytes.Repeat([]byte{5}, 16))
				w.raw(bytes.Repeat([]byte{6}, 16))
			} else {
				w.count(0, MaxMobileClients, true)
			}
			w.dnsAliases(nil)
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	signWithSource := func(descVersion uint16, sourcePlain []byte) *Document {
		t.Helper()
		body := Body{Service: f.service}
		random := fixtureEntropy(uint64(descVersion)+7, 64*(len(f.views)+1))
		srcCtx := Context{NetID: f.service.NetID, Format: FormatVersion, Version: 1,
			Descriptor: Descriptor{0, KeyHash(f.service.AdminPublic), SourceSection, descVersion, uint32(len(sourcePlain))}}
		srcSec, err := SealSection(srcCtx, f.service.AdminPublic, sourcePlain, random, limits)
		if err != nil {
			t.Fatal(err)
		}
		body.Sections = append(body.Sections, srcSec)
		for _, v := range f.views {
			plain, err := EncodeView(v, f.service, limits)
			if err != nil {
				t.Fatal(err)
			}
			ctx := Context{NetID: f.service.NetID, Format: FormatVersion, Version: 1,
				Descriptor: Descriptor{v.Self.Identity.NodeID, KeyHash(v.Self.Identity.DHPublic), NodeViewSection, PayloadVersion, uint32(len(plain))}}
			sec, err := SealSection(ctx, v.Self.Identity.DHPublic, plain, random, limits)
			if err != nil {
				t.Fatal(err)
			}
			body.Sections = append(body.Sections, sec)
		}
		signed, err := SignDocument(f.network, 1, nil, body, limits)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := ParseDocument(signed, f.service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}

	legacyV3 := encodeLegacyV3(ref(1), true)
	doc := signWithSource(LegacySourceVersion, legacyV3)
	migrated, err := doc.OpenSource(LocalNetworkKey{Network: f.network})
	if err != nil {
		t.Fatal(err)
	}
	if migrated.PayloadVersion != SourceVersion || len(migrated.MobileClients) != 1 ||
		migrated.MobileClients[0].Exit != ref(1) || !migrated.MobileClients[0].Mesh {
		t.Fatalf("legacy v3 source migration failed: %+v", migrated)
	}

	// Descriptor PayloadVersion must match the decrypted body PayloadVersion.
	if _, err := signWithSource(SourceVersion, legacyV3).OpenSource(LocalNetworkKey{Network: f.network}); err != ErrVersion {
		t.Fatalf("mismatched descriptor v4 / body v3 accepted: %v", err)
	}
	if _, err := signWithSource(LegacySourceVersion, rawSource).OpenSource(LocalNetworkKey{Network: f.network}); err != ErrVersion {
		t.Fatalf("mismatched descriptor v3 / body v4 accepted: %v", err)
	}

	// Invalid legacy entry.Exit must be rejected even when no clients are attached.
	badV3 := encodeLegacyV3(NodeRef{NodeID: 99, DHPublic: Key{99}}, false)
	if _, err := DecodeSource(badV3, f.service, limits); err != ErrValue {
		t.Fatalf("invalid legacy v3 entry exit accepted: %v", err)
	}
}
