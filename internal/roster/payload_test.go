package roster

import (
	"bytes"
	"testing"
)

func TestPayloadDictionariesPreserveMeaningAndOwnership(t *testing.T) {
	f := testFixture(t, 2)
	ports := []Interval{{1, 1}, {3, 3}}
	f.source.Rules = []Rule{
		{Source: Selector{Kind: "members"}, Destination: Selector{Kind: "node", Node: new(f.source.Nodes[0].Identity.Ref())}, Rights: Rights{TCP: ports, UDP: ports, Echo: true}},
		{Source: Selector{Kind: "node", Node: new(f.source.Nodes[1].Identity.Ref())}, Destination: Selector{Kind: "members"}, Rights: Rights{TCP: ports, UDP: ports, Echo: true}},
	}
	b, err := EncodeSource(f.source, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	wire, err := decodeSourceRecord(b, SourceVersion, MaxSourceBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire.PortSets) != 1 || len(wire.Rights) != 1 || wire.Rules[0].Rights != wire.Rules[1].Rights {
		t.Fatal("identical source rights were not interned")
	}
	source, err := DecodeSource(b, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	source.Rules[0].Rights.TCP[0][0] = 2
	if source.Rules[1].Rights.TCP[0][0] != 1 || source.Rules[0].Rights.UDP[0][0] != 1 {
		t.Fatal("editing one rule mutated another rule/protocol")
	}
	f, v := richView(t)
	v.Inbound = v.Outbound
	b, err = EncodeView(v, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := decodeViewRecord(b, MaxViewBytes, MaxViewStoredIntervals)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded.Peers) != 1 || len(encoded.PortSets) != 1 || len(encoded.Rights) != 1 || encoded.Peers[0].Inbound != encoded.Peers[0].Outbound {
		t.Fatal("view did not use one peer and shared rights")
	}
	round, err := DecodeView(b, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if round.Inbound[0].Node != v.Inbound[0].Node || !bytes.Equal([]byte(round.Names[1].Name), []byte("host-b")) {
		t.Fatal("dictionary changed peer identity or disclosure")
	}
}

func TestInvalidDictionaryReferencesAndDisclosures(t *testing.T) {
	for name, mutate := range map[string]func(*viewRecord){
		"unknown right":             func(v *viewRecord) { v.Peers[0].Outbound = 2 },
		"unknown ports":             func(v *viewRecord) { v.Rights[0].TCP = 2 },
		"unused right":              func(v *viewRecord) { v.Rights = append(v.Rights, rightRef{Flags: 1}) },
		"unused ports":              func(v *viewRecord) { v.PortSets = append(v.PortSets, []Interval{{80, 80}}) },
		"empty ports":               func(v *viewRecord) { v.PortSets[0] = nil },
		"empty right":               func(v *viewRecord) { v.Rights[0] = rightRef{} },
		"right flags":               func(v *viewRecord) { v.Rights[0].Flags = 128 },
		"profile flags":             func(v *viewRecord) { v.Peers[0].Profiles = 128 },
		"profile without admission": func(v *viewRecord) { v.Peers[0].Admitted = false },
		"reserved author zero":      func(v *viewRecord) { v.LSAAuthors[0] |= 1 },
		"reserved author 255":       func(v *viewRecord) { v.LSAAuthors[31] |= 128 },
		"unknown author":            func(v *viewRecord) { v.LSAAuthors[0] |= 8 },
		"name and dial disclosed to incoming-only peer": func(v *viewRecord) { v.Peers[0].Inbound = v.Peers[0].Outbound; v.Peers[0].Outbound = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			f, v := richView(t)
			wire := viewPayload(v)
			mutate(&wire)
			b, err := encodeViewRecord(wire, MaxViewBytes)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeView(b, f.service, DefaultLimits()); err == nil {
				t.Fatal("invalid wire policy accepted")
			}
		})
	}
}

func TestSharedDictionaryStillCountsEveryIncomingInterval(t *testing.T) {
	f := testFixture(t, 34)
	v := f.views[33]
	var ports []Interval
	for p := uint16(1); p < 256; p += 2 {
		ports = append(ports, Interval{p, p})
	}
	for i, node := range f.source.Nodes[:33] {
		ref := node.Identity.Ref()
		v.Peers = append(v.Peers, Peer{Identity: node.Identity})
		v.Admissions = append(v.Admissions, Admission{Node: ref})
		rights := Rights{TCP: ports, UDP: ports}
		if i == 32 {
			rights = Rights{TCP: []Interval{{300, 300}}}
		}
		v.Inbound = append(v.Inbound, Grant{Node: ref, Rights: rights})
	}
	good := v
	good.Inbound = good.Inbound[:32]
	b, err := EncodeView(good, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeView(b, f.service, DefaultLimits()); err != nil {
		t.Fatal("exact logical interval limit rejected", err)
	}
	bad, err := encodeViewRecord(viewPayload(v), MaxViewBytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeView(bad, f.service, DefaultLimits()); err != ErrSize {
		t.Fatalf("shared references bypassed 8192 limit: %v", err)
	}
}
