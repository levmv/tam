package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"strconv"
	"testing"

	"tam/internal/keys"
	"tam/internal/session/envelope"
)

type fixture struct {
	network *keys.Network
	nodes   []*keys.Node
	service Service
	source  Source
	views   []NodeView
}

func TestEndpointRotationWindowSurvivesOpeningRoster(t *testing.T) {
	f, client := richView(t)
	const until = 1_800_000_000
	active := envelope.KeySet{Current: envelope.Secret{2}, Previous: envelope.Secret{1}, PreviousUntil: until}
	f.source.Nodes[1].Endpoints[0].Envelope = active
	client.Admissions[0].UDPEnvelope[0] = active
	f.views[0] = client
	raw, doc := fixtureDocument(t, f, 1, nil)

	source, err := doc.OpenSource(LocalNetworkKey{Network: f.network})
	if err != nil || source.Nodes[1].Endpoints[0].Envelope != active {
		t.Fatalf("endpoint keyset did not survive signing: %v", err)
	}
	reopened, err := ParseDocument(raw, f.service.NetPublic, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	own, err := reopened.OpenView(2, f.nodes[1])
	if err != nil || own.Self.Endpoints[0].Envelope != active {
		t.Fatalf("listener keyset did not survive loading: %v", err)
	}
	peer, err := reopened.OpenView(1, f.nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	dial := peer.Admissions[0].UDPEnvelope[0]
	if dial != active || !dial.HasPreviousAt(until-1) || dial.HasPreviousAt(until) || dial.HasPreviousAt(0) {
		t.Fatal("loading changed the former key's deadline")
	}
}

func testFixture(t testing.TB, count int) fixture {
	t.Helper()
	f := fixture{network: keys.DeriveNetwork([32]byte{99}), source: Source{PayloadVersion: SourceVersion}}
	t.Cleanup(f.network.Close)
	f.service = Service{NetID: NetID(f.network.ID()), NetPublic: Key(f.network.SignPublic()), AdminPublic: Key(f.network.AdminPublic()), IPv4: netip.MustParsePrefix("10.77.0.0/24"), IPv6: netip.MustParsePrefix("fd01:2345:6789::/48")}
	for i := 1; i <= count; i++ {
		node := keys.DeriveNode([32]byte{byte(i)})
		t.Cleanup(node.Close)
		identity := Identity{uint8(i), Key(node.DHPublic()), Key(node.SignPublic())}
		name := "host-" + string(rune('a'+i-1))
		if i > 26 {
			name = "host-extra-" + strconv.Itoa(i)
		}
		local := LocalNode{Identity: identity, Name: name, Endpoints: []Endpoint{{Name: "udp4", Profile: UDP, Listen: netip.MustParseAddrPort("0.0.0.0:1234"), Addresses: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 1234)}}}}
		f.nodes = append(f.nodes, node)
		f.service.Members = append(f.service.Members, Member{uint8(i), KeyHash(identity.DHPublic), KeyHash(identity.SignPublic)})
		f.source.Nodes = append(f.source.Nodes, SourceNode{Identity: identity, Name: name, Endpoints: local.Endpoints})
		f.views = append(f.views, NodeView{PayloadVersion: PayloadVersion, Self: local, Names: []Name{{uint8(i), name}}, LSAAuthors: []uint8{uint8(i)}})
	}
	if err := ValidateSource(f.source, f.service); err != nil {
		t.Fatal(err)
	}
	return f
}

// Each revision's test stream has a distinct domain. Consecutive section keys
// and ephemeral inputs also differ; production supplies a continuous CSPRNG.
func fixtureEntropy(version uint64, size int) *bytes.Reader {
	data := make([]byte, 0, size)
	for block := uint64(0); len(data) < size; block++ {
		var input [16]byte
		binary.LittleEndian.PutUint64(input[:8], version)
		binary.LittleEndian.PutUint64(input[8:], block)
		h := sha256.Sum256(input[:])
		data = append(data, h[:]...)
	}
	return bytes.NewReader(data[:size])
}

func fixtureBody(t testing.TB, f fixture, version uint64) Body {
	t.Helper()
	body := Body{Service: f.service}
	random := fixtureEntropy(version, 64*(len(f.views)+1))
	limits := DefaultLimits()
	add := func(recipient, typ uint8, payloadVersion uint16, public Key, plain []byte) {
		t.Helper()
		context := Context{NetID: f.service.NetID, Format: FormatVersion, Version: version, Descriptor: Descriptor{recipient, KeyHash(public), typ, payloadVersion, uint32(len(plain))}}
		section, err := SealSection(context, public, plain, random, limits)
		if err != nil {
			t.Fatal(err)
		}
		body.Sections = append(body.Sections, section)
	}
	plain, err := EncodeSource(f.source, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	add(0, SourceSection, SourceVersion, f.service.AdminPublic, plain)
	for _, view := range f.views {
		plain, err := EncodeView(view, f.service, limits)
		if err != nil {
			t.Fatal(err)
		}
		add(view.Self.Identity.NodeID, NodeViewSection, PayloadVersion, view.Self.Identity.DHPublic, plain)
	}
	return body
}

func fixtureDocument(t testing.TB, f fixture, version uint64, parents []Revision) ([]byte, *Document) {
	t.Helper()
	raw, err := SignDocument(f.network, version, parents, fixtureBody(t, f, version), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	document, err := ParseDocument(raw, Key(f.network.SignPublic()), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return raw, document
}

func TestSignedContainerAndAddressedPayloads(t *testing.T) {
	f := testFixture(t, 2)
	raw, document := fixtureDocument(t, f, 1, nil)
	if !bytes.Equal(raw, documentBytes(t, document)) || document.Revision().Version != 1 {
		t.Fatal("document did not retain signed bytes")
	}
	source, err := document.OpenSource(LocalNetworkKey{Network: f.network})
	if err != nil {
		t.Fatal(err)
	}
	if len(source.Nodes) != 2 || source.Nodes[1].Name != "host-b" {
		t.Fatal("administrative source mismatch")
	}
	for i, node := range f.nodes {
		view, err := document.OpenView(uint8(i+1), node)
		if err != nil || view.Self.Identity != f.views[i].Self.Identity {
			t.Fatalf("addressed view mismatch: %v", err)
		}
		if _, err := document.OpenView(uint8(2-i), node); err == nil {
			t.Fatal("node opened another node's section")
		}
	}
	wrong := keys.DeriveNetwork([32]byte{98})
	defer wrong.Close()
	if _, err := ParseDocument(raw, Key(wrong.SignPublic()), DefaultLimits()); err == nil {
		t.Fatal("wrong network verified document")
	}
	if _, err := document.OpenSource(LocalNetworkKey{Network: wrong}); err == nil {
		t.Fatal("wrong administrative key opened source")
	}
	header := document.HeaderBytes()
	if len(header) != 112 || binary.LittleEndian.Uint16(header[:2]) != 2 || binary.LittleEndian.Uint64(header[2:10]) != 1 || binary.LittleEndian.Uint16(header[10:12]) != 0 || int(binary.LittleEndian.Uint32(header[12:16])) != len(raw)-112 {
		t.Fatal("header byte offsets differ from wire layout")
	}
	if Key(header[16:48]) != Key(sha256.Sum256(raw[112:])) || document.Revision().Hash != Key(sha256.Sum256(header)) {
		t.Fatal("wire hash coverage mismatch")
	}
	public := f.network.SignPublic()
	id := f.network.ID()
	message := append(append([]byte("tam/roster\x00"), id[:]...), header[:48]...)
	if !ed25519.Verify(public[:], message, header[48:]) {
		t.Fatal("wire signature context mismatch")
	}
}

func TestContainerTamperingAndExactLengths(t *testing.T) {
	f := testFixture(t, 1)
	raw, document := fixtureDocument(t, f, 1, nil)
	for _, at := range []int{0, 2, 10, 12, 16, 47, 48, 111, 112, len(raw) - 1} {
		bad := bytes.Clone(raw)
		bad[at] ^= 1
		if _, err := ParseDocument(bad, Key(f.network.SignPublic()), DefaultLimits()); err == nil {
			t.Fatalf("mutated byte %d verified", at)
		}
	}
	for _, data := range [][]byte{nil, raw[:111], raw[:len(raw)-1], append(bytes.Clone(raw), 0), append(document.HeaderBytes(), raw...)} {
		if _, err := ParseDocument(data, Key(f.network.SignPublic()), DefaultLimits()); err == nil {
			t.Fatal("truncated or extended container accepted")
		}
	}
	bad := bytes.Clone(raw)
	binary.LittleEndian.PutUint16(bad[10:12], 65535)
	if _, err := ParseDocument(bad, Key(f.network.SignPublic()), DefaultLimits()); err != ErrSize {
		t.Fatal("excessive parents were not rejected before allocation")
	}
}

func TestLinearHistoryRequiresTheExactParent(t *testing.T) {
	f := testFixture(t, 1)
	_, first := fixtureDocument(t, f, 1, nil)
	_, second := fixtureDocument(t, f, 2, []Revision{first.Revision()})
	_, third := fixtureDocument(t, f, 3, []Revision{second.Revision()})
	chain, err := NewChain(Key(f.network.SignPublic()), Revision{}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Advance(third.HeaderBytes()); err == nil || chain.Tip() != (Revision{}) {
		t.Fatal("larger version bypassed missing history")
	}
	for _, document := range []*Document{first, second, third} {
		if err := chain.Advance(document.HeaderBytes()); err != nil {
			t.Fatal(err)
		}
	}
	if chain.Tip() != third.Revision() {
		t.Fatal("history tip mismatch")
	}
	if err := chain.Advance(second.HeaderBytes()); err == nil || chain.Tip() != third.Revision() {
		t.Fatal("rollback changed history tip")
	}
	branchBody := fixtureBody(t, f, 2)
	branchBody.Sections[0].Ciphertext = bytes.Clone(branchBody.Sections[0].Ciphertext)
	branchBody.Sections[0].Ciphertext[0] ^= 1
	branchRaw, err := SignDocument(f.network, 2, []Revision{first.Revision()}, branchBody, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	branch, err := ParseDocument(branchRaw, Key(f.network.SignPublic()), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := chain.Advance(branch.HeaderBytes()); err == nil {
		t.Fatal("incompatible branch was silently selected")
	}
}

func TestContainerValidityDoesNotHideAnUnusableView(t *testing.T) {
	for _, version := range []uint16{PayloadVersion, PayloadVersion + 1} {
		t.Run(string(rune('a'+version)), func(t *testing.T) {
			f := testFixture(t, 1)
			body := fixtureBody(t, f, 1)
			plain := binary.LittleEndian.AppendUint16([]byte(viewPayloadMagic), PayloadVersion)
			context := Context{NetID: f.service.NetID, Format: FormatVersion, Version: 1, Descriptor: body.Sections[1].Descriptor}
			context.PayloadVersion, context.PlainLength = version, uint32(len(plain))
			section, err := SealSection(context, f.views[0].Self.Identity.DHPublic, plain, fixtureEntropy(71, 64), DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			body.Sections[1] = section
			raw, err := SignDocument(f.network, 1, nil, body, DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			document, err := ParseDocument(raw, Key(f.network.SignPublic()), DefaultLimits())
			if err != nil {
				t.Fatalf("addressed payload failure rejected the common container: %v", err)
			}
			_, err = document.OpenView(1, f.nodes[0])
			if version == PayloadVersion && err != ErrSize || version != PayloadVersion && err != ErrVersion {
				t.Fatalf("unusable view was not reported correctly: %v", err)
			}
		})
	}
}

func TestSourceAndViewCiphertextsAreFreshPerRevision(t *testing.T) {
	f := testFixture(t, 1)
	_, first := fixtureDocument(t, f, 1, nil)
	_, second := fixtureDocument(t, f, 2, []Revision{first.Revision()})
	for _, recipient := range []uint8{0, 1} {
		typ := uint8(NodeViewSection)
		open := func(context Context, section Section) ([]byte, error) {
			private, err := f.nodes[0].DHPrivate()
			if err != nil {
				return nil, err
			}
			defer clear(private[:])
			return OpenSection(context, section, private, DefaultLimits())
		}
		if recipient == 0 {
			typ = SourceSection
			open = func(context Context, section Section) ([]byte, error) {
				limits := DefaultLimits()
				key := LocalNetworkKey{Network: f.network}
				return openSection(context, section, limits, func(_ []byte) ([32]byte, error) {
					return key.OpenSourceKey(context, section.WrappedKey, limits)
				})
			}
		}
		a, err := first.ReadSection(recipient, typ)
		if err != nil {
			t.Fatal(err)
		}
		b, err := second.ReadSection(recipient, typ)
		if err != nil {
			t.Fatal(err)
		}
		if a.WrappedKey == b.WrappedKey || bytes.Equal(a.Ciphertext, b.Ciphertext) {
			t.Fatal("new revision reused encrypted bytes")
		}
		if _, err := open(first.context(a), a); err != nil {
			t.Fatalf("original section did not open with its recipient key: %v", err)
		}
		if _, err := open(second.context(b), a); err == nil {
			t.Fatal("old section opened under new revision")
		}
	}
	a, err := first.OpenView(1, f.nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.OpenView(1, f.nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	left, _ := EncodeView(*a, f.service, DefaultLimits())
	right, _ := EncodeView(*b, f.service, DefaultLimits())
	if !bytes.Equal(left, right) {
		t.Fatal("reencryption changed plaintext settings")
	}
}

func TestClosedKeysCannotOpenOrSignRoster(t *testing.T) {
	f := testFixture(t, 1)
	_, document := fixtureDocument(t, f, 1, nil)
	body := fixtureBody(t, f, 2)
	source, err := EncodeSource(f.source, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, err := EncodeView(f.views[0], f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	plain := []PlainSection{
		{Recipient: 0, Type: SourceSection, PayloadVersion: SourceVersion, Public: f.service.AdminPublic, Plain: source},
		{Recipient: 1, Type: NodeViewSection, PayloadVersion: PayloadVersion, Public: f.views[0].Self.Identity.DHPublic, Plain: view},
	}
	f.network.Close()
	f.nodes[0].Close()
	for _, network := range []*keys.Network{f.network, nil, new(keys.Network)} {
		if source, err := document.OpenSource(LocalNetworkKey{Network: network}); err != keys.ErrClosed || source != nil {
			t.Fatalf("closed key opened source: %v", err)
		}
		if signed, err := SignDocument(network, 2, []Revision{document.Revision()}, body, DefaultLimits()); err != keys.ErrClosed || signed != nil {
			t.Fatalf("closed key signed a document: %v", err)
		}
		random := bytes.NewReader(make([]byte, 128))
		if signed, err := SignPayloads(LocalNetworkKey{Network: network}, 2, []Revision{document.Revision()}, f.service, plain, random, DefaultLimits()); err != keys.ErrClosed || signed != nil {
			t.Fatalf("closed key sealed and signed payloads: %v", err)
		}
		if random.Len() != 128 {
			t.Fatal("closed key consumed sealing randomness before rejection")
		}
	}
	for _, node := range []*keys.Node{f.nodes[0], nil, new(keys.Node)} {
		if view, err := document.OpenView(1, node); err != keys.ErrClosed || view != nil {
			t.Fatalf("closed key opened a view: %v", err)
		}
	}
}

func TestRevokedIdentityIsVisibleWithoutOpeningAnyPayload(t *testing.T) {
	f := testFixture(t, 2)
	_, installed := fixtureDocument(t, f, 1, nil)
	f.service.Members = f.service.Members[1:]
	f.source.Nodes = f.source.Nodes[1:]
	f.views = f.views[1:]
	_, revoked := fixtureDocument(t, f, 2, []Revision{installed.Revision()})
	if _, found := revoked.Service().Member(1); found {
		t.Fatal("revoked identity remained in the signed service list")
	}
	if _, err := revoked.OpenView(1, f.nodes[0]); err == nil {
		t.Fatal("revoked identity retained a mandatory section")
	}
	if err := CheckNetwork(revoked.Service(), installed.Service()); err != nil {
		t.Fatal(err)
	}
}

func TestMissingWrappedKeyIsStructuralButBadKeyIsAddressed(t *testing.T) {
	f := testFixture(t, 1)
	body := fixtureBody(t, f, 1)
	body.Sections[1].WrappedKey = WrappedKey{}
	raw, err := SignDocument(f.network, 1, nil, body, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	document, err := ParseDocument(raw, Key(f.network.SignPublic()), DefaultLimits())
	if err != nil {
		t.Fatal("opaque invalid key rejected the common container")
	}
	if _, err := document.OpenView(1, f.nodes[0]); err != ErrSection {
		t.Fatalf("bad mandatory key did not fail authentication: %v", err)
	}
	encoded, err := encodeBody(body, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	pos := 6 + int(binary.LittleEndian.Uint32(encoded[:4]))
	pos += sectionPrefixBytes + int(body.Sections[0].PlainLength) + 16
	for _, cut := range []int{pos, pos + 40, pos + 119} {
		missing := append(bytes.Clone(encoded[:cut]), encoded[cut+1:]...)
		if _, err := decodeBody(missing, DefaultLimits()); err == nil {
			t.Fatal("truncated section prefix accepted")
		}
	}
}

func TestOptionalUnsupportedModuleDoesNotInvalidateView(t *testing.T) {
	f := testFixture(t, 1)
	f.views[0].Modules = []Module{{Type: NodeServicesSection, PayloadVersion: 77}}
	body := fixtureBody(t, f, 1)
	context := Context{NetID: f.service.NetID, Format: FormatVersion, Version: 1, Descriptor: Descriptor{Recipient: 1, KeyHash: KeyHash(Key(f.nodes[0].DHPublic())), Type: NodeServicesSection, PayloadVersion: 77, PlainLength: 1}}
	module, err := SealSection(context, Key(f.nodes[0].DHPublic()), []byte{255}, fixtureEntropy(77, 64), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body.Sections = append(body.Sections, module)
	raw, err := SignDocument(f.network, 1, nil, body, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	document, err := ParseDocument(raw, Key(f.network.SignPublic()), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, err := document.OpenView(1, f.nodes[0])
	if err != nil || len(view.Modules) != 1 || view.Modules[0].PayloadVersion != 77 {
		t.Fatalf("optional payload poisoned mandatory view: %v", err)
	}
	if _, err := document.ModuleSection(1, view.Modules[0]); err != nil {
		t.Fatal(err)
	}
	declaration := view.Modules[0]
	declaration.PayloadVersion++
	if _, err := document.ModuleSection(1, declaration); err != ErrVersion {
		t.Fatal("incompatible module version was not isolated")
	}
	body.Sections = body.Sections[:2]
	raw, err = SignDocument(f.network, 1, nil, body, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	document, err = ParseDocument(raw, Key(f.network.SignPublic()), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, err = document.OpenView(1, f.nodes[0])
	if err != nil {
		t.Fatalf("missing optional section invalidated the mandatory view: %v", err)
	}
	if _, err := document.ModuleSection(1, view.Modules[0]); err != ErrValue {
		t.Fatal("missing optional section was not reported to its loader")
	}
}

func TestBodyByteBudgetAndOriginalSignedMetadata(t *testing.T) {
	f := testFixture(t, 1)
	body := fixtureBody(t, f, 1)
	limits := DefaultLimits()
	encoded, err := encodeBody(body, limits)
	if err != nil {
		t.Fatal(err)
	}
	limits.Body = len(encoded)
	raw, err := SignDocument(f.network, 1, nil, body, limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseDocument(raw, Key(f.network.SignPublic()), limits); err != nil {
		t.Fatal(err)
	}
	limits.Body--
	if _, err := SignDocument(f.network, 1, nil, body, limits); err != ErrSize {
		t.Fatalf("body exceeded byte budget: %v", err)
	}
	if _, err := ParseDocument(raw, Key(f.network.SignPublic()), limits); err != ErrSize {
		t.Fatal("parser exceeded body byte budget")
	}
	// The authenticated body is retained exactly, and changing even an opaque
	// ciphertext byte is detected before any section is opened.
	document, err := ParseDocument(raw, Key(f.network.SignPublic()), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, documentBytes(t, document)) {
		t.Fatal("parser changed authenticated bytes")
	}
	changed := bytes.Clone(raw)
	changed[len(changed)-1] ^= 1
	if _, err := ParseDocument(changed, Key(f.network.SignPublic()), DefaultLimits()); err != ErrHash {
		t.Fatalf("body corruption: %v", err)
	}

}

func TestHeaderParentOrderingAndCeilings(t *testing.T) {
	f := testFixture(t, 1)
	limits := DefaultLimits()
	parents := make([]Revision, MaxParents)
	for i := range parents {
		parents[i] = Revision{Version: 1, Hash: Key{byte(i + 1)}}
	}
	header := Header{Format: FormatVersion, Version: 2, Parents: parents, BodyLength: 2, BodyHash: Key(sha256.Sum256([]byte(`{}`)))}
	signature, err := f.network.Sign(signatureMessage(Key(f.network.SignPublic()), header.encode()))
	if err != nil {
		t.Fatal(err)
	}
	signed := SignedHeader{Header: header, Signature: signature}
	if len(signed.Bytes()) != MaxHeaderBytes+SignatureSize {
		t.Fatal("maximum header size is inconsistent")
	}
	parsed, err := ParseSignedHeader(signed.Bytes(), Key(f.network.SignPublic()), limits)
	if err != nil || len(parsed.Parents) != MaxParents {
		t.Fatalf("maximum parent count rejected: %v", err)
	}
	for _, mutate := range []func(*Header){
		func(h *Header) { h.Parents = append(h.Parents, Revision{Version: 1, Hash: Key{33}}) },
		func(h *Header) { h.Parents[1] = h.Parents[0] },
		func(h *Header) { h.Parents[0], h.Parents[1] = h.Parents[1], h.Parents[0] },
		func(h *Header) { h.Parents[0].Version = 2 },
		func(h *Header) { h.Version = 3 },
		func(h *Header) { h.Format = 1 },
	} {
		bad := header
		bad.Parents = append([]Revision(nil), header.Parents...)
		mutate(&bad)
		if bad.Validate(limits) == nil {
			t.Fatal("invalid parent set or format accepted")
		}
	}
}
