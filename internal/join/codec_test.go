package join

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"os"
	"testing"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

type fixture struct {
	NodeSecret  string            `json:"node_secret"`
	PeerSecret  string            `json:"peer_secret"`
	NetSecret   string            `json:"net_secret"`
	RequestID   string            `json:"request_id"`
	Request     string            `json:"request"`
	RequestHash string            `json:"request_hash"`
	Extended    string            `json:"request_with_addresses"`
	Addresses   [2]netip.AddrPort `json:"request_addresses"`
	AnchorHash  string            `json:"anchor_hash"`
	Vectors     []struct {
		Address string `json:"address"`
		Invite  string `json:"invite"`
	} `json:"vectors"`
}

func vector(t *testing.T) fixture {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/vectors/join.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestJoinVectors(t *testing.T) {
	f := vector(t)
	node := keys.DeriveNode([32]byte(unhex(t, f.NodeSecret)))
	peer := keys.DeriveNode([32]byte(unhex(t, f.PeerSecret)))
	network := keys.DeriveNetwork([32]byte(unhex(t, f.NetSecret)))
	defer node.Close()
	defer peer.Close()
	defer network.Close()
	requestText, err := SignRequest(node, [16]byte(unhex(t, f.RequestID)), [2]netip.AddrPort{})
	if err != nil || requestText != f.Request {
		t.Fatalf("request differs from the vector: %v", err)
	}
	request, err := ParseRequest(f.Request)
	if err != nil || request.Hash() != roster.Key(unhex(t, f.RequestHash)) {
		t.Fatalf("wrong request hash: %v", err)
	}
	rejectMutations(t, f.Request, requestPrefix, func(s string) error {
		_, err := ParseRequest(s)
		return err
	})
	requestText, err = SignRequest(node, [16]byte(unhex(t, f.RequestID)), f.Addresses)
	if err != nil || requestText != f.Extended {
		t.Fatalf("request with addresses differs from the vector: %v", err)
	}
	parsed, err := ParseRequest(f.Extended)
	if err != nil || parsed.Addresses != f.Addresses {
		t.Fatalf("wrong request addresses: %v, %v", parsed.Addresses, err)
	}
	rejectMutations(t, f.Extended, requestPrefix, func(s string) error {
		_, err := ParseRequest(s)
		return err
	})
	for index, v := range f.Vectors {
		i := Invite{
			RequestHash: request.Hash(), NetPublic: roster.Key(network.SignPublic()), NodeID: 2,
			Anchor:    roster.Revision{Version: 8, Hash: roster.Key(unhex(t, f.AnchorHash))},
			Bootstrap: Bootstrap{PeerID: 1, PeerKey: roster.Key(peer.DHPublic())},
		}
		address := netip.AddrPortFrom(netip.MustParseAddr(v.Address), 50123)
		if index == 0 {
			i.Bootstrap.DialTo = address
		} else {
			i.Bootstrap.ListenAt = address
		}
		text, err := SignInvite(network, i)
		if err != nil || text != v.Invite {
			t.Fatalf("invitation differs from the vector: %v", err)
		}
		if parsed, err := ParseInvite(v.Invite, request); err != nil || parsed != i {
			t.Fatalf("wrong parsed invitation: %v", err)
		}
		rejectMutations(t, v.Invite, invitePrefix, func(s string) error {
			_, err := ParseInvite(s, request)
			return err
		})
	}
}

func TestTwoWayBootstrapCodec(t *testing.T) {
	for _, listen := range []string{"192.0.2.2:40000", "[2001:db8::2]:40001"} {
		t.Run(listen, func(t *testing.T) {
			b := Bootstrap{PeerID: 1, PeerKey: roster.Key{1}, DialTo: netip.MustParseAddrPort("192.0.2.1:50000"), ListenAt: netip.MustParseAddrPort(listen)}
			b.Envelopes[0] = BootstrapEnvelope{Local: envelope.Secret{2}, Peer: envelope.Secret{3}}
			if b.ListenAt.Addr().Is6() {
				b.Envelopes[1] = BootstrapEnvelope{Local: envelope.Secret{4}, Peer: envelope.Secret{5}}
			}
			raw := b.appendTo(nil)
			if parsed, err := parseBootstrap(raw); parsed != b || err != nil {
				t.Fatalf("round trip failed: %v", err)
			}
			if _, err := parseBootstrap(raw[:len(raw)-1]); !errors.Is(err, ErrBootstrap) {
				t.Fatalf("truncated bootstrap: %v", err)
			}
		})
	}
}

func rejectMutations(t *testing.T, text, prefix string, parse func(string) error) {
	t.Helper()
	enc := base64.RawURLEncoding
	raw, err := enc.DecodeString(text[len(prefix):])
	if err != nil {
		t.Fatal(err)
	}
	for offset := range raw {
		raw[offset] ^= 1
		if err := parse(prefix + enc.EncodeToString(raw)); err == nil {
			t.Fatalf("accepted mutation at byte %d", offset)
		}
		raw[offset] ^= 1
	}
	for _, malformed := range []string{text + "=", text + "\n", text[:len(prefix)+4] + "\r\n" + text[len(prefix)+4:]} {
		if err := parse(malformed); err == nil {
			t.Fatal("accepted noncanonical text")
		}
	}
}

func TestPendingResumesSavedRequestAndInvitation(t *testing.T) {
	f := vector(t)
	fs := memfs.New()
	entropy := append(unhex(t, f.NodeSecret), unhex(t, f.RequestID)...)
	p, err := Prepare(fs, bytes.NewReader(entropy), nil)
	if err != nil || p.Request() != f.Request {
		t.Fatalf("prepare: %v", err)
	}
	p.Close()
	fs.Crash()
	p, err = Prepare(fs, nil, nil)
	if err != nil || p.Request() != f.Request {
		t.Fatalf("resume request: %v", err)
	}
	i, err := p.Accept(f.Vectors[0].Invite)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.BootstrapInvitation(); !errors.Is(err, storage.ErrUninitialized) {
		t.Fatalf("started without durable epoch preparation: %v", err)
	}
	p.Close()
	fs.Crash()
	p, err = Prepare(fs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if got, err := p.Invitation(); err != nil || got != i {
		t.Fatalf("resume invitation: %v", err)
	}
	network := keys.DeriveNetwork([32]byte(unhex(t, f.NetSecret)))
	defer network.Close()
	i.Anchor.Version--
	older, err := SignInvite(network, i)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Accept(older); !errors.Is(err, ErrInvite) {
		t.Fatalf("accepted older invitation: %v", err)
	}
	foreign := keys.DeriveNetwork([32]byte{92})
	defer foreign.Close()
	text, err := SignInvite(foreign, i)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Accept(text); !errors.Is(err, ErrInvite) {
		t.Fatalf("changed network trust: %v", err)
	}

	limits := roster.DefaultLimits()
	fs.FailNextWrite(0, memfs.ErrNoSpace)
	if _, _, err := p.OpenStore(limits); !errors.Is(err, memfs.ErrNoSpace) {
		t.Fatalf("initialization did not report write failure: %v", err)
	}
	p.Close()
	fs.Crash()
	p, err = Prepare(fs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	store, target, err := p.OpenStore(limits)
	if err != nil {
		t.Fatalf("could not resume initialization: %v", err)
	}
	if target != nil {
		t.Fatal("new join unexpectedly has a target")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.BootstrapInvitation(); err != nil {
		t.Fatalf("could not load the invitation for boot: %v", err)
	}
	if err := fs.Remove("state"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.OpenStore(limits); !errors.Is(err, storage.ErrUninitialized) {
		t.Fatalf("loss of initialized state allowed a fresh epoch: %v", err)
	}
	if err := fs.Remove(preparationFile); err != nil {
		t.Fatal(err)
	}
	if retry, err := Prepare(fs, bytes.NewReader(entropy), nil); !errors.Is(err, ErrMissingKey) {
		if retry != nil {
			retry.Close()
		}
		t.Fatalf("loss of the prepared key allowed a new identity: %v", err)
	}
}

func TestPendingKeepsFirstAnchorAfterRefreshingInvitation(t *testing.T) {
	f := vector(t)
	files := memfs.New()
	entropy := append(unhex(t, f.NodeSecret), unhex(t, f.RequestID)...)
	pending, err := Prepare(files, bytes.NewReader(entropy), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	first, err := pending.Accept(f.Vectors[0].Invite)
	if err != nil {
		t.Fatal(err)
	}
	network := keys.DeriveNetwork([32]byte(unhex(t, f.NetSecret)))
	defer network.Close()
	updated := first
	updated.Anchor.Version++
	updated.Anchor.Hash[0] ^= 1
	text, err := SignInvite(network, updated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pending.Accept(text); err != nil {
		t.Fatal(err)
	}
	pending.Close()
	files.Crash()
	pending, err = Prepare(files, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.Close()
	current, err := pending.Invitation()
	if err != nil || current != updated {
		t.Fatalf("refresh did not survive restart: %v", err)
	}
	if anchor, err := pending.BootstrapAnchor(current); err != nil || anchor != first.Anchor {
		t.Fatalf("refresh moved the original trust anchor: %v", err)
	}
	if retry, err := pending.Accept(f.Vectors[0].Invite); err != nil || retry != first {
		t.Fatalf("an unverified refresh blocked retrying the original invitation: %v", err)
	}
}

func TestDualStackBootstrapCodecAndValidation(t *testing.T) {
	v4 := netip.MustParseAddrPort("192.0.2.1:50000")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:50001")
	tcp4 := netip.MustParseAddrPort("192.0.2.1:50002")
	tcp6 := netip.MustParseAddrPort("[2001:db8::1]:50003")
	for _, listen := range []netip.AddrPort{{}, netip.MustParseAddrPort("192.0.2.2:40000"), netip.MustParseAddrPort("[2001:db8::2]:40001")} {
		b := Bootstrap{
			PeerID:         1,
			PeerKey:        roster.Key{1},
			DialTo:         v4,
			DialToAlt:      v6,
			ListenAt:       listen,
			Envelopes:      [2]BootstrapEnvelope{{Local: envelope.Secret{2}, Peer: envelope.Secret{3}}, {Local: envelope.Secret{4}, Peer: envelope.Secret{5}}},
			TCPDialTo:      tcp4,
			TCPDialToAlt:   tcp6,
			TCPEnvelope:    envelope.Secret{6},
			TCPEnvelopeAlt: envelope.Secret{7},
		}
		raw := b.appendTo(nil)
		parsed, err := parseBootstrap(raw)
		if err != nil || parsed != b {
			t.Fatalf("dual-stack round trip (listen=%v) failed: parsed=%+v err=%v", listen, parsed, err)
		}
		if _, err := parseBootstrap(raw[:len(raw)-1]); !errors.Is(err, ErrBootstrap) {
			t.Fatalf("truncated dual-stack bootstrap accepted: %v", err)
		}
		if binds := b.Binds(); !binds[0].IsValid() || !binds[1].IsValid() {
			t.Fatalf("expected binds for both families, got %+v", binds)
		}
		if got := b.UDPDials(); got != [2]netip.AddrPort{v4, v6} {
			t.Fatalf("UDPDials = %+v, want [%v %v]", got, v4, v6)
		}
		if got := b.TCPDials(); got != [2]netip.AddrPort{tcp4, tcp6} {
			t.Fatalf("TCPDials = %+v, want [%v %v]", got, tcp4, tcp6)
		}
		if got := b.TCPEnvelopes(); got != [2]envelope.Secret{{6}, {7}} {
			t.Fatalf("TCPEnvelopes = %+v", got)
		}
	}

	// Reject non-canonical or malformed dual-stack bootstrap combinations.
	invalid := []Bootstrap{
		{PeerID: 1, PeerKey: roster.Key{1}, DialToAlt: v6},                                                     // alt without primary
		{PeerID: 1, PeerKey: roster.Key{1}, DialTo: v6, DialToAlt: v4},                                         // reversed family order
		{PeerID: 1, PeerKey: roster.Key{1}, DialTo: v4, DialToAlt: netip.MustParseAddrPort("192.0.2.9:50000")}, // duplicate IPv4
		{PeerID: 1, PeerKey: roster.Key{1}, TCPDialToAlt: tcp6},                                                // TCP alt without primary
		{PeerID: 1, PeerKey: roster.Key{1}, TCPDialTo: tcp6, TCPDialToAlt: tcp4},                               // reversed TCP order
		{PeerID: 1, PeerKey: roster.Key{1}, TCPDialTo: tcp4, TCPEnvelopeAlt: envelope.Secret{9}},               // dangling alt TCP secret
	}
	for idx, b := range invalid {
		if b.valid() {
			t.Errorf("case %d unexpectedly valid: %+v", idx, b)
		}
	}
	// Alt flag bits without their primary bits must fail wire parsing.
	for _, flags := range []byte{bootstrapUDPDialAlt, bootstrapTCPDialAlt, byte(Listen) | bootstrapUDPDialAlt} {
		raw := make([]byte, 34)
		raw[0], raw[1], raw[33] = 1, 1, flags
		if _, err := parseBootstrap(raw); !errors.Is(err, ErrBootstrap) {
			t.Errorf("accepted invalid flag byte %#x: %v", flags, err)
		}
	}
}

func TestChooseBootstrapIncludesBothFamilies(t *testing.T) {
	joiningID := roster.Identity{NodeID: 2, DHPublic: roster.Key{2}, SignPublic: roster.Key{22}}
	peerID := roster.Identity{NodeID: 1, DHPublic: roster.Key{1}, SignPublic: roster.Key{11}}
	v4 := netip.MustParseAddrPort("192.0.2.1:60627")
	v6 := netip.MustParseAddrPort("[2001:db8::1]:39114")
	tcp4 := netip.MustParseAddrPort("192.0.2.1:60627")
	tcp6 := netip.MustParseAddrPort("[2001:db8::1]:39114")
	joining := roster.NodeView{
		Self: roster.LocalNode{
			Identity: joiningID,
			Endpoints: []roster.Endpoint{
				{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:20001"), Envelope: envelope.KeySet{Current: envelope.Secret{10}}},
				{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::]:20002"), Addresses: []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::2]:20002")}, Envelope: envelope.KeySet{Current: envelope.Secret{11}}},
			},
		},
		Admissions: []roster.Admission{{Node: peerID.Ref(), Profiles: []roster.Profile{roster.UDP, roster.TCP}}},
	}
	peer := roster.NodeView{
		Self: roster.LocalNode{
			Identity: peerID,
			Endpoints: []roster.Endpoint{
				{Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:60627"), Addresses: []netip.AddrPort{tcp4}, Envelope: envelope.KeySet{Current: envelope.Secret{30}}},
				{Name: "tcp6", Profile: roster.TCP, Listen: netip.MustParseAddrPort("[::]:39114"), Addresses: []netip.AddrPort{tcp6}, Envelope: envelope.KeySet{Current: envelope.Secret{31}}},
				{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:60627"), Addresses: []netip.AddrPort{v4}, Envelope: envelope.KeySet{Current: envelope.Secret{20}}},
				{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::]:39114"), Addresses: []netip.AddrPort{v6}, Envelope: envelope.KeySet{Current: envelope.Secret{21}}},
			},
		},
		Admissions: []roster.Admission{{Node: joiningID.Ref(), Profiles: []roster.Profile{roster.UDP, roster.TCP}}},
	}
	b, err := DialBootstrap(joining, peer)
	if err != nil {
		t.Fatal(err)
	}
	if b.DialTo != v4 || b.DialToAlt != v6 ||
		b.Envelopes[0] != (BootstrapEnvelope{Local: envelope.Secret{10}, Peer: envelope.Secret{20}}) ||
		b.Envelopes[1] != (BootstrapEnvelope{Local: envelope.Secret{11}, Peer: envelope.Secret{21}}) ||
		b.TCPDialTo != tcp4 || b.TCPDialToAlt != tcp6 ||
		b.TCPEnvelope != (envelope.Secret{30}) || b.TCPEnvelopeAlt != (envelope.Secret{31}) {
		t.Fatalf("unexpected dual-stack bootstrap: %+v", b)
	}
}
