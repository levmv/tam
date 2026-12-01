package join

import (
	"errors"
	"net/netip"
	"testing"

	"tam/internal/acl"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
)

func TestIssueRequiresAdmittedReadyPeer(t *testing.T) {
	f, err := testnet.New([32]byte{63}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i, address := range []string{"192.0.2.1:40000", "192.0.2.2:40000"} {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen: netip.MustParseAddrPort("0.0.0.0:40000"), Addresses: []netip.AddrPort{netip.MustParseAddrPort(address)},
			Envelope: envelope.KeySet{Current: envelope.Secret{byte(i + 1)}}}}
	}
	views := func() (roster.NodeView, roster.NodeView) {
		t.Helper()
		p, err := acl.Compile(f.Service, f.Source, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		peer, _ := p.View(1)
		joining, _ := p.View(2)
		return *joining, *peer
	}
	joining, peer := views()
	if _, err := ChooseBootstrap(joining, peer); !errors.Is(err, ErrPeerPolicy) {
		t.Fatalf("accepted a peer without link admission: %v", err)
	}
	f.Source.Groups[1].Members = []roster.NodeRef{f.Source.Nodes[0].Identity.Ref()}
	joining, peer = views()
	if len(joining.Outbound) != 0 || len(joining.Dial) != 0 {
		t.Fatal("the joining node has ordinary outbound access")
	}
	if b, err := ChooseBootstrap(joining, peer); err != nil || b.Direction() != Both {
		t.Fatalf("missing bidirectional bootstrap: %v", err)
	} else if err := (Invite{NodeID: joining.Self.Identity.NodeID, Bootstrap: b}).CheckView(joining); err != nil {
		t.Fatalf("the first roster rejected a bootstrap-only address: %v", err)
	}
	f.Source.Nodes[0].Endpoints[0].Addresses = nil
	joining, peer = views()
	if b, err := ChooseBootstrap(joining, peer); err != nil || b.Direction() != Listen {
		t.Fatalf("missing listen bootstrap: %v", err)
	}
	f.Source.Nodes[1].Endpoints[0].Listen = netip.MustParseAddrPort("0.0.0.0:40001")
	translated, other := views()
	if _, err := ChooseBootstrap(translated, other); !errors.Is(err, ErrPeerPolicy) {
		t.Fatalf("issued a listen invitation for a different local port: %v", err)
	}
	text, err := SignRequest(f.Nodes[1], [16]byte{14}, [2]netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRequest(text)
	if err != nil {
		t.Fatal(err)
	}
	approved := roster.Revision{Version: 2, Hash: roster.Key{12}}
	proof := PeerAcceptance{Peer: peer.Self.Identity.Ref()}
	if _, err := Issue(f.Keys, r, approved, joining, peer, proof); !errors.Is(err, ErrPeerPending) {
		t.Fatalf("issued before peer acceptance: %v", err)
	}
	proof.Accepted = approved
	text, err = Issue(f.Keys, r, approved, joining, peer, proof)
	if err != nil {
		t.Fatal(err)
	}
	i, err := ParseInvite(text, r)
	if err != nil || i.Anchor != approved || i.Bootstrap.Direction() != Listen {
		t.Fatalf("issued the wrong invitation: %v", err)
	}
	if i.Bootstrap.Envelopes[0].Local != (envelope.Secret{2}) || i.Bootstrap.Envelopes[0].Peer != (envelope.Secret{1}) {
		t.Fatal("invitation lost the receiving credentials")
	}
	r.SignPublic[0] ^= 1
	if _, err := Issue(f.Keys, r, approved, joining, peer, proof); !errors.Is(err, ErrWrongNode) {
		t.Fatalf("accepted mismatched signing key: %v", err)
	}
}
