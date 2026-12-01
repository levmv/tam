package join

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

func FuzzRequest(f *testing.F) {
	node := keys.DeriveNode([32]byte{1, 2, 3})
	defer node.Close()
	id := [16]byte{10, 20, 30, 40}
	plain, err := SignRequest(node, id, [2]netip.AddrPort{})
	if err != nil {
		f.Fatal(err)
	}
	addrs := [2]netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.10:51820"),
		netip.MustParseAddrPort("[2001:db8::10]:51821"),
	}
	withAddrs, err := SignRequest(node, id, addrs)
	if err != nil {
		f.Fatal(err)
	}
	secret := [32]byte{11, 22, 33}
	live := LiveRequest(withAddrs, &secret)
	rawAddrs, err := appendRequestAddresses(nil, addrs)
	if err != nil {
		f.Fatal(err)
	}

	f.Add([]byte(plain))
	f.Add([]byte(withAddrs))
	f.Add([]byte(live))
	f.Add(rawAddrs)
	f.Add([]byte(requestPrefix + "!!!"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > MaxLiveRequest+128 {
			return
		}
		req, err := ParseRequest(string(input))
		if err == nil {
			if req.Hash() == (roster.Key{}) || req.DHPublic == (roster.Key{}) || req.SignPublic == (roster.Key{}) {
				t.Fatalf("ParseRequest returned incomplete request: %+v", req)
			}
		}
		var gotSecret [32]byte
		liveReq, liveErr := ParseLiveRequest(input, &gotSecret)
		if err == nil {
			if liveErr != nil || liveReq != req || gotSecret != ([32]byte{}) {
				t.Fatalf("ParseLiveRequest diverged on public request: %+v, %v", liveReq, liveErr)
			}
		}
		if parsedAddrs, addrErr := parseRequestAddresses(input); addrErr == nil {
			reencoded, err := appendRequestAddresses(nil, parsedAddrs)
			if err != nil || !bytes.Equal(reencoded, input) {
				t.Fatalf("non-canonical request addresses: %x -> %x (%v)", input, reencoded, err)
			}
		}
	})
}

func FuzzBootstrapAndInvite(f *testing.F) {
	network := keys.DeriveNetwork([32]byte{9, 8, 7})
	defer network.Close()
	peer := keys.DeriveNode([32]byte{4, 5, 6})
	defer peer.Close()

	minimal := Bootstrap{
		PeerID:  1,
		PeerKey: roster.Key(peer.DHPublic()),
		DialTo:  netip.MustParseAddrPort("192.0.2.1:50000"),
	}
	dual := Bootstrap{
		PeerID:       1,
		PeerKey:      roster.Key(peer.DHPublic()),
		DialTo:       netip.MustParseAddrPort("192.0.2.1:50000"),
		DialToAlt:    netip.MustParseAddrPort("[2001:db8::1]:50001"),
		ListenAt:     netip.MustParseAddrPort("[2001:db8::2]:40001"),
		TCPDialTo:    netip.MustParseAddrPort("192.0.2.1:50002"),
		TCPDialToAlt: netip.MustParseAddrPort("[2001:db8::1]:50003"),
		Envelopes: [2]BootstrapEnvelope{
			{Local: envelope.Secret{2}, Peer: envelope.Secret{3}},
			{Local: envelope.Secret{4}, Peer: envelope.Secret{5}},
		},
		TCPEnvelope:    envelope.Secret{6},
		TCPEnvelopeAlt: envelope.Secret{7},
	}
	invite, err := SignInvite(network, Invite{
		RequestHash: roster.Key{1, 2, 3},
		NodeID:      2,
		Anchor:      roster.Revision{Version: 4, Hash: roster.Key{7, 8, 9}},
		Bootstrap:   dual,
	})
	if err != nil {
		f.Fatal(err)
	}
	deliverySecret := [32]byte{11, 22, 33}
	delivery, err := SealDelivery(invite, &deliverySecret)
	if err != nil {
		f.Fatal(err)
	}

	f.Add(minimal.appendTo(nil))
	f.Add(dual.appendTo(nil))
	f.Add([]byte(invite))
	f.Add(delivery)
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > MaxDeliveryBytes+128 {
			return
		}
		if b, err := parseBootstrap(input); err == nil {
			if !b.valid() {
				t.Fatalf("parseBootstrap returned invalid bootstrap: %+v", b)
			}
			if got := b.appendTo(nil); !bytes.Equal(got, input) {
				t.Fatalf("non-canonical bootstrap encoding: %x -> %x", input, got)
			}
		}
		if inv, err := VerifyInvite(string(input)); err == nil {
			if err := inv.Validate(); err != nil {
				t.Fatalf("VerifyInvite returned invalid invite: %v", err)
			}
		}
		_, err := OpenDelivery(nil, input, &deliverySecret)
		if len(input) <= chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || len(input) > MaxDeliveryBytes {
			if !errors.Is(err, ErrInvite) {
				t.Fatalf("out-of-range delivery (%d bytes) returned %v, want ErrInvite", len(input), err)
			}
		}
	})
}
