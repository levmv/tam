package node

import (
	"bytes"
	"testing"

	"tam/internal/session/noise"
	"tam/internal/testnet"
	"tam/internal/wire"
)

// The remote side uses real Noise and wire codecs, while tests control the
// order of packet arrival, write completion and semantic payload validation.
func unitE2EResponse(t testing.TB, n *Node, a *e2eAttempt, epoch uint64, tag byte, change func(*wire.RespPayload)) ([]byte, *noise.Keys) {
	t.Helper()
	f, err := testnet.New([32]byte{87}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	private, err := f.Nodes[1].DHPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	h, err := noise.New(noise.Config{Context: noise.Context{NetID: [16]byte(n.sessions.pins.NetID), Layer: noise.E2E, InitiatorID: 1, ResponderID: 2}, LocalPrivate: private, Random: bytes.NewReader(bytes.Repeat([]byte{tag}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Abort()
	m, err := wire.DecodeHandshake(a.init[wire.FrameHeaderSize:], false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = h.Read(m.Noise); err != nil {
		t.Fatal(err)
	}
	p := wire.RespPayload{SelectedVersion: wire.Version, SenderIndex: 765 + uint32(tag), ReceiverIndex: a.index, BootEpoch: epoch}
	if change != nil {
		change(&p)
	}
	var body [20]byte
	if _, err := wire.EncodeRespPayload(body[:], p); err != nil {
		t.Fatal(err)
	}
	message, keys, err := h.Write(make([]byte, 0, wire.NoiseRespSize), body[:])
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 8+wire.NoiseRespSize)
	_, err = wire.EncodeHandshake(response, wire.Handshake{SenderIndex: 765 + uint32(tag), ReceiverIndex: a.index, Noise: message}, true)
	if err != nil {
		t.Fatal(err)
	}
	return response, keys
}

func startUnitE2E(t testing.TB) (*Node, *noise.Keys, *linkState, *peerState, []Action) {
	t.Helper()
	n, remote, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, remote, l)
	p := l.peer
	n.sessions.ensureE2E(p).recoveryNeeded = true
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	if p.e2e.pending == nil {
		t.Fatal("E2E did not start")
	}
	return n, remote, l, p, out
}

func openUnitE2E(t testing.TB, keys *noise.Keys, frame []byte) []byte {
	t.Helper()
	f, err := wire.DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.DecodeProtected(f.Body, f.Type)
	if err != nil {
		t.Fatal(err)
	}
	var aad [wire.FrameAADSize]byte
	wire.CopyFrameAAD(&aad, frame)
	plain, err := keys.Receive.Open(make([]byte, 0, len(m.Ciphertext)), m.Counter, aad[:], m.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func remoteE2EFrame(t testing.TB, keys *noise.Keys, index uint32, typ wire.Type, body []byte) []byte {
	t.Helper()
	counter, err := keys.Send.NextCounter()
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, wire.FrameHeaderSize+wire.ProtectedHeaderSize, wire.FrameHeaderSize+wire.ProtectedHeaderSize+len(body)+wire.TagSize)
	if err := wire.EncodeHeader(raw, wire.Header{Type: typ, TTL: 8, Src: 2, Dst: 1}); err != nil {
		t.Fatal(err)
	}
	if err := wire.EncodeProtectedHeader(raw[wire.FrameHeaderSize:], index, counter); err != nil {
		t.Fatal(err)
	}
	var aad [wire.FrameAADSize]byte
	wire.CopyFrameAAD(&aad, raw)
	raw, err = keys.Send.Seal(raw, counter, aad[:], body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func injectE2E(t testing.TB, n *Node, link *noise.Keys, l *linkState, frame []byte, out *[]Action) {
	t.Helper()
	f, err := wire.DecodeFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	// Rewrap with a fresh link nonce so E2E replay is tested independently.
	raw := remoteLinkFrame(t, link, l.current.index, f.Type, f.Body)
	injectLink(n, n.now, unitAddress(0), unitAddress(1), raw, out)
}

func confirmUnitE2E(t testing.TB, n *Node, link *noise.Keys, l *linkState, tag byte) *noise.Keys {
	t.Helper()
	a := l.peer.e2e.pending
	if a == nil {
		t.Fatal("missing E2E attempt")
	}
	response, remote := unitE2EResponse(t, n, a, l.peer.epoch, tag, nil)
	var out []Action
	injectLink(n, n.now, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, response), &out)
	releaseActions(out)
	out = nil
	injectE2E(t, n, link, l, remoteE2EFrame(t, remote, a.index, wire.TypeE2EConfirm, []byte{1, 0, 0, 0}), &out)
	releaseActions(out)
	if status := n.E2E(2); !status.Confirmed || status.Index != a.index {
		t.Fatal("E2E did not confirm", status)
	}
	return remote
}

func unitE2E(t testing.TB) (*Node, *noise.Keys, *noise.Keys, *linkState, *peerState) {
	t.Helper()
	n, link, l, p, out := startUnitE2E(t)
	releaseActions(out)
	remote := confirmUnitE2E(t, n, link, l, 77)
	return n, link, remote, l, p
}

func remoteE2EInit(t testing.TB, n *Node, epoch uint64, seq uint32, tag byte) ([]byte, *noise.Handshake) {
	t.Helper()
	f, err := testnet.New([32]byte{87}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	private, err := f.Nodes[1].DHPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	h, err := noise.New(noise.Config{Context: noise.Context{NetID: [16]byte(n.sessions.pins.NetID), Layer: noise.E2E, InitiatorID: 2, ResponderID: 1}, Initiator: true, LocalPrivate: private, PeerPublic: n.env.Keys.DHPublic(), Random: bytes.NewReader(bytes.Repeat([]byte{tag}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Abort)
	var payload [20]byte
	if _, err := wire.EncodeInitPayload(payload[:], wire.InitPayload{MinVersion: wire.Version, MaxVersion: wire.Version, SenderIndex: 879, BootEpoch: epoch, InitSeq: seq}); err != nil {
		t.Fatal(err)
	}
	message, _, err := h.Write(make([]byte, 0, wire.NoiseInitSize), payload[:])
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, wire.FrameHeaderSize+4+len(message))
	if err := wire.EncodeHeader(frame, wire.Header{Type: wire.TypeE2EInit, TTL: 8, Src: 2, Dst: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.EncodeHandshake(frame[wire.FrameHeaderSize:], wire.Handshake{SenderIndex: 879, Noise: message}, false); err != nil {
		t.Fatal(err)
	}
	return frame, h
}

func unitOutboundIP(t testing.TB, n *Node) []byte {
	t.Helper()
	source, _ := n.sessions.pins.Address(1, false, false)
	dest, _ := n.sessions.pins.Address(2, false, false)
	return testnet.UDPPacket(source, dest, 64)
}
