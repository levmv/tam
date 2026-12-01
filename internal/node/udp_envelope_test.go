package node

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"tam/internal/buffer"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

func TestUDPSendChoosesEnvelopeByFrameType(t *testing.T) {
	n, _, link := confirmedUnitLink(t)
	codec, err := envelope.NewDatagram(envelope.Secret{1})
	if err != nil {
		t.Fatal(err)
	}
	next, err := envelope.NewDatagram(envelope.Secret{2})
	if err != nil {
		t.Fatal(err)
	}
	link.envelope = &udpEnvelope{current: codec}
	pool, err := buffer.NewPool(1, envelope.MaxDatagram)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pool.Acquire()
	defer b.Release()
	b = b.Window(0, wire.MaxLinkMessage)
	original := make([]byte, wire.MaxLinkMessage)
	binary.LittleEndian.PutUint32(original, uint32(wire.KindData))
	addr := netip.MustParseAddrPort("192.0.2.1:4242")
	seal := func(typ wire.Type, nonce byte) UDPSend {
		t.Helper()
		copy(b.Bytes(), original)
		var out []Action
		n.sessions.sendLink(link, typ, wire.MaxFrame, Action{Kind: Send, Packet: Packet{Buffer: b, Local: addr}}, &out)
		send := out[0].UDPSend()
		if err := send.Seal(bytes.NewReader(bytes.Repeat([]byte{nonce}, envelope.DatagramNonceSize))); err != nil {
			t.Fatal(err)
		}
		return send
	}
	probe := seal(wire.TypeProbe, 1)
	plain, err := codec.Open(make([]byte, envelope.MaxDatagram), probe.Buffer.Bytes())
	if err != nil || !bytes.Equal(plain, original) {
		t.Fatal("probe lost its full envelope", err)
	}

	send := seal(wire.TypeData, 2)
	record := bytes.Clone(send.Buffer.Bytes())
	if err := send.Seal(nil); err != nil || !bytes.Equal(send.Buffer.Bytes(), record) {
		t.Fatal("retry changed the datagram or required more entropy", err)
	}
	packet := Packet{Buffer: send.Buffer, Local: addr}
	n.sessions.udpEnvelope[familyOf(addr)] = &udpEnvelope{current: next, previous: codec, until: n.now + 1}
	if n.sessions.openUDP(&packet) != udpMaskedData || !bytes.Equal(packet.Buffer.Bytes(), original) {
		t.Fatal("previous mask failed before expiry")
	}
	n.now++
	copy(send.Buffer.Bytes(), record)
	packet.Buffer = send.Buffer
	if n.sessions.openUDP(&packet) != udpInvalidEnvelope {
		t.Fatal("previous mask was accepted at expiry")
	}
}

func TestProtectedPathChargesOuterDatagramBytes(t *testing.T) {
	n, noiseKeys, l := confirmedUnitLink(t)
	codec, err := envelope.NewDatagram(envelope.Secret{8})
	if err != nil {
		t.Fatal(err)
	}
	n.sessions.udpEnvelope[l.family] = &udpEnvelope{current: codec}
	l.envelope = &udpEnvelope{current: codec}

	body := make([]byte, wire.ProbeHeaderSize+16)
	_, err = wire.EncodeProbe(body, wire.Probe{ID: 9, Padding: body[wire.ProbeHeaderSize:]}, false)
	if err != nil {
		t.Fatal(err)
	}
	inner := remoteLinkFrame(t, noiseKeys, l.current.index, wire.TypeProbe, body)
	record, err := codec.Seal(make([]byte, envelope.MaxDatagram), inner, 0,
		bytes.NewReader(bytes.Repeat([]byte{1}, envelope.DatagramNonceSize)))
	if err != nil {
		t.Fatal(err)
	}
	candidate := netip.MustParseAddrPort("203.0.113.8:6000")
	var out []Action
	injectLink(n, n.now, unitAddress(0), candidate, record, &out)
	var count, total int
	collect := func() {
		t.Helper()
		for i := range out {
			a := &out[i]
			if a.Kind != Send || a.Packet.Remote != candidate {
				continue
			}
			random := bytes.NewReader(bytes.Repeat([]byte{byte(count + 2)}, envelope.DatagramNonceSize))
			if err := a.SealUDP(random); err != nil {
				t.Fatal(err)
			}
			count++
			total += a.Packet.Buffer.Len()
		}
		releaseActions(out)
		out = nil
	}
	collect()
	start := n.now
	for i := 1; i < 10; i++ {
		n.Handle(start+Time(i)*3*Second/10, Event{Kind: Tick}, &out)
		collect()
	}
	if total == 0 || total > 3*len(record) {
		t.Fatalf("unverified address received %d bytes after sending %d bytes", total, len(record))
	}
}
