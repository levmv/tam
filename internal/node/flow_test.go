package node

import (
	"bytes"
	"testing"

	"tam/internal/ipcheck"
	"tam/internal/wire"
)

func TestLocalDataAuthenticatesItsFlowLabel(t *testing.T) {
	n, link, end, _, _ := unitE2E(t)
	ip := unitOutboundIP(t, n)
	_, key, ok := ipcheck.CheckFlow(ip)
	if !ok {
		t.Fatal("invalid DATA fixture")
	}
	want := n.sessions.flow.label(&key)
	if want == 0 {
		t.Fatal("the fixture needs a nonzero label to detect a missing wire field")
	}
	b, ok := n.env.Pool.Acquire()
	if !ok {
		t.Fatal("no buffer for DATA")
	}
	b = b.Window(0, len(ip))
	copy(b.Bytes(), ip)
	var out []Action
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	defer releaseActions(out)
	for _, a := range out {
		if a.Kind != Send {
			continue
		}
		raw := a.Packet.Buffer.Bytes()
		m, err := wire.DecodeLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		if m.Kind != wire.KindData {
			continue
		}
		plain, err := link.Receive.Open(make([]byte, 0, len(m.Payload)), m.Counter, raw[:wire.LinkHeaderSize], m.Payload)
		if err != nil {
			t.Fatal(err)
		}
		f, err := wire.DecodeFrame(plain)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type == wire.TypeData {
			if body := openUnitE2E(t, end, plain); f.Flow != want || !bytes.Equal(body, ip) {
				t.Fatalf("DATA flow %d, want %d, or IP payload changed", f.Flow, want)
			}
			return
		}
	}
	t.Fatal("local DATA did not leave the engine")
}

func TestFlowHashMatchesSipHashVector(t *testing.T) {
	// Reference SipHash-2-4 vector for the exact flow key length.
	var secret [16]byte
	var message ipcheck.FlowKey
	for i := range secret {
		secret[i] = byte(i)
	}
	for i := range message {
		message[i] = byte(i)
	}
	const want uint64 = 0x9abfd8766a33735c
	if got := newSipState(&secret).sum(&message); got != want {
		t.Fatalf("SipHash of %d bytes = %016x, want %016x", len(message), got, want)
	}
}
