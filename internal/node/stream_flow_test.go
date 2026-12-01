package node

import (
	"errors"
	"testing"

	"tam/internal/roster"
	"tam/internal/wire"
)

func streamFlowFixture() (*sessionEngine, *linkState) {
	s := NewAcceptedTCP(unitAddress(0))
	l := &linkState{peer: &peerState{identity: roster.Identity{NodeID: 2}}, slot: tcpSlot, stream: s,
		current: &linkGeneration{rtt: Second / 20, addressOK: true, mtuOK: true, remoteRevision: Revision{Version: 1}}}
	s.link = l
	return &sessionEngine{node: &Node{now: Second, sessionDeadline: Never, env: Env{StreamWindowCap: streamWindow}}, self: 1, policy: &Policy{}}, l
}

func ackStream(t *testing.T, e *sessionEngine, l *linkState, bytes uint64) bool {
	t.Helper()
	var body [wire.LinkAckSize]byte
	if _, err := wire.EncodeLinkAck(body[:], bytes); err != nil {
		t.Fatal(err)
	}
	return e.receiveStreamAck(l, wire.Header{Type: wire.TypeLinkAck, Src: 2, Dst: 1, TTL: 1}, body[:], e.node.now)
}

func TestStreamAckCanPrecedeWriterCompletion(t *testing.T) {
	e, l := streamFlowFixture()
	f := &l.stream.flow
	op := OpID{Instance: 1, Seq: 1}
	e.registerStreamWrite(l, op, wire.TypeData, 1280)
	if ackStream(t, e, l, 1281) || f.acked != 0 {
		t.Fatal("ACK advanced beyond the bytes admitted to the writer")
	}
	e.node.now += Second / 10
	if !ackStream(t, e, l, 1280) || f.acked != f.sent || streamWriterReady(l) {
		t.Fatal("ACK should drain the byte window while the writer still owns its record")
	}
	e.completeStreamWrite(&Event{Op: op, At: Second})
	if !streamWriterReady(l) || f.deadline(true) != Never {
		t.Fatal("successful completion did not release the writer or left a timer armed")
	}
	if !ackStream(t, e, l, 1) || f.acked != 1280 {
		t.Fatal("duplicate cumulative ACK changed the window")
	}
}

func TestStreamReserveSurvivesRekeyAndReleasesOnClose(t *testing.T) {
	e, l := streamFlowFixture()
	op := OpID{Instance: 1, Seq: 1}
	f := &l.stream.flow
	f.sent = streamWindow
	f.beginProgress(e.node.now, l.current.rtt)
	if e.streamAllows(l, wire.TypeData, 1280) || e.streamAllows(l, wire.TypeControl, 64) ||
		!e.streamAllows(l, wire.TypeLSA, 1280) || !e.streamAllows(l, wire.TypeRoster, 1280) ||
		!e.streamAllows(l, wire.TypeLinkAck, 64) {
		t.Fatal("a full DATA window obstructed service or admitted ordinary traffic")
	}
	e.registerStreamWrite(l, op, wire.TypeRoster, 1280)
	if e.streamReserve != 1280 {
		t.Fatal("service bytes were not charged to the node-wide reserve")
	}
	old := l.stream
	l.current = &linkGeneration{rtt: Second / 15}
	if !ackStream(t, e, l, 640) || l.stream.flow.acked != 640 || e.streamReserve != 640 {
		t.Fatal("ACK progress across rekey lost connection accounting")
	}
	e.releaseStream(l)
	if e.streamReserve != 0 || !old.Closed() {
		t.Fatal("closed stream retained reserve credit")
	}
	l.stream = NewAcceptedTCP(unitAddress(0))
	l.stream.link = l
	newOp := OpID{Instance: 1, Seq: 2}
	e.registerStreamWrite(l, newOp, wire.TypeProbe, 64)
	e.completeStreamWrite(&Event{Op: op, Err: errors.New("late write failure")})
	if l.stream.flow.write != newOp || l.stream.Closed() || l.stream.flow.sent != 0 {
		t.Fatal("completion from the closed connection changed its replacement")
	}
}

func TestStreamControlKeepsSendSlots(t *testing.T) {
	e, l := streamFlowFixture()
	e.node.ops = NewOperations(1)
	for range MaxSendOperations - streamServiceOps {
		if _, err := e.node.ops.Start(SendOperation); err != nil {
			t.Fatal(err)
		}
	}
	if e.streamAllows(l, wire.TypeData, 1280) || !e.streamAllows(l, wire.TypeLinkAck, wire.FrameHeaderSize+wire.LinkAckSize) {
		t.Fatal("bulk traffic could consume an ACK completion slot")
	}
	if _, err := e.node.ops.Start(SendOperation); err != nil {
		t.Fatalf("ACK operation cannot access its slot: %v", err)
	}
}

func TestStreamAckDeadlinesSeparateRoutingFromClosure(t *testing.T) {
	e, l := streamFlowFixture()
	op := OpID{Instance: 1, Seq: 1}
	e.registerStreamWrite(l, op, wire.TypeData, 1280)
	e.completeStreamWrite(&Event{Op: op, At: e.node.now})
	s := l.stream
	if !e.usable(l) {
		t.Fatal("initial stream should be usable")
	}
	e.node.now = s.flow.early
	e.expireStream(l)
	if e.usable(l) || s.Closed() || !e.streamAllows(l, wire.TypeProbe, 128) {
		t.Fatal("early ACK timeout should suspend routing and preserve service")
	}
	s.flow.probeReplies = 3
	s.flow.maybeRecover(e.node.now)
	if e.usable(l) {
		t.Fatal("probes replaced missing ACK progress")
	}
	if !ackStream(t, e, l, 640) || !e.usable(l) || s.flow.hard <= 4*Second {
		t.Fatal("new byte progress after valid probes did not restart the deadlines")
	}
	e.node.now = s.flow.hard
	e.expireStream(l)
	if !s.Closed() || l.stream != nil {
		t.Fatal("hard ACK deadline left the old stream open")
	}
}

func TestStreamCountsAuthenticatedFrameBeforeE2ERejection(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	s := NewAcceptedTCP(unitAddress(0))
	s.link, l.stream, l.slot = l, s, tcpSlot
	body := make([]byte, wire.ProtectedHeaderSize+wire.TagSize+1)
	// The inner E2E KeyID is zero, so the authenticated link frame will fail
	// E2E validation after it has consumed one position in the byte count.
	raw := remoteLinkFrame(t, keys, l.current.index, wire.TypeData, body)
	incoming := func() {
		t.Helper()
		b, ok := n.env.Pool.Acquire()
		if !ok {
			t.Fatal("packet buffer unavailable")
		}
		b = b.Window(0, len(raw))
		copy(b.Bytes(), raw)
		var out []Action
		n.sessions.receive(Event{Kind: ReceiveStream, Packet: Packet{Stream: s, Buffer: b, Local: unitAddress(0), Remote: unitAddress(1)}}, &out)
		releaseActions(out)
	}
	incoming()
	want := uint64(wire.FrameHeaderSize + len(body))
	if s.flow.received != want || n.Status().Counters.StreamBytesReceived != want || n.Status().Counters.DataReceived != 0 {
		t.Fatal("E2E rejection discarded authenticated link progress or delivered a packet")
	}
	incoming()
	if !s.Closed() || n.Status().Counters.StreamBytesReceived != want {
		t.Fatal("replayed frame was counted twice or left its stream open")
	}
}
