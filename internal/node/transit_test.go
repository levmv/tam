package node

import (
	"bytes"
	"testing"

	"tam/internal/roster"
	"tam/internal/routing"
	"tam/internal/wire"
)

func TestTransitMovesChargeAndKeepsProtectedBytes(t *testing.T) {
	n, remote, hop := confirmedUnitLink(t)
	confirmUnitMTU(t, n, remote, hop)
	e := n.sessions
	e.lsa = newLSAExchange(e)
	e.lsa.authors[1].Relay = true
	e.lsa.authors[2].Identity = hop.peer.identity
	e.lsa.authors[3].Identity = roster.Identity{NodeID: 3, SignPublic: roster.Key{30}}
	e.routes = &meshRoutes{calculating: &routing.Graph{}}
	oldHop := &linkState{}
	oldHopID := uint8(4)
	e.routes.table[3] = routing.NextHop{NodeID: oldHopID}
	e.routes.links[oldHopID] = oldHop

	enqueue := func(at Time, value byte) []byte {
		t.Helper()
		body := bytes.Repeat([]byte{value}, wire.ProtectedHeaderSize+wire.TagSize+1)
		h := wire.Header{Type: wire.TypeData, TTL: 2, Src: 2, Dst: 3, Flow: 123}
		b, ok := n.env.Pool.Acquire()
		if !ok {
			t.Fatal("missing input buffer")
		}
		b = b.Window(0, wire.LinkHeaderSize+wire.FrameHeaderSize+len(body)+wire.TagSize)
		frame := b.Bytes()[wire.LinkHeaderSize : b.Len()-wire.TagSize]
		if _, err := wire.EncodeFrame(frame, wire.Frame{Header: h, Body: body}); err != nil {
			t.Fatal(err)
		}
		want := bytes.Clone(frame)
		want[1] = 1
		n.now = at
		var out []Action
		if f, err := wire.DecodeFrame(frame); err != nil || !e.receiveTransit(hop, Packet{Buffer: b}, f, at, &out) || len(out) != 0 {
			t.Fatalf("transit packet was not queued: %v, sends=%d", err, len(out))
		}
		return want
	}

	want := [][]byte{enqueue(Second/10, 77), enqueue(Second/5, 88)}
	q := e.data.byLink[oldHop]
	if q == nil || q.usage.packets != 2 || e.queuedPackets != 2 {
		t.Fatal("packets waiting for the replacement were not charged to the original link")
	}
	e.routes.calculating = nil
	e.routes.table[3] = routing.NextHop{NodeID: 2}
	e.routes.links[2] = hop
	var out []Action
	e.moveData(&out)
	if e.data.byLink[hop].usage.packets != 2 {
		t.Fatal("both packets should have moved to the backup")
	}
	// Switch back while a newer packet of the same flow arrives on the
	// original route. It must follow both packets already in the queue.
	*oldHop = *hop
	e.routes.table[3] = routing.NextHop{NodeID: oldHopID}
	want = append(want, enqueue(3*Second/10, 101))
	e.markDataRoutesChanged()
	e.driveData(&out)
	if len(out) != len(want) {
		t.Fatalf("wanted %d forwarded packets, got %d", len(want), len(out))
	}
	for i, a := range out {
		raw := a.Packet.Buffer.Bytes()
		m, err := wire.DecodeLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := remote.Receive.Open(m.Payload[:0], m.Counter, raw[:wire.LinkHeaderSize], m.Payload)
		if err != nil || !bytes.Equal(got, want[i]) || a.Expires != packetLifetime+Time(i+1)*Second/10 {
			t.Fatalf("forwarding altered bytes, order or deadline for packet %d: %v, expires %d", i, err, a.Expires)
		}
		a.Packet.Buffer.Release()
	}
	if len(e.data.links) != 0 || len(e.data.byLink) != 0 || e.queuedPackets != 0 || n.env.Pool.InUse() != 0 {
		t.Fatal("forwarding kept a packet or a charge")
	}

	e.routes.table[3] = routing.NextHop{NodeID: oldHopID}
	oldHop.current = nil
	e.routes.calculating = &routing.Graph{}
	enqueue(Second/2, 99)
	e.lsa.authors[3].Identity.SignPublic[0]++
	out = nil
	e.driveData(&out)
	if len(out) != 0 || e.queuedPackets != 0 || n.env.Pool.InUse() != 0 {
		t.Fatal("queued packet survived replacement of its target identity")
	}
}

func TestLocalReadyQueuesShareEgressQuota(t *testing.T) {
	env, _ := nodePolicy(t, 1, 0)
	e := &sessionEngine{node: &Node{env: env}, self: 1, policy: &Policy{}}
	a := &peerState{identity: roster.Identity{NodeID: 2}, e2e: &e2eSession{current: &e2eGeneration{}}}
	b := &peerState{identity: roster.Identity{NodeID: 3}, e2e: &e2eSession{current: &e2eGeneration{}}}
	e.peers[2], e.peers[3] = a, b
	ready := func(p *peerState) *linkState {
		return &linkState{peer: p, current: &linkGeneration{addressOK: true, mtuOK: true, remoteRevision: Revision{Version: 1}}}
	}
	first, second := ready(a), ready(b)
	a.selectedLink, b.selectedLink = first, second
	var out []Action
	for _, p := range []*peerState{a, b} {
		for i := range 40 {
			packet, ok := env.Pool.Acquire()
			if !ok {
				t.Fatal("input pool exhausted")
			}
			e.queuePacket(p, queuedPacket{buffer: packet.Window(0, 64), at: Time(i), typ: wire.TypeData}, &out)
		}
		e.promoteQueuedData(p)
	}
	b.selectedLink = first
	e.moveData(&out)
	q := e.data.byLink[first]
	if b.e2e.readyData.packets != maxPeerReady-40 || e.data.byLink[second] != nil || q.usage.packets != maxPeerReady {
		t.Fatal("move did not check the shared local-source quota")
	}
	for i := range maxPeerReady - 40 {
		p := q.byPeer[0]
		f := p.byFlow[dataFlowKey{source: 1, target: 3}]
		got := e.popData(q, p, f, false)
		got.buffer.Release()
		if got.at != Time(i) {
			t.Fatal("move changed FIFO order or packet age")
		}
	}
	e.dropQueue(a)
	if e.data.byLink[first] != nil || e.readyPackets != 0 || e.queuedPackets != 0 || env.Pool.InUse() != 0 {
		t.Fatal("dropping queued packets retained a charge or lease")
	}
}
