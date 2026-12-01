package node

import (
	"math"
	"testing"

	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/routing"
	"tam/internal/wire"
)

func TestTransitDataBucketRefillsInBytes(t *testing.T) {
	const rate = 125_000
	b := newTransitDataBucket(1, 0)
	if !b.takeTokens(0, 4*wire.MaxLinkMessage) || b.take(0) {
		t.Fatal("a full burst should exhaust the byte budget")
	}
	ready := Time(wire.MaxLinkMessage) * Second / rate
	if got := b.whenTokens(0, wire.MaxLinkMessage); got != ready {
		t.Fatalf("refill takes %d ns, want %d", got, ready)
	}
	if b.takeTokens(ready-1, wire.MaxLinkMessage) || !b.takeTokens(ready, wire.MaxLinkMessage) {
		t.Fatal("byte credit must be available at its exact refill deadline")
	}
	fast := newTransitDataBucket(math.MaxUint32, 0)
	const maxBurst = transitBatch * wire.MaxLinkMessage
	if !fast.takeTokens(0, maxBurst) || !fast.takeTokens(Never-1, maxBurst) || fast.take(Never-1) {
		t.Fatal("a long idle interval must refill only one burst without overflow")
	}
}

func TestDataDRRSharesBytesAcrossAuthenticatedPeers(t *testing.T) {
	pool, err := buffer.NewPool(256, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := sessionEngine{node: &Node{env: Env{Pool: pool}}}
	e.self = 1
	noisy := &peerState{identity: roster.Identity{NodeID: 2}}
	honest := &peerState{identity: roster.Identity{NodeID: 3}}
	ingress := [2]linkState{{peer: noisy, current: &linkGeneration{}}, {peer: noisy, slot: tcpSlot, current: &linkGeneration{}}}
	honestIngress := linkState{peer: honest, current: &linkGeneration{}}
	var hop linkState
	target := roster.Identity{NodeID: 4}
	e.lsa = &lsaExchange{}
	e.lsa.authors[1].Relay = true
	e.lsa.authors[4].Identity = target
	e.routes = &meshRoutes{calculating: &routing.Graph{}}
	e.routes.table[4] = routing.NextHop{NodeID: 4}
	e.routes.links[4] = &hop
	push := func(in *linkState, source uint8, flow uint16, size int) bool {
		t.Helper()
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("pool exhausted")
		}
		e.lsa.authors[source].Identity.NodeID = source
		f := wire.Frame{Header: wire.Header{Type: wire.TypeData, Src: source, Dst: 4, TTL: 2, Flow: flow}}
		var out []Action
		if e.receiveTransit(in, Packet{Buffer: b.Window(0, size)}, f, e.node.now, &out) {
			return true
		}
		b.Release()
		return false
	}
	for i := range maxPeerReady {
		if !push(&ingress[i%2], uint8(5+i), uint16(i), 132) {
			t.Fatal("shared share was exhausted prematurely")
		}
	}
	if push(&ingress[1], 200, 600, 132) {
		t.Fatal("another transport, Src and Flow created an extra share")
	}
	for range 12 {
		if !push(&honestIngress, 3, 17, 1348) {
			t.Fatal("the noisy peer occupied the honest neighbor's share")
		}
	}
	q := e.data.byLink[&hop]
	var sent [4]int
	for q.byPeer[2] != nil && q.byPeer[3] != nil {
		p, f := q.front(true)
		item := e.popData(q, p, f, true)
		sent[p.id] += item.size()
		item.buffer.Release()
		if delta := sent[2] - sent[3]; delta < -2*dataQuantum || delta > 2*dataQuantum {
			t.Fatalf("byte shares diverged while both peers were ready: %d vs %d", sent[2], sent[3])
		}
	}
	if sent[2] == 0 || sent[3] == 0 {
		t.Fatal("a backlogged peer did not get a turn")
	}
	e.dropData(true, true, 0)
	if e.queuedPackets != 0 || pool.InUse() != 0 || len(e.data.byLink) != 0 || e.data.incoming[2] != (queueUsage{}) {
		t.Fatal("dropping a queue retained a charge or a lease")
	}
}

func TestDataCoDelWaitsForPersistentDelay(t *testing.T) {
	var c codelState
	const queued = 50 * Second / 1000
	const backlog = 4 * dataQuantum
	if c.drop(queued, 0, backlog) || c.drop(queued+codelInterval-1, 0, backlog) {
		t.Fatal("CoDel dropped before the interval elapsed")
	}
	const firstDrop = queued + codelInterval
	if !c.drop(firstDrop, 0, backlog) || c.drop(firstDrop+codelInterval-1, 0, backlog) {
		t.Fatal("CoDel did not space drops on the standing queue")
	}
	if !c.drop(firstDrop+codelInterval, 0, backlog) {
		t.Fatal("CoDel did not drop again while the queue stood")
	}
	if c.drop(firstDrop+2*codelInterval, 0, dataQuantum) || c.dropping {
		t.Fatal("CoDel should leave the last packet worth of backlog alone")
	}
}

func TestFullDataQueuesLeavePacketSlotsForControl(t *testing.T) {
	pool, err := buffer.NewPool(64, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := sessionEngine{node: &Node{env: Env{Pool: pool}}}
	p := &peerState{identity: roster.Identity{NodeID: 2}}
	e.peers[2] = p
	get := func() buffer.Buffer {
		t.Helper()
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("buffer reserve exhausted")
		}
		return b.Window(0, 64)
	}
	var hop linkState
	for i := 0; ; i++ {
		if i == pool.Capacity() {
			t.Fatal("unbounded DATA queue")
		}
		b := get()
		if !e.enqueueData(&hop, dataPacket{buffer: b, from: p, target: roster.Identity{NodeID: 3}}) {
			b.Release()
			break
		}
	}
	if e.queuedPackets == 0 || pool.InUse() >= pool.Capacity()/2 {
		t.Fatal("DATA cap did not leave capacity for service and in-flight work")
	}
	var out []Action
	limit := controlQueueLimit(pool.Capacity())
	for range limit + 1 {
		e.queuePacket(p, queuedPacket{buffer: get(), typ: wire.TypeControl}, &out)
	}
	if e.controlQueued.packets != limit || e.node.status.Counters.QueueFull != 1 || pool.InUse() != pool.Capacity()/2 {
		t.Fatal("separate control admission did not respect the pool budget")
	}
	e.dropQueue(p)
	e.dropData(false, true, 0)
	if e.queuedPackets != 0 || e.controlQueued != (queueUsage{}) || pool.InUse() != 0 {
		t.Fatal("queue cleanup left a buffer or a quota charge")
	}
}
