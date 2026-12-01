package node

import (
	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/wire"
)

const (
	maxLinkQueuePackets        = 256
	maxLinkQueueBytes          = 256 << 10
	maxTransitControls         = 512
	maxTransitControlBytes     = 512 << 10
	maxPeerTransitControls     = 32
	maxPeerTransitControlBytes = 32 << 10
	transitBatch               = 32
)

type transitFrame struct {
	buffer buffer.Buffer // Owns the datagram, with an unsealed inner frame.
	from   *peerState
	source uint8 // Claimed Src, kept separate from the authenticated peer.
	target roster.Identity
	hop    *linkState // Egress quota currently charged to this packet.
	at     Time
}

type queueUsage struct {
	packets, bytes int
}

func (u queueUsage) fits(size, packets, bytes int) bool {
	return u.packets < packets && u.bytes+size <= bytes
}

type transitLane struct {
	from *peerState
	hop  *linkState
}

// The FIFO keeps packets in arrival order when they change outgoing link.
// Its charges move independently of the buffer and its original deadline.
type transitQueue struct {
	items    []transitFrame
	incoming [256]queueUsage
	outgoing map[*linkState]queueUsage
	lanes    map[transitLane]queueUsage
}

type transitState struct {
	control  transitQueue
	service  tokenBucket
	deadline Time
}

func newTransitDataBucket(mbps uint32, now Time) tokenBucket {
	if mbps == 0 {
		return tokenBucket{}
	}
	bytesPerSecond := int64(mbps) * 125_000
	// Allow a millisecond's worth of bytes, bounded between four full
	// messages and one scheduler batch so an idle relay cannot dump a long burst.
	burst := min(max(bytesPerSecond/1000, 4*dataQuantum), transitBatch*dataQuantum)
	return newBucket(int(burst), bytesPerSecond, now)
}

func (e *sessionEngine) transitDataReady() Time {
	now := e.node.now
	if e.transitData.rate == 0 {
		return now
	}
	// Use the same eligibility threshold for every size. A stream of short
	// packets cannot keep draining credit before a full message fits.
	return e.transitData.whenTokens(now, dataQuantum)
}

func (e *sessionEngine) transitDataMayBypassQueue() bool {
	return (e.data == nil || e.data.relay.packets == 0) && e.transitDataReady() <= e.node.now
}

func changeQueueUsage(u queueUsage, size, count int) queueUsage {
	return queueUsage{packets: u.packets + count, bytes: u.bytes + count*size}
}

func (q *transitQueue) chargeLink(item transitFrame, count int) {
	if q.outgoing == nil {
		q.outgoing = make(map[*linkState]queueUsage)
		q.lanes = make(map[transitLane]queueUsage)
	}
	size := item.buffer.Len()
	hop := item.hop
	out := changeQueueUsage(q.outgoing[hop], size, count)
	if out.packets == 0 {
		delete(q.outgoing, hop)
	} else {
		q.outgoing[hop] = out
	}
	lane := transitLane{from: item.from, hop: hop}
	use := changeQueueUsage(q.lanes[lane], size, count)
	if use.packets == 0 {
		delete(q.lanes, lane)
	} else {
		q.lanes[lane] = use
	}
}

func (q *transitQueue) fitsLink(item transitFrame, hop *linkState) bool {
	size := item.buffer.Len()
	use := q.outgoing[hop]
	return use.fits(size, maxLinkQueuePackets, maxLinkQueueBytes) &&
		q.lanes[transitLane{from: item.from, hop: hop}].fits(size, maxPeerReady, maxPeerReadyBytes)
}

func (q *transitQueue) push(e *sessionEngine, item transitFrame) bool {
	size := item.buffer.Len()
	if !e.controlFits(size) || !q.fitsLink(item, item.hop) {
		return false
	}
	from := &q.incoming[item.from.identity.NodeID]
	if !from.fits(size, maxPeerTransitControls, maxPeerTransitControlBytes) {
		return false
	}
	*from = changeQueueUsage(*from, size, 1)
	e.controlQueued = changeQueueUsage(e.controlQueued, size, 1)
	q.chargeLink(item, 1)
	q.items = append(q.items, item)
	e.queuedPackets++
	e.queuedBytes += size
	return true
}

func (q *transitQueue) pop(e *sessionEngine) transitFrame {
	item := q.items[0]
	q.items[0] = transitFrame{}
	q.items = q.items[1:]
	q.chargeLink(item, -1)
	size := item.buffer.Len()
	from := &q.incoming[item.from.identity.NodeID]
	*from = changeQueueUsage(*from, size, -1)
	e.controlQueued = changeQueueUsage(e.controlQueued, size, -1)
	e.queuedPackets--
	e.queuedBytes -= size
	if len(q.items) == 0 {
		q.items = nil
	}
	return item
}

func (e *sessionEngine) canRelay() bool {
	return e.lsa != nil && e.lsa.authors[e.self].Relay
}

func (e *sessionEngine) receiveTransit(l *linkState, packet Packet, f wire.Frame, arrival Time, out *[]Action) bool {
	n := e.node
	if n.now >= After(arrival, packetLifetime) {
		n.status.Counters.QueueExpired++
		return false
	}
	if !e.canRelay() || !n.dataReady() || f.Src == e.self || e.lsa.authors[f.Src].Identity.NodeID == 0 {
		n.status.Counters.Denied++
		return false
	}
	target := e.lsa.authors[f.Dst].Identity
	if target.NodeID == 0 || f.TTL <= 1 {
		n.status.Counters.NoRoute++
		return false
	}
	hop := e.meshLink(f.Dst)
	if hop == nil {
		hop = e.routes.links[e.routes.table[f.Dst].NodeID]
		if hop == nil || e.routes.calculating == nil {
			n.status.Counters.NoRoute++
			return false
		}
	}
	item := transitFrame{buffer: packet.Buffer, from: l.peer, source: f.Src, target: target, hop: hop, at: arrival}
	raw := item.buffer.Bytes()
	raw[wire.LinkHeaderSize+1]-- // TTL is the only mutable byte in the inner frame.
	if f.Type == wire.TypeData {
		if !e.dataBacklog(hop, f.Dst) && e.usable(hop) &&
			(e.transitData.rate == 0 || e.transitDataMayBypassQueue()) && e.sendTransit(item, hop, false, out) ||
			e.enqueueData(hop, dataPacket{buffer: packet.Buffer, from: l.peer, source: f.Src, target: target, flow: f.Flow, at: arrival}) {
			e.markTransitActivity(l)
			return true
		}
		n.status.Counters.QueueFull++
		return false
	}
	if e.transit == nil {
		e.transit = &transitState{service: newBucket(64, 256, n.now), deadline: Never}
	}
	if l.peer.transitService.rate == 0 {
		l.peer.transitService = newBucket(16, 32, n.now)
	}
	queue := &e.transit.control
	if len(queue.items) == 0 && e.usable(hop) && e.transitControlReady(item) <= n.now && e.sendTransit(item, hop, true, out) {
		e.markTransitActivity(l)
		return true
	}
	if !queue.push(e, item) {
		n.status.Counters.QueueFull++
		return false
	}
	e.markTransitActivity(l)
	e.scheduleMaintenance(n.now)
	return true
}

func (e *sessionEngine) transitControlReady(item transitFrame) Time {
	now := e.node.now
	return max(e.transit.service.when(now), item.from.transitService.when(now))
}

// Callers check the appropriate budget before dispatch. Debit it only when
// the writer, link counter and completion slot have all been secured.
func (e *sessionEngine) sendTransit(item transitFrame, l *linkState, control bool, out *[]Action) bool {
	n := e.node
	g := l.current
	raw := item.buffer.Bytes()
	frame := raw[wire.LinkHeaderSize : len(raw)-wire.TagSize]
	typ := wire.Type(frame[0])
	if !e.streamAllows(l, typ, len(frame)) {
		return false
	}
	counter, err := g.keys.Send.NextCounter()
	if err != nil {
		n.status.SessionErr = err
		e.markDown(l)
		return false
	}
	var op OpID
	if l.stream != nil {
		op, err = n.ops.Start(SendOperation)
		if err != nil {
			n.status.Counters.Budget++
			e.wake = min(e.wake, After(n.now, localRetry))
			return false
		}
	}
	if control {
		e.transit.service.take(n.now)
		item.from.transitService.take(n.now)
	} else if e.transitData.rate != 0 && !e.transitData.takeTokens(n.now, len(raw)) {
		panic("node: transit DATA dispatched without credit")
	}
	_ = wire.EncodeLinkDataHeader(raw, g.remoteIndex, counter)
	if _, err := g.keys.Send.Seal(frame[:0], counter, raw[:wire.LinkHeaderSize], frame); err != nil {
		panic("node: validated transit seal failed")
	}
	g.packetsSent++
	l.sent, l.lastSent = true, n.now
	e.markTransitActivity(l)
	e.sendLink(l, typ, len(frame), Action{Kind: Send, Op: op, Expires: min(After(g.born, sendLifetime), After(item.at, packetLifetime)),
		Packet: Packet{Buffer: item.buffer, Local: sendLocal(g.local), Remote: g.endpoint}}, out)
	return true
}

func (e *sessionEngine) markTransitActivity(l *linkState) {
	now := e.node.now
	if !e.active(l) {
		l.activeSince = now
		l.current.nextProbe, l.current.probeUrgent = now, true
		e.scheduleMaintenance(now)
	}
	l.lastUseful, l.useful = now, true
}

func (e *sessionEngine) driveTransit(out *[]Action) {
	r := e.transit
	if r == nil {
		return
	}
	r.deadline = Never
	q := &r.control
	n := e.node
	now := n.now
	for count := 0; count < transitBatch && len(q.items) != 0; count++ {
		item := q.items[0]
		expiry := After(item.at, packetLifetime)
		id := item.target.NodeID
		if now >= expiry {
			q.pop(e).buffer.Release()
			n.status.Counters.QueueExpired++
			continue
		}
		if !e.canRelay() || e.peers[item.from.identity.NodeID] != item.from || e.lsa.authors[id].Identity != item.target ||
			e.lsa.authors[item.source].Identity.NodeID == 0 {
			q.pop(e).buffer.Release()
			n.status.Counters.Denied++
			continue
		}
		hop := e.meshLink(id)
		if !n.dataReady() || hop == nil && e.routes.calculating != nil {
			e.transit.deadline = min(e.transit.deadline, expiry)
			return
		}
		if hop == nil {
			q.pop(e).buffer.Release()
			n.status.Counters.NoRoute++
			continue
		}
		if hop != item.hop {
			if !q.fitsLink(item, hop) {
				q.pop(e).buffer.Release()
				n.status.Counters.QueueFull++
				continue
			}
			q.chargeLink(item, -1)
			item.hop, q.items[0].hop = hop, hop
			q.chargeLink(item, 1)
		}
		if ready := e.transitControlReady(item); now < ready {
			e.transit.deadline = min(e.transit.deadline, ready, expiry)
			return
		}
		stream := hop.stream != nil
		if !e.sendTransit(item, hop, true, out) {
			if !stream {
				q.pop(e).buffer.Release()
				continue
			}
			e.transit.deadline = min(e.transit.deadline, expiry)
			return
		}
		q.pop(e)
	}
	if len(q.items) != 0 {
		e.transit.deadline = min(e.transit.deadline, After(now, routeBatchDelay))
	}
}

func (e *sessionEngine) closeTransit() {
	e.dropData(false, true, 0)
	if r := e.transit; r != nil {
		for len(r.control.items) != 0 {
			r.control.pop(e).buffer.Release()
		}
		e.transit = nil
	}
}
