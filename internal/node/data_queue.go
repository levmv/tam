package node

import (
	"cmp"
	"slices"

	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/wire"
)

const (
	dataQuantum = wire.MaxLinkMessage
	// Paced transit can accumulate on many links. Leave some queue space
	// for local DATA that can still use those links while credit refills.
	transitLocalReserve = 16
)

// The queue owns the lease until dispatch or discard. Transit already carries
// its E2E counter and decremented TTL. Local DATA stays plaintext until sent.
type dataPacket struct {
	buffer buffer.Buffer
	from   *peerState // Nil for local DATA. Transit is charged to this authenticated identity.
	target roster.Identity
	at     Time
	order  uint64
	flow   uint16
	source uint8
}

func (p dataPacket) size() int {
	if p.from == nil {
		return packetCharge(queuedPacket{buffer: p.buffer})
	}
	return p.buffer.Len()
}

func (p dataPacket) owner() uint8 {
	if p.from != nil {
		return p.from.identity.NodeID
	}
	return 0
}

type dataFlowKey struct {
	source, target uint8
	flow           uint16
}

func (p dataPacket) flowKey() dataFlowKey {
	return dataFlowKey{p.source, p.target.NodeID, p.flow}
}

type dataFlowQueue struct {
	key     dataFlowKey
	packets []dataPacket
	head    int
	credit  int
	turn    bool
	codel   codelState
}

func (f *dataFlowQueue) front() dataPacket { return f.packets[f.head] }
func (f *dataFlowQueue) empty() bool       { return f.head == len(f.packets) }

func (f *dataFlowQueue) push(item dataPacket) {
	if f.head != 0 && len(f.packets) == cap(f.packets) {
		n := copy(f.packets, f.packets[f.head:])
		clear(f.packets[n:])
		f.packets, f.head = f.packets[:n], 0
	}
	f.packets = append(f.packets, item)
	for i := len(f.packets) - 1; i > f.head && f.packets[i-1].order > item.order; i-- {
		f.packets[i], f.packets[i-1] = f.packets[i-1], f.packets[i]
	}
}

type dataPeerQueue struct {
	id           uint8
	usage        queueUsage
	flows        []*dataFlowQueue
	byFlow       map[dataFlowKey]*dataFlowQueue
	next         int
	credit       int
	turn         bool
	priorityUsed bool
	priority     *dataFlowQueue
}

// Each outgoing link uses deficit round robin across authenticated incoming
// peers and the local source, then across flows within each share. A peer
// cannot gain credit by opening more flows or claiming different source IDs.
type dataLinkQueue struct {
	hop    *linkState
	usage  queueUsage
	peers  []*dataPeerQueue
	byPeer map[uint8]*dataPeerQueue
	next   int
}

func (p *dataPeerQueue) front() *dataFlowQueue {
	for {
		f := p.flows[p.next]
		if !f.turn {
			f.credit += dataQuantum
			f.turn = true
		}
		if f.front().size() <= f.credit {
			return f
		}
		f.turn = false
		p.next = (p.next + 1) % len(p.flows)
	}
}

// Credits persist across write completions. While the node-wide relay
// budget refills, local DATA can use the link without moving the peer cursor.
func (q *dataLinkQueue) front(relayReady bool) (*dataPeerQueue, *dataFlowQueue) {
	if !relayReady {
		p := q.byPeer[0]
		if p == nil {
			return nil, nil
		}
		f := p.front()
		if !p.turn || f.front().size() > p.credit {
			p.credit += dataQuantum
			p.turn = true
		}
		return p, f
	}
	for {
		p := q.peers[q.next]
		if !p.turn {
			p.credit += dataQuantum
			p.turn = true
		}
		f := p.front()
		if f.front().size() <= p.credit {
			return p, f
		}
		p.turn = false
		q.next = (q.next + 1) % len(q.peers)
	}
}

type dataScheduler struct {
	links    []*dataLinkQueue
	byLink   map[*linkState]*dataLinkQueue
	next     int
	incoming [256]queueUsage
	targets  [256]int
	relay    queueUsage
	deadline Time
	dirty    bool
}

// Walk backwards so each callback may remove the flow it is visiting.
func (r *dataScheduler) visitFlows(visit func(*dataLinkQueue, *dataPeerQueue, *dataFlowQueue)) {
	for qi := len(r.links) - 1; qi >= 0; qi-- {
		q := r.links[qi]
		for pi := len(q.peers) - 1; pi >= 0; pi-- {
			p := q.peers[pi]
			for fi := len(p.flows) - 1; fi >= 0; fi-- {
				visit(q, p, p.flows[fi])
			}
		}
	}
}

func (e *sessionEngine) dataBacklog(hop *linkState, target uint8) bool {
	r := e.data
	return r != nil && len(r.links) != 0 && (r.byLink[hop] != nil || r.targets[target] != 0)
}

func (e *sessionEngine) markDataRoutesChanged() {
	if e.data != nil {
		e.data.dirty = true
	}
}

func (e *sessionEngine) nextPacketOrder() uint64 {
	e.queueOrder++
	return e.queueOrder
}

func (e *sessionEngine) enqueueData(hop *linkState, item dataPacket) bool {
	size := item.size()
	if !e.dataFits(size) {
		return false
	}
	r := e.data
	if r == nil {
		r = &dataScheduler{byLink: make(map[*linkState]*dataLinkQueue), deadline: Never}
		e.data = r
	}
	paced := item.from != nil && e.transitData.rate != 0
	if paced {
		limit := e.dataQueueLimit()
		reserve := min(transitLocalReserve, limit/8)
		if !r.relay.fits(size, limit-reserve, maxQueuedBytes-reserve*dataQuantum) {
			return false
		}
	}
	owner := item.owner()
	if !r.incoming[owner].fits(size, maxLinkQueuePackets, maxLinkQueueBytes) {
		return false
	}
	q := r.byLink[hop]
	var p *dataPeerQueue
	var peerUse queueUsage
	if q != nil {
		if !q.usage.fits(size, maxLinkQueuePackets, maxLinkQueueBytes) {
			return false
		}
		if paced {
			transit := q.usage
			if local := q.byPeer[0]; local != nil {
				transit.packets -= local.usage.packets
				transit.bytes -= local.usage.bytes
			}
			if !transit.fits(size, maxLinkQueuePackets-transitLocalReserve, maxLinkQueueBytes-transitLocalReserve*dataQuantum) {
				return false
			}
		}
		p = q.byPeer[owner]
		if p != nil {
			peerUse = p.usage
		}
	}
	if item.from == nil {
		local := queueUsage{packets: e.readyPackets, bytes: e.readyBytes}
		if !local.fits(size, maxReadyPackets, maxReadyBytes) {
			return false
		}
	}
	if !peerUse.fits(size, maxPeerReady, maxPeerReadyBytes) {
		return false
	}
	if item.order == 0 {
		item.order = e.nextPacketOrder()
	}
	if q == nil {
		q = &dataLinkQueue{hop: hop, byPeer: make(map[uint8]*dataPeerQueue)}
		r.byLink[hop] = q
		r.links = append(r.links, q)
	}
	if p == nil {
		p = &dataPeerQueue{id: owner, byFlow: make(map[dataFlowKey]*dataFlowQueue)}
		q.byPeer[owner] = p
		q.peers = append(q.peers, p)
	}
	key := item.flowKey()
	f := p.byFlow[key]
	if f == nil {
		f = &dataFlowQueue{key: key}
		p.byFlow[key] = f
		if len(p.flows) != 0 && !p.priorityUsed {
			// A new flow gets an early turn within this peer's credit.
			// Allow another jump only after some regular traffic is sent.
			p.priority, p.priorityUsed = f, true
			p.flows = slices.Insert(p.flows, p.next, f)
		} else {
			p.flows = append(p.flows, f)
		}
	}
	f.push(item)
	e.chargeData(q, p, item, 1)
	e.scheduleMaintenance(e.node.now)
	return true
}

func (e *sessionEngine) enqueueLocalData(p *peerState, hop *linkState, item queuedPacket) {
	if !e.enqueueData(hop, dataPacket{buffer: item.buffer, source: e.self, target: p.identity, at: item.at, order: item.order, flow: item.flow}) {
		item.buffer.Release()
		e.node.status.Counters.QueueFull++
	}
}

func (e *sessionEngine) chargeData(q *dataLinkQueue, p *dataPeerQueue, item dataPacket, delta int) {
	r := e.data
	size := item.size()
	q.usage = changeQueueUsage(q.usage, size, delta)
	p.usage = changeQueueUsage(p.usage, size, delta)
	r.incoming[p.id] = changeQueueUsage(r.incoming[p.id], size, delta)
	r.targets[item.target.NodeID] += delta
	e.queuedPackets += delta
	e.queuedBytes += delta * size
	if item.from == nil {
		e.readyPackets += delta
		e.readyBytes += delta * size
		if target := e.peers[item.target.NodeID]; target != nil && target.identity == item.target && target.e2e != nil {
			s := target.e2e
			s.readyData = changeQueueUsage(s.readyData, size, delta)
		}
	} else if e.transitData.rate != 0 {
		r.relay = changeQueueUsage(r.relay, size, delta)
	}
}

func removeDataTurn[T any](items []*T, item *T, next *int) []*T {
	i := slices.Index(items, item)
	items = slices.Delete(items, i, i+1)
	if i < *next {
		*next--
	}
	if *next >= len(items) {
		*next = 0
	}
	return items
}

func (e *sessionEngine) validData(item dataPacket) bool {
	id := item.target.NodeID
	if item.from == nil {
		p := e.peers[id]
		return p != nil && p.identity == item.target && p.e2e != nil
	}
	return e.canRelay() && e.peers[item.owner()] == item.from && e.lsa.authors[id].Identity == item.target &&
		e.lsa.authors[item.source].Identity.NodeID != 0
}

func (e *sessionEngine) dataHop(item dataPacket) *linkState {
	id := item.target.NodeID
	if item.from == nil {
		p := e.peers[id]
		if p == nil || p.e2e == nil || !e.e2eCanSend(p.e2e) {
			return nil
		}
		return e.routeLink(p)
	}
	return e.meshLink(id)
}

func (p dataPacket) local() queuedPacket {
	return queuedPacket{buffer: p.buffer, at: p.at, typ: wire.TypeData, flow: p.flow, order: p.order}
}

// Reconcile before dequeueing on a changed route. Move only flows whose
// egress has changed. The admission order also sorts them against packets
// already waiting at the new egress.
func (e *sessionEngine) moveData(out *[]Action) {
	r := e.data
	r.dirty = false
	var moved []dataPacket
	r.visitFlows(func(q *dataLinkQueue, p *dataPeerQueue, f *dataFlowQueue) {
		item := f.front()
		if e.validData(item) && e.dataHop(item) == q.hop &&
			(q.hop != nil || item.from == nil || e.routes.calculating != nil) &&
			(item.from != nil || e.e2eCanSend(e.peers[item.target.NodeID].e2e)) {
			return
		}
		for !f.empty() {
			moved = append(moved, e.popData(q, p, f, false))
		}
	})
	slices.SortFunc(moved, func(a, b dataPacket) int { return cmp.Compare(a.order, b.order) })
	for _, item := range moved {
		switch {
		case e.node.now >= After(item.at, packetLifetime):
			e.node.status.Counters.QueueExpired++
		case !e.validData(item):
			e.node.status.Counters.Denied++
		case item.from == nil && !e.e2eCanSend(e.peers[item.target.NodeID].e2e):
			e.queuePacket(e.peers[item.target.NodeID], item.local(), out)
			continue
		default:
			hop := e.dataHop(item)
			if hop == nil && item.from != nil && e.routes.calculating == nil {
				e.node.status.Counters.NoRoute++
			} else if e.enqueueData(hop, item) {
				continue
			} else {
				e.node.status.Counters.QueueFull++
			}
		}
		item.buffer.Release()
	}
}

func (e *sessionEngine) driveData(out *[]Action) {
	r := e.data
	if r == nil {
		return
	}
	if r.dirty {
		e.moveData(out)
	}
	now := e.node.now
	if now >= r.deadline {
		r.expire(e)
	}
	r.deadline = Never
	var lastRelay *dataLinkQueue
	for range len(r.links) {
		if len(r.links) == 0 {
			break
		}
		q := r.links[r.next]
		for range transitBatch {
			if len(q.peers) == 0 {
				break
			}
			p, f := q.front(e.transitDataReady() <= now)
			if p == nil {
				break
			}
			item := f.front()
			if now >= After(item.at, packetLifetime) {
				e.popData(q, p, f, false).buffer.Release()
				e.node.status.Counters.QueueExpired++
				continue
			}
			if !e.validData(item) {
				e.popData(q, p, f, false).buffer.Release()
				e.node.status.Counters.Denied++
				continue
			}
			if e.dataHop(item) != q.hop {
				r.dirty = true
				break
			}
			if q.hop == nil && item.from != nil && e.routes.calculating == nil {
				e.popData(q, p, f, false).buffer.Release()
				e.node.status.Counters.NoRoute++
				continue
			}
			if q.hop == nil || !e.node.dataReady() || !e.usable(q.hop) {
				break
			}
			frameSize := item.size() - wire.LinkHeaderSize - wire.TagSize
			if !e.streamAllows(q.hop, wire.TypeData, frameSize) {
				break
			}
			if !e.node.env.DisableDataCoDel && f.codel.drop(now, item.at, q.usage.bytes-item.size()) {
				e.popData(q, p, f, false).buffer.Release()
				e.node.status.Counters.QueueCoDel++
				continue
			}
			sent := false
			if item.from == nil {
				peer := e.peers[item.target.NodeID]
				sent = e.sendE2EFrameOnLink(peer, peer.e2e.current, item.local(), nil, q.hop, out)
			} else {
				sent = e.sendTransit(transitFrame{buffer: item.buffer, from: item.from, at: item.at}, q.hop, false, out)
			}
			if !sent {
				break
			}
			if item.from != nil && e.transitData.rate != 0 {
				lastRelay = q
			}
			e.popData(q, p, f, true)
		}
		if len(q.peers) == 0 {
			continue
		}
		// Revisit a capped queue when credit becomes available. Otherwise a
		// stream wakes on ACKs and send completions, and UDP yields a batch.
		if q.hop != nil && e.node.dataReady() && e.usable(q.hop) {
			creditAt := now
			if q.byPeer[0] == nil {
				creditAt = e.transitDataReady()
			}
			if creditAt > now || q.hop.stream == nil {
				r.deadline = min(r.deadline, max(creditAt, After(now, routeBatchDelay)))
			}
		}
		for _, p := range q.peers {
			for _, f := range p.flows {
				r.deadline = min(r.deadline, After(f.front().at, packetLifetime))
			}
		}
		r.next = (r.next + 1) % len(r.links)
	}
	// The next refill starts after the egress that last used the shared
	// budget. Otherwise the first busy egress could consume every refill.
	if lastRelay != nil {
		if i := slices.Index(r.links, lastRelay); i >= 0 {
			r.next = (i + 1) % len(r.links)
		}
	}
	if r.dirty {
		r.deadline = min(r.deadline, After(now, routeBatchDelay))
	}
}

func (e *sessionEngine) dropData(fromLocal, fromTransit bool, target uint8) {
	if r := e.data; r != nil {
		r.visitFlows(func(q *dataLinkQueue, p *dataPeerQueue, f *dataFlowQueue) {
			if p.id == 0 && !fromLocal || p.id != 0 && !fromTransit || target != 0 && f.key.target != target {
				return
			}
			for !f.empty() {
				e.popData(q, p, f, false).buffer.Release()
			}
		})
	}
}

func (e *sessionEngine) popData(q *dataLinkQueue, p *dataPeerQueue, f *dataFlowQueue, sent bool) dataPacket {
	item := f.front()
	f.packets[f.head] = dataPacket{}
	f.head++
	if sent {
		size := item.size()
		p.credit -= size
		f.credit -= size
		if f != p.priority {
			p.priority, p.priorityUsed = nil, false
		}
	}
	e.chargeData(q, p, item, -1)
	if f.empty() {
		e.removeDataFlow(q, p, f)
	}
	return item
}

func (e *sessionEngine) removeDataFlow(q *dataLinkQueue, p *dataPeerQueue, f *dataFlowQueue) {
	delete(p.byFlow, f.key)
	if p.priority == f {
		p.priority = nil
	}
	p.flows = removeDataTurn(p.flows, f, &p.next)
	if len(p.flows) != 0 {
		return
	}
	delete(q.byPeer, p.id)
	q.peers = removeDataTurn(q.peers, p, &q.next)
	if len(q.peers) == 0 {
		r := e.data
		delete(r.byLink, q.hop)
		r.links = removeDataTurn(r.links, q, &r.next)
	}
}

func (r *dataScheduler) expire(e *sessionEngine) {
	r.visitFlows(func(q *dataLinkQueue, p *dataPeerQueue, f *dataFlowQueue) {
		for !f.empty() && e.node.now >= After(f.front().at, packetLifetime) {
			e.popData(q, p, f, false).buffer.Release()
			e.node.status.Counters.QueueExpired++
		}
	})
}
