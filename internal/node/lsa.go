package node

import (
	"bytes"
	"math"
	"math/bits"
	"slices"

	"tam/internal/roster"
	"tam/internal/routing"
	"tam/internal/wire"
)

const (
	lsaLifetime         = 180 * Second
	lsaRefreshMin       = 55 * Second
	lsaRefreshMax       = 65 * Second
	lsaSyncPeriod       = 10 * Second
	lsaRepeatDelay      = Second / 4
	lsaNeighborCooldown = Second / 10
	lsaPublishBurst     = 8
	lsaPublishRate      = 2
	lsaSendRate         = 256
	lsaReceiveRate      = 256
	lsaPeerRate         = 32
)

type lsaSet [4]uint64

func (s *lsaSet) add(id uint8)    { s[id/64] |= uint64(1) << (id % 64) }
func (s *lsaSet) remove(id uint8) { s[id/64] &^= uint64(1) << (id % 64) }
func (s lsaSet) has(id uint8) bool {
	return s[id/64]&(uint64(1)<<(id%64)) != 0
}
func (s lsaSet) first() uint8 {
	for i, word := range s {
		if word != 0 {
			return uint8(64*i + bits.TrailingZeros64(word))
		}
	}
	return 0
}

type lsaRecord struct {
	wire.LSA
	raw     []byte // The exact signed body, owned by this record.
	expires Time
}

func (r lsaRecord) revision() roster.Revision {
	return roster.Revision{Version: r.RosterVersion, Hash: roster.Key(r.RosterHash)}
}

type lsaCandidate struct {
	record lsaRecord
	peer   *peerState
}

// The watermark survives expiration of the body while the author stays
// admitted. A candidate awaiting a roster lookup does not advance it.
type lsaSlot struct {
	record     lsaRecord
	epoch, seq uint64
	seen       bool
	pending    *lsaCandidate
}

func (s *lsaSlot) newer(l wire.LSA) bool {
	return !s.seen || l.BootEpoch > s.epoch || l.BootEpoch == s.epoch && l.Sequence > s.seq
}

type lsaPeer struct {
	pending                lsaSet
	repeats                lsaSet // One extra copy per author, sent after the pending batch.
	sendBudget, readBudget tokenBucket
	nextSync, repeatAt     Time
	ready, requestSync     bool
	replySync              bool
	epoch                  uint64
}

type lsaExchange struct {
	engine             *sessionEngine
	slots              [256]*lsaSlot // Created only for authors with a body or a pending lookup.
	authors            [256]roster.Peer
	grants             [256]lsaSet
	members            [256]bool
	live               lsaSet
	publishBudget      tokenBucket
	sendBudget         tokenBucket
	readBudget         tokenBucket
	deadline           Time
	published, refresh Time
	cursor             uint8
	graph              *routing.Graph
	lookup             OpID
	lookupAfter        Time
	lookupCursor       uint8
	lookingUp          int // Number of authors with a pending roster lookup.
	revisions          [32]roster.Revision
	revisionCursor     int
}

func newLSAExchange(e *sessionEngine) *lsaExchange {
	now := e.node.now
	// A relay can receive one initial announcement from every member
	// before the bucket has had time to refill.
	return &lsaExchange{engine: e, publishBudget: newBucket(lsaPublishBurst, lsaPublishRate, now),
		sendBudget: newBucket(lsaPeerRate, lsaSendRate, now),
		readBudget: newBucket(max(lsaPeerRate, len(e.policy.Service.Members)), lsaReceiveRate, now), deadline: Never}
}

// install returns the authors whose identities no longer match the old view.
func (x *lsaExchange) install(policy *Policy) lsaSet {
	burst := Time(max(lsaPeerRate, len(policy.Service.Members))) * Second
	if burst != x.readBudget.capacity {
		x.readBudget.refill(x.engine.node.now)
		growth := max(0, burst-x.readBudget.capacity)
		x.readBudget.capacity = burst
		x.readBudget.credit = min(burst, x.readBudget.credit+growth)
	}
	var allowed lsaSet
	for _, id := range policy.View.LSAAuthors {
		allowed.add(id)
	}
	var authors [256]roster.Peer
	authors[x.engine.self] = roster.Peer{Identity: policy.View.Self.Identity, Relay: policy.View.Self.Functions.Relay}
	for _, p := range policy.View.Peers {
		if allowed.has(p.Identity.NodeID) {
			authors[p.Identity.NodeID] = p
		}
	}
	clear(x.members[:])
	for _, member := range policy.Service.Members {
		x.members[member.NodeID] = true
	}
	var grants [256]lsaSet
	for _, g := range policy.View.LSAGrants {
		for _, id := range g.Authors {
			grants[g.Recipient.NodeID].add(id)
		}
	}
	var changed lsaSet
	for id, a := range authors {
		s := x.slots[id]
		if x.authors[id].Identity != a.Identity {
			changed.add(uint8(id))
			x.clearCandidate(uint8(id))
			x.slots[id] = nil
			x.live.remove(uint8(id))
		} else if s != nil && s.record.raw != nil && !x.membersValid(s.record, policy.Revision) {
			x.removeBody(uint8(id))
		}
		if p := x.engine.peers[id]; p != nil && p.lsa != nil {
			// Both sides can install the new roster at different times.
			// Rebuild the send queue and resynchronize with relays.
			p.lsa.reset()
		}
	}
	if x.authors != authors {
		x.graph = nil
	}
	x.authors, x.grants = authors, grants
	for id, s := range x.slots {
		if s != nil && s.pending != nil && !x.fromPeer(s.pending.peer, uint8(id)) {
			x.clearCandidate(uint8(id))
		}
	}
	return changed
}

func (x *lsaExchange) membersValid(r lsaRecord, current roster.Revision) bool {
	if r.RosterHash != current.Hash {
		return true
	}
	if r.RosterVersion != current.Version {
		return false
	}
	for _, n := range r.Neighbors {
		if !x.members[n.NodeID] {
			return false
		}
	}
	return true
}

func (x *lsaExchange) fromPeer(p *peerState, origin uint8) bool {
	e := x.engine
	return origin != e.self && e.peers[p.identity.NodeID] == p && p.direct &&
		x.authors[origin].Identity.NodeID != 0 && (origin == p.identity.NodeID || x.authors[p.identity.NodeID].Relay)
}

func (x *lsaExchange) toPeer(p *peerState, origin uint8) bool {
	self := x.engine.self
	return p.identity.NodeID != origin && (origin == self || x.authors[self].Relay && x.grants[p.identity.NodeID].has(origin))
}

func (x *lsaExchange) removeBody(id uint8) {
	x.slots[id].record = lsaRecord{}
	x.live.remove(id)
	x.graph = nil
}

func (x *lsaExchange) slot(id uint8) *lsaSlot {
	if x.slots[id] == nil {
		x.slots[id] = new(lsaSlot)
	}
	return x.slots[id]
}

func (x *lsaExchange) store(r lsaRecord, receivedFrom *peerState) {
	slot := x.slot(r.Origin)
	before := slot.record
	topologyChanged := before.raw == nil || !slices.Equal(before.Neighbors, r.Neighbors)
	if topologyChanged {
		x.graph = nil
	}
	repeat := topologyChanged || before.BootEpoch != r.BootEpoch || before.revision() != r.revision()
	slot.record, slot.epoch, slot.seq, slot.seen = r, r.BootEpoch, r.Sequence, true
	x.live.add(r.Origin)
	x.deadline = min(x.deadline, r.expires)
	for _, p := range x.engine.peers {
		if p == nil || p.lsa == nil || !p.lsa.ready {
			continue
		}
		if p == receivedFrom {
			p.lsa.pending.remove(r.Origin)
			p.lsa.repeats.remove(r.Origin)
		} else if x.toPeer(p, r.Origin) {
			p.lsa.pending.add(r.Origin)
			if repeat {
				p.lsa.repeats.add(r.Origin)
			}
		}
	}
}

func (x *lsaExchange) peerState(p *peerState) *lsaPeer {
	if p.lsa == nil {
		now := x.engine.node.now
		p.lsa = &lsaPeer{sendBudget: newBucket(lsaPeerRate, lsaPeerRate, now), readBudget: newBucket(lsaPeerRate, lsaPeerRate, now)}
	}
	return p.lsa
}

func (x *lsaExchange) receive(p *peerState, body []byte) {
	e := x.engine
	n := e.node
	if len(body) != 0 {
		if s := x.slots[body[0]]; s != nil && bytes.Equal(body, s.record.raw) && x.fromPeer(p, body[0]) {
			return // This exact signed body has already been accepted.
		}
	}
	state := x.peerState(p)
	if x.readBudget.when(n.now) > n.now || !state.readBudget.take(n.now) {
		n.status.Counters.Budget++
		return
	}
	x.readBudget.take(n.now)
	l, err := routing.VerifyLSA(body, e.pins.NetID, func(origin uint8) ([32]byte, bool) {
		return x.authors[origin].Identity.SignPublic, x.fromPeer(p, origin)
	})
	switch err {
	case nil:
	case routing.ErrLSAAuthor:
		n.status.Counters.Denied++
		return
	case routing.ErrSignature:
		n.status.Counters.Authentication++
		return
	default:
		n.status.Counters.InvalidPacket++
		return
	}
	if s := x.slots[l.Origin]; s != nil && !s.newer(l) {
		return
	}
	c := lsaCandidate{record: lsaRecord{LSA: l, raw: slices.Clone(body), expires: After(n.now, lsaLifetime)}, peer: p}
	x.acceptOrLookup(c)
}

func (x *lsaExchange) link(p *peerState) *linkState {
	for _, l := range p.links {
		if l != nil && x.engine.pathConfirmed(l) && l.current.remoteRevision.Version != 0 {
			return l
		}
	}
	return nil
}

func (x *lsaExchange) localNeighbors(neighbors []wire.LSANeighbor) []wire.LSANeighbor {
	for _, p := range x.engine.peers {
		if p == nil {
			continue
		}
		if l := x.engine.bestLink(p); l != nil {
			if cost := l.cost(); cost != Never {
				ms := min(1+(cost-1)/(Second/1000), Time(wire.LSACostUnavailable-1))
				neighbors = append(neighbors, wire.LSANeighbor{NodeID: p.identity.NodeID, CostMS: uint16(ms)})
			}
		}
	}
	return neighbors
}

func lsaDiff(old, current []wire.LSANeighbor) (neighborsChanged, costsChanged bool) {
	if len(old) != len(current) {
		return true, true
	}
	for i, n := range current {
		before := old[i]
		if before.NodeID != n.NodeID {
			return true, true
		}
		delta := max(int(before.CostMS), int(n.CostMS)) - min(int(before.CostMS), int(n.CostMS))
		if delta > 5 && delta*100 > int(before.CostMS)*20 {
			costsChanged = true
		}
	}
	return false, costsChanged
}

func (x *lsaExchange) publish(rev roster.Revision) {
	e := x.engine
	n := e.node
	slot := x.slot(e.self)
	epoch := n.status.BootEpoch
	own := slot.record
	var scratch [wire.MaxLSANeighbors]wire.LSANeighbor
	neighbors := x.localNeighbors(scratch[:0])
	neighborsChanged, costsChanged := lsaDiff(own.Neighbors, neighbors)
	neighborsChanged = neighborsChanged || own.raw == nil || own.revision() != rev || own.BootEpoch != epoch
	if !neighborsChanged && !costsChanged && n.now < x.refresh {
		x.deadline = min(x.deadline, x.refresh)
		return
	}
	// Neighbor additions and removals coalesce briefly (100 ms) and stay
	// bounded by publishBudget so parallel link wakeups and failovers converge
	// quickly without a 1-second stall; cost-only changes keep the 1-second
	// cooldown to dampen RTT jitter.
	ready := x.publishBudget.when(n.now)
	if slot.seen {
		cooldown := Second
		if neighborsChanged {
			cooldown = lsaNeighborCooldown
		}
		ready = max(ready, After(x.published, cooldown))
	}
	if n.now < ready {
		x.deadline = min(x.deadline, ready)
		return
	}
	var seq uint64
	if slot.epoch == epoch {
		if slot.seq == math.MaxUint64 {
			return
		}
		seq = slot.seq
	}
	l := wire.LSA{Origin: e.self, RosterVersion: rev.Version, RosterHash: rev.Hash, BootEpoch: epoch, Sequence: seq + 1, Neighbors: slices.Clone(neighbors)}
	var raw [wire.MaxLSASize]byte
	size, err := routing.SignLSA(raw[:], l, e.pins.NetID, n.env.Keys)
	if err != nil {
		n.status.SessionErr = err
		return
	}
	copy(l.Signature[:], raw[size-wire.LSASignatureSize:size])
	x.publishBudget.take(n.now)
	x.published, x.refresh = n.now, After(n.now, e.randomDuration(lsaRefreshMin, lsaRefreshMax))
	x.store(lsaRecord{LSA: l, raw: slices.Clone(raw[:size]), expires: After(n.now, lsaLifetime)}, nil)
	x.deadline = min(x.deadline, x.refresh)
}

func (s *lsaPeer) reset() {
	s.ready = false
	s.pending, s.repeats = lsaSet{}, lsaSet{}
}

func (x *lsaExchange) sync(p *peerState, link *linkState) {
	if link == nil {
		if p.lsa != nil && p.lsa.ready {
			p.lsa.reset()
		}
		return
	}
	s := x.peerState(p)
	if s.ready && s.epoch == p.epoch {
		return
	}
	s.ready, s.epoch = true, p.epoch
	s.requestSync = x.authors[p.identity.NodeID].Relay
	x.queueSync(p, s)
}

func (x *lsaExchange) queueSync(p *peerState, s *lsaPeer) {
	self := x.engine.self
	var allowed lsaSet
	if x.authors[self].Relay {
		allowed = x.grants[p.identity.NodeID]
	}
	allowed.add(self)
	allowed.remove(p.identity.NodeID)
	for i := range allowed {
		s.pending[i] = allowed[i] & x.live[i]
	}
	s.repeats = s.pending
}

func (x *lsaExchange) receiveSync(p *peerState) {
	if !x.authors[x.engine.self].Relay {
		return
	}
	s := x.peerState(p)
	if !s.replySync {
		s.replySync = true
		x.engine.scheduleMaintenance(x.engine.node.now)
	}
}

func (x *lsaExchange) sendAt(s *lsaPeer, now Time) Time {
	if s.pending == (lsaSet{}) {
		// Leave one token for a first copy to another peer when the shared
		// send budget is close to exhaustion.
		return max(s.repeatAt, x.sendBudget.whenTokens(now, 2), s.sendBudget.when(now))
	}
	return max(x.sendBudget.when(now), s.sendBudget.when(now))
}

func (x *lsaExchange) send(p *peerState, l *linkState, rev roster.Revision, out *[]Action) {
	e := x.engine
	now := e.node.now
	state := p.lsa
	if state.replySync {
		if now >= state.nextSync {
			state.replySync = false
			state.nextSync = After(now, lsaSyncPeriod)
			x.queueSync(p, state)
		} else {
			x.deadline = min(x.deadline, state.nextSync)
		}
	}
	if state.requestSync {
		ready := max(x.sendBudget.when(now), state.sendBudget.when(now))
		if ready > now {
			x.deadline = min(x.deadline, ready)
			return
		}
		g := l.current
		if !e.framePacket(l, g, g.endpoint, g.local, wire.TypeLSASync, false, 0, nil, nil, out) {
			x.deadline = min(x.deadline, After(now, localRetry))
			return
		}
		x.sendBudget.take(now)
		state.sendBudget.take(now)
		state.requestSync = false
	}
	for state.pending != (lsaSet{}) || state.repeats != (lsaSet{}) {
		queue := &state.pending
		if state.pending == (lsaSet{}) {
			queue = &state.repeats
		}
		id := queue.first()
		slot := x.slots[id]
		if slot == nil || slot.record.raw == nil || !x.toPeer(p, id) {
			state.pending.remove(id)
			state.repeats.remove(id)
			continue
		}
		record := slot.record
		if id == e.self && (record.revision() != rev || record.BootEpoch != e.node.status.BootEpoch) {
			state.pending.remove(id)
			state.repeats.remove(id)
			continue
		}
		ready := x.sendAt(state, now)
		if ready > now {
			x.deadline = min(x.deadline, ready)
			return
		}
		ok := e.framePacket(l, l.current, l.current.endpoint, l.current.local, wire.TypeLSA, false, len(record.raw),
			func(dst []byte) bool { copy(dst, record.raw); return true }, nil, out)
		if !ok {
			x.deadline = min(x.deadline, After(now, localRetry))
			return
		}
		action := &(*out)[len(*out)-1]
		action.Expires = min(action.Expires, record.expires)
		x.sendBudget.take(now)
		state.sendBudget.take(now)
		queue.remove(id)
		if queue == &state.pending && state.repeats.has(id) {
			state.repeatAt = After(now, lsaRepeatDelay)
		}
		if state.pending != (lsaSet{}) || state.repeats != (lsaSet{}) {
			x.deadline = min(x.deadline, max(After(now, localRetry), x.sendAt(state, now)))
		}
		return
	}
}

func (x *lsaExchange) drive(out *[]Action) {
	e := x.engine
	n := e.node
	x.deadline = Never
	for active := x.live; active != (lsaSet{}); {
		id := active.first()
		active.remove(id)
		revision := x.slots[id].record
		if revision.expires <= n.now {
			x.removeBody(id)
		} else {
			x.deadline = min(x.deadline, revision.expires)
		}
	}
	rev := n.advertisedRevision()
	if rev.Version == 0 || !n.dataReady() {
		return
	}
	x.driveLookup(out)
	var links [256]*linkState
	hasLink := false
	for _, p := range e.peers {
		if p != nil {
			id := p.identity.NodeID
			links[id] = x.link(p)
			x.sync(p, links[id])
			hasLink = hasLink || links[id] != nil
		}
	}
	if !hasLink {
		return
	}
	x.publish(rev)
	for offset := range 254 {
		id := (int(x.cursor)+offset)%254 + 1
		if l := links[id]; l != nil {
			x.send(l.peer, l, rev, out)
		}
	}
	x.cursor = uint8((int(x.cursor) + 1) % 254)
}

// LinkStateGraph returns an immutable graph of the currently accepted LSAs.
// Only the engine owner calls it. Equal topology reuses the same snapshot.
func (n *Node) LinkStateGraph() *routing.Graph {
	if n.sessions == nil || n.sessions.lsa == nil {
		return nil
	}
	return n.sessions.lsa.snapshot()
}

func (x *lsaExchange) snapshot() *routing.Graph {
	if x.graph == nil {
		var vertices [254]routing.Vertex
		count := 0
		for active := x.live; active != (lsaSet{}); {
			id := active.first()
			active.remove(id)
			vertices[count] = routing.Vertex{ID: id, Relay: x.authors[id].Relay, Neighbors: x.slots[id].record.Neighbors}
			count++
		}
		graph, err := routing.NewGraph(vertices[:count])
		if err != nil {
			panic("node: invalid accepted LSA topology")
		}
		x.graph = graph
	}
	return x.graph
}
