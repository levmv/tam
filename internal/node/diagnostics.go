package node

import (
	"tam/internal/roster"
	"tam/internal/wire"
)

const (
	MaxPendingDiagnostics    = 64
	DiagnosticSendBurst      = 16
	DiagnosticSendRate       = 8
	diagnosticSendBurst      = DiagnosticSendBurst
	diagnosticSendRate       = DiagnosticSendRate
	diagnosticCommandTimeout = 30 * Second
	diagnosticReplyTimeout   = 3 * Second
)

// EchoResult separates establishment/quota waits from the measured ready-queue
// round trip. Hop metadata describes the first hop of each individual frame.
type EchoResult struct {
	Peer            uint8
	Size            uint16
	RTT             Time
	SessionWait     Time
	BudgetWait      Time
	FirstHop        uint8
	Transport       uint8
	ReturnFirstHop  uint8
	ReturnTransport uint8
	Revision        Revision
}

// Phases retain admission progress: losing keys or a path does not restart
// the ready-queue reply deadline.
type diagnosticPhase uint8

const (
	diagnosticUnused diagnosticPhase = iota
	diagnosticWaitingQuota
	diagnosticWaitingSession // A send permit is reserved; keys or a path are missing.
	diagnosticReady          // The reply timer has started; a buffer may still be missing.
	diagnosticQueued         // Plaintext is owned by the packet queue.
	diagnosticSent           // Handed to the adapter once, never requeued.
)

type diagnosticRequest struct {
	phase                                                diagnosticPhase
	peer                                                 *peerState
	controlID                                            uint64
	requestID                                            [16]byte
	createdAt, quotaAt, readyAt, bufferRetryAt, deadline Time
	result                                               EchoResult
	target                                               roster.Identity // For ROUTE. Zero for ECHO.
	route                                                wire.RouteReport
	healthPermit                                         *wire.HealthPermit
	health                                               wire.HealthReport
	err                                                  error
}

func (r *diagnosticRequest) holdsPermit() bool {
	return r.phase >= diagnosticWaitingSession && r.phase < diagnosticSent
}

func (e *sessionEngine) configureDiagnosticBudget(members int) {
	burst, rate := max(16, 2*members), int64(max(8, members))
	if e.diagnosticIncoming.rate == 0 {
		e.diagnosticIncoming = newBucket(burst, rate, e.node.now)
		return
	}
	e.diagnosticIncoming.refill(e.node.now)
	e.diagnosticIncoming.capacity, e.diagnosticIncoming.rate = Time(burst)*Second, rate
	e.diagnosticIncoming.credit = min(e.diagnosticIncoming.credit, e.diagnosticIncoming.capacity)
}

func (e *sessionEngine) controlDiagnostic(c Control, out *[]Action) {
	if c.Kind == ControlCancel {
		for i := range e.diagnostic {
			if e.diagnostic[i].phase != diagnosticUnused && e.diagnostic[i].controlID == c.ID {
				e.finishDiagnostic(i, nil, nil)
				return
			}
		}
		return
	}
	fail := func(err error) { *out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Err: err}) }
	p := e.peers[c.Peer]
	if e.policy == nil || p == nil {
		fail(ErrPolicy)
		return
	}
	if c.ID == 0 || c.Size != 0 && c.Size != wire.EchoShortSize && c.Size != wire.EchoFullSize {
		fail(ErrOperation)
		return
	}
	if c.Kind == ControlHealth {
		if c.Health == nil {
			fail(ErrOperation)
			return
		}
		if c.Base != e.node.acceptedRevision() || c.Base != e.policy.Revision {
			fail(ErrBaseChanged)
			return
		}
	}
	var target roster.Identity
	if c.Kind == ControlRoute {
		if e.lsa != nil {
			target = e.lsa.authors[c.RouteTarget].Identity
		}
		if target.NodeID == 0 {
			fail(ErrUnknownPeer)
			return
		}
	}
	deadline := c.Deadline
	if deadline == 0 {
		deadline = After(e.node.now, diagnosticCommandTimeout)
	}
	if deadline <= e.node.now || deadline == Never {
		fail(ErrTimeout)
		return
	}
	free := -1
	for i := range e.diagnostic {
		if e.diagnostic[i].phase != diagnosticUnused && e.diagnostic[i].controlID == c.ID {
			fail(ErrBusy)
			return
		}
		if e.diagnostic[i].phase == diagnosticUnused && free < 0 {
			free = i
		}
	}
	if free < 0 {
		fail(ErrBusy)
		return
	}
	r := diagnosticRequest{phase: diagnosticWaitingQuota, peer: p, controlID: c.ID, createdAt: e.node.now, deadline: deadline,
		target: target, healthPermit: c.Health, result: EchoResult{Peer: c.Peer, Size: c.Size}}
	if r.result.Size == 0 {
		r.result.Size = wire.EchoShortSize
	}
	if !e.random(r.requestID[:]) {
		fail(ErrRandomness)
		return
	}
	e.diagnostic[free] = r
}

func (e *sessionEngine) diagnosticWaiting(p *peerState) bool {
	if p.diagnosticSlot == 0 {
		return false
	}
	return e.diagnostic[p.diagnosticSlot-1].err == nil
}

// The outgoing bucket counts unreserved permits. Holding a permit lowers its
// capacity until dispatch or cancellation, so refill during session setup
// cannot accumulate a later burst. A peer may hold only one unsent request.
func (e *sessionEngine) diagnosticPermitAt(p *peerState) Time {
	if p.diagnosticSlot != 0 || e.diagnosticOutgoing.capacity < Second {
		return Never
	}
	return max(p.diagnosticAfter, e.diagnosticOutgoing.when(e.node.now))
}

func (e *sessionEngine) reserveDiagnosticPermit(slot int) {
	r := &e.diagnostic[slot]
	e.diagnosticOutgoing.take(e.node.now)
	e.diagnosticOutgoing.capacity -= Second
	r.peer.diagnosticSlot = uint8(slot + 1)
	r.phase, r.quotaAt = diagnosticWaitingSession, e.node.now
}

func (e *sessionEngine) releaseDiagnosticPermit(r *diagnosticRequest, sent bool) {
	if !r.holdsPermit() {
		return
	}
	// Refill within the reduced capacity before restoring the reserved slot.
	// Cancellation returns its permit. Dispatch leaves the slot empty.
	e.diagnosticOutgoing.refill(e.node.now)
	e.diagnosticOutgoing.capacity += Second
	if sent {
		r.peer.diagnosticAfter = After(e.node.now, Second)
	} else {
		e.diagnosticOutgoing.credit += Second
	}
	r.peer.diagnosticSlot = 0
}

func (e *sessionEngine) markDiagnosticError(slot uint8, err error) {
	if slot != 0 && e.diagnostic[slot-1].phase != diagnosticUnused {
		e.diagnostic[slot-1].err = err
		e.scheduleMaintenance(e.node.now)
	}
}

func (e *sessionEngine) removeDiagnosticPacket(slot int) {
	r := &e.diagnostic[slot]
	if r.peer == nil || r.peer.e2e == nil {
		return
	}
	q := &r.peer.e2e.queue
	for i := 0; i < q.count; i++ {
		at := (q.head + i) % len(q.packets)
		if q.packets[at].diagnostic != uint8(slot+1) {
			continue
		}
		e.takePacket(q, i).buffer.Release()
		return
	}
}

func (e *sessionEngine) finishDiagnostic(slot int, err error, out *[]Action) {
	r := e.diagnostic[slot]
	if r.phase == diagnosticUnused {
		return
	}
	e.removeDiagnosticPacket(slot)
	e.releaseDiagnosticPermit(&r, false)
	e.diagnostic[slot] = diagnosticRequest{}
	if r.phase < diagnosticWaitingSession {
		r.result.BudgetWait = e.node.now - r.createdAt
	} else {
		r.result.BudgetWait = r.quotaAt - r.createdAt
		if r.phase < diagnosticReady {
			r.result.SessionWait = e.node.now - r.quotaAt
		} else {
			r.result.SessionWait = r.readyAt - r.quotaAt
		}
	}
	if out != nil {
		reply := Action{Kind: ReplyControl, ControlID: r.controlID, Echo: r.result, Err: err}
		if r.target.NodeID != 0 && err == nil {
			reply.Target = r.route
		} else if r.healthPermit != nil && err == nil {
			reply.Target = r.health
		}
		*out = append(*out, reply)
	}
}

func (e *sessionEngine) failInvalidDiagnostics(out *[]Action) {
	for i := range e.diagnostic {
		r := &e.diagnostic[i]
		if r.phase == diagnosticUnused {
			continue
		}
		if e.policy == nil || e.peers[r.peer.identity.NodeID] != r.peer ||
			r.target.NodeID != 0 && (e.lsa == nil || e.lsa.authors[r.target.NodeID].Identity != r.target) {
			e.finishDiagnostic(i, ErrPolicy, out)
		}
	}
}

func (e *sessionEngine) driveDiagnostics(out *[]Action) {
	e.failInvalidDiagnostics(out)
	now := e.node.now
	start := int(e.diagnosticCursor)
	for offset := range len(e.diagnostic) {
		i := (start + offset) % len(e.diagnostic)
		r := &e.diagnostic[i]
		if r.phase == diagnosticUnused {
			continue
		}
		if r.err != nil {
			e.finishDiagnostic(i, r.err, out)
			continue
		}
		if now >= r.deadline {
			e.finishDiagnostic(i, ErrTimeout, out)
			continue
		}
		if r.phase >= diagnosticQueued {
			continue
		}
		p := r.peer
		if r.phase < diagnosticWaitingSession && e.diagnosticPermitAt(p) > now {
			continue
		}
		e.demand(p.identity.NodeID)
		e.warmMesh()
		s := e.ensureE2E(p)
		if r.phase < diagnosticWaitingSession {
			e.reserveDiagnosticPermit(i)
			e.diagnosticCursor = uint8((i + 1) % len(e.diagnostic))
			e.resetE2EBackoff(s)
		}
		if !e.e2eCanSend(s) || e.routeLink(p) == nil || now < r.bufferRetryAt {
			continue
		}
		if r.phase < diagnosticReady {
			r.phase, r.readyAt = diagnosticReady, now
			r.deadline = min(r.deadline, After(now, diagnosticReplyTimeout))
		}
		b, ok := e.node.env.Pool.Acquire()
		if !ok {
			e.node.status.Counters.NoBuffer++
			r.bufferRetryAt = After(now, localRetry)
			continue
		}
		size := int(r.result.Size)
		if r.target.NodeID != 0 {
			size = wire.RouteRequestSize
		} else if r.healthPermit != nil {
			size = wire.HealthRequestSize
		}
		b = b.Window(0, size)
		if !e.encodeDiagnosticRequest(r, b.Bytes()) {
			b.Release()
			e.finishDiagnostic(i, ErrRandomness, out)
			continue
		}
		r.phase = diagnosticQueued
		item := queuedPacket{buffer: b, at: now, typ: wire.TypeControl, diagnostic: uint8(i + 1)}
		if s.queue.count == 0 && e.sendE2EFrame(p, s.current, item, nil, out) {
			continue
		}
		e.queuePacket(p, item, out)
	}
}

func (e *sessionEngine) encodeDiagnosticRequest(r *diagnosticRequest, dst []byte) bool {
	if r.healthPermit != nil {
		_, err := wire.EncodeControl(dst, wire.Control{Op: wire.ControlHealthRequest, RequestID: r.requestID, HealthPermit: *r.healthPermit})
		return err == nil
	}
	if r.target.NodeID != 0 {
		_, err := wire.EncodeControl(dst, wire.Control{Op: wire.ControlRouteRequest, RequestID: r.requestID,
			Route: wire.RouteReport{Target: r.target.NodeID}})
		return err == nil
	}
	padding := dst[20:]
	if !e.random(padding) {
		return false
	}
	_, _ = wire.EncodeControl(dst, wire.Control{Op: wire.ControlEchoRequest, RequestID: r.requestID, Padding: padding})
	return true
}

func (e *sessionEngine) diagnosticDeadline() Time {
	next, now := Never, e.node.now
	for i := range e.diagnostic {
		r := &e.diagnostic[i]
		if r.phase == diagnosticUnused {
			continue
		}
		if r.err != nil {
			return now
		}
		next = min(next, r.deadline)
		if r.phase < diagnosticWaitingSession {
			next = min(next, e.diagnosticPermitAt(r.peer))
		} else if r.phase < diagnosticQueued && r.peer.e2e != nil && e.e2eCanSend(r.peer.e2e) && e.routeLink(r.peer) != nil {
			next = min(next, r.bufferRetryAt)
		}
	}
	return next
}

func (e *sessionEngine) diagnosticSendMetadata(p *peerState, link *linkState, item queuedPacket, plain []byte) {
	hop, transport := link.peer.identity.NodeID, link.transport()
	switch wire.ControlOp(plain[0]) {
	case wire.ControlEchoReply:
		control, err := wire.DecodeControl(plain)
		if err != nil {
			panic("node: invalid queued ECHO reply")
		}
		revision := e.node.acceptedRevision()
		control.RosterVersion = revision.Version
		control.RosterHash = revision.Hash
		control.FirstHop, control.Transport = hop, transport
		_, _ = wire.EncodeControl(plain, control)
	case wire.ControlRouteReply:
		control, err := wire.DecodeControl(plain)
		if err != nil {
			panic("node: invalid queued ROUTE reply")
		}
		control.Route = e.routeReport(item.routeReplyTo, item.routeReplyTo != p.identity.NodeID)
		if _, err := wire.EncodeControl(plain, control); err != nil {
			panic("node: invalid local route report")
		}
	}
	if item.diagnostic != 0 {
		r := &e.diagnostic[item.diagnostic-1]
		e.releaseDiagnosticPermit(r, true)
		r.phase, r.result.FirstHop, r.result.Transport = diagnosticSent, hop, transport
	}
}

func (e *sessionEngine) receiveControl(p *peerState, g *e2eGeneration, packet Packet, plain []byte, arrival Time, out *[]Action) bool {
	control, err := wire.DecodeControl(plain)
	if err != nil {
		e.node.status.Counters.InvalidPacket++
		return false
	}
	e.receivedE2EFrame(p, g, arrival, false)
	if control.Op == wire.ControlKeepalive {
		return false
	}
	if control.Op == wire.ControlEchoReply || control.Op == wire.ControlRouteReply || control.Op == wire.ControlHealthReply {
		e.diagnosticReply(p, g, control, len(plain), arrival, out)
		return false
	}
	target := control.Route.Target
	if control.Op == wire.ControlRouteRequest && !e.allowRouteReport(p, target) {
		return false
	}
	// The session view may already contain a pending target. ECHO reports
	// only an accepted revision, which is unavailable during bootstrap.
	revision := e.node.acceptedRevision()
	if revision.Version == 0 {
		return false
	}
	now := e.node.now
	if p.diagnosticIncoming.when(now) > now || e.diagnosticIncoming.when(now) > now {
		e.node.status.Counters.Budget++
		return false
	}
	p.diagnosticIncoming.take(now)
	e.diagnosticIncoming.take(now)
	if control.Op == wire.ControlHealthRequest && !control.HealthPermit.Allows(
		e.node.wallTime().Unix(), p.identity.DHPublic, e.policy.Service.NetPublic) {
		return false
	}
	e.receivedE2EFrame(p, g, arrival, true)
	if control.Op == wire.ControlHealthRequest && e.requestTrafficReport(p, control.RequestID, out) {
		return false // The worker needs the ID, not the received packet lease.
	}
	size := len(plain)
	switch control.Op {
	case wire.ControlRouteRequest:
		size = wire.RouteReplySize
	case wire.ControlHealthRequest:
		size = wire.HealthReplySize
	}
	b := packet.Buffer.Window(packet.Buffer.Offset()+wire.ProtectedPayloadOffset, size)
	body := b.Bytes()
	switch control.Op {
	case wire.ControlRouteRequest:
		// Read the route at dispatch, after checking the target again.
		_, _ = wire.EncodeControl(body, wire.Control{Op: wire.ControlRouteReply, RequestID: control.RequestID,
			Route: wire.RouteReport{Target: target, RosterVersion: revision.Version, RosterHash: revision.Hash}})
	case wire.ControlHealthRequest:
		_, _ = wire.EncodeControl(body, wire.Control{Op: wire.ControlHealthReply, RequestID: control.RequestID,
			Health: wire.HealthReport{Issues: e.node.healthIssues()}})
	default:
		padding := body[64:]
		if !e.random(padding) {
			return false
		}
		_, _ = wire.EncodeControl(body, wire.Control{Op: wire.ControlEchoReply, RequestID: control.RequestID,
			RosterVersion: revision.Version, RosterHash: revision.Hash, FirstHop: p.identity.NodeID, Transport: wire.TransportUDP, Padding: padding})
	}
	s := p.e2e
	item := queuedPacket{buffer: b, at: now, typ: wire.TypeControl, routeReplyTo: target}
	if s.queue.count == 0 && e.e2eCanSend(s) && e.sendE2EFrame(p, s.current, item, nil, out) {
		return true
	}
	e.queuePacket(p, item, out)
	return true
}

func (e *sessionEngine) diagnosticReply(p *peerState, g *e2eGeneration, control wire.Control, size int, arrival Time, out *[]Action) {
	for i := range e.diagnostic {
		r := &e.diagnostic[i]
		if r.phase != diagnosticSent || r.peer != p || r.requestID != control.RequestID || e.node.now >= r.deadline {
			continue
		}
		if r.target.NodeID != 0 {
			if control.Op != wire.ControlRouteReply || control.Route.Target != r.target.NodeID {
				continue
			}
			r.route = control.Route
		} else if r.healthPermit != nil {
			if control.Op != wire.ControlHealthReply {
				continue
			}
			r.health = control.Health
		} else {
			if control.Op != wire.ControlEchoReply || int(r.result.Size) != size {
				continue
			}
			r.result.RTT = max(0, arrival-r.readyAt)
			r.result.ReturnFirstHop = control.FirstHop
			r.result.ReturnTransport = control.Transport
			r.result.Revision = Revision{Version: control.RosterVersion, Hash: control.RosterHash}
			if g == p.e2e.current {
				g.rtt = r.result.RTT
			}
		}
		e.notePeerReply(p, arrival)
		e.receivedE2EFrame(p, g, arrival, true)
		e.finishDiagnostic(i, nil, out)
		return
	}
}
