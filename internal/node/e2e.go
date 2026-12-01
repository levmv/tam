package node

import (
	"tam/internal/buffer"
	"tam/internal/session/noise"
	"tam/internal/wire"
)

const (
	MaxPendingE2E     = 64
	maxPeerWaiting    = 16
	maxPeerWaitBytes  = 32 << 10
	maxWaitingBytes   = 1 << 20
	maxPeerReady      = 64
	maxPeerReadyBytes = 64 << 10
	maxReadyPackets   = 256 // The local source's quota across all outgoing links.
	maxReadyBytes     = 256 << 10
	maxQueuedPackets  = 4096
	maxQueuedBytes    = 4 << 20
	packetLifetime    = 3 * Second
	e2eIdleLifetime   = 180 * Second
)

// e2eSession belongs to one admitted identity, independently of the transport
// used by each frame. Only current may send ordinary DATA/CTRL. Previous keys
// receive for a bounded grace period; pending initiators may receive early DATA.
// Useful activity and queued packet ages survive rekey and path changes.
type e2eSession struct {
	pending           *e2eAttempt
	current, previous *e2eGeneration
	queue             packetQueue
	readyData         queueUsage
	retryAt           Time
	failures          uint8
	slowStep          uint8
	lastProgress      Time
	wantedUntil       Time // Recent useful arrivals can outlive the three-second packet queue.
	recoveryNeeded    bool
	firstActivatedAt  Time
	lastUseful        Time
	useful            bool
	lastSent          Time
	keepalive         bool
	keepaliveRetry    Time
	watchDeadline     Time
}

type e2eAttempt struct {
	id                       uint64 // Engine-wide attempt identity; receive indices may be reused.
	initiator                bool
	handshake                *noise.Handshake
	index, sequence          uint32
	epoch                    uint64
	init                     [wire.FrameHeaderSize + 4 + wire.NoiseInitSize]byte
	response                 [wire.FrameHeaderSize + 8 + wire.NoiseRespSize]byte
	generation               *e2eGeneration
	deadline                 Time // Never until the stage's first successful write is reported.
	retryAt                  Time
	sent, inFlight, budgeted bool
}

type e2eGeneration struct {
	index, remoteIndex      uint32
	keys                    *noise.Keys
	born, removeAt, rekeyAt Time
	initiator               bool
	lastReceive             Time
	rtt                     Time
	confirm                 e2eConfirmation
}

// A confirmation belongs to its key generation and handshake role. Both
// timestamps are retained because the reply can precede its write completion.
type e2eConfirmation struct {
	sentAt, receivedAt                 Time
	retryAt                            Time
	sent, received, inFlight, repeated bool
}

type e2eSendPurpose uint8

const (
	e2eSendInit e2eSendPurpose = iota + 1
	e2eSendResponse
	e2eSendConfirmation
)

type e2eSend struct {
	peer       *peerState
	stream     *Stream
	attempt    uint64
	generation *e2eGeneration
	purpose    e2eSendPurpose
	dispatched Time
}

// Queued plaintext owns its lease until dispatch or discard. Quota includes
// future headers and tags; key loss preserves the charge and original age.
// diagnostic is a local request slot plus one. A queued ROUTE reply carries
// its target separately for the policy check at dispatch.
type queuedPacket struct {
	buffer       buffer.Buffer
	at           Time
	typ          wire.Type
	flow         uint16
	order        uint64
	diagnostic   uint8
	routeReplyTo uint8
}

type packetQueue struct {
	packets            []queuedPacket // Fixed ring allocated only while nonempty.
	data               queueUsage
	head, count, bytes int
	waiting            bool
}

// E2EStatus is a key-free snapshot of a peer's end-to-end session. CanSend
// describes key eligibility; a usable transport path is required separately.
// Pending and Initiator describe the unfinished handshake.
type E2EStatus struct {
	Peer                                   uint8
	PeerEpoch                              uint64
	Index, PreviousIndex                   uint32
	Pending, Initiator, Confirmed, CanSend bool
	QueuedPackets, QueuedBytes             int
}

func (n *Node) E2E(peer uint8) E2EStatus {
	result := E2EStatus{Peer: peer}
	if n.sessions == nil || n.sessions.peers[peer] == nil {
		return result
	}
	p := n.sessions.peers[peer]
	result.PeerEpoch = p.epoch
	s := p.e2e
	if s == nil {
		return result
	}
	result.QueuedPackets, result.QueuedBytes = s.queue.count+s.readyData.packets, s.queue.bytes+s.readyData.bytes
	if a := s.pending; a != nil {
		result.Pending, result.Initiator = true, a.initiator
	}
	if g := s.current; g != nil {
		result.Index, result.Confirmed = g.index, true
		result.CanSend = n.now < After(g.born, sendLifetime)
	}
	if s.previous != nil {
		result.PreviousIndex = s.previous.index
	}
	return result
}

func (e *sessionEngine) ensureE2E(p *peerState) *e2eSession {
	if p.e2e == nil {
		p.e2e = &e2eSession{retryAt: e.node.now, lastProgress: e.node.now, firstActivatedAt: Never, watchDeadline: Never}
	}
	return p.e2e
}

func (e *sessionEngine) e2eCanSend(s *e2eSession) bool {
	return s.current != nil && e.node.now < After(s.current.born, sendLifetime)
}

func (e *sessionEngine) cancelE2E(p *peerState, keepKeys bool) {
	s := p.e2e
	if s == nil || s.pending == nil {
		return
	}
	a := s.pending
	if a.handshake != nil {
		a.handshake.Abort()
	}
	if !keepKeys {
		delete(e.e2eIndices, a.index)
		if a.generation != nil {
			a.generation.keys = nil
		}
	}
	for op, send := range e.e2eSends {
		if send.peer == p && send.attempt == a.id && (!keepKeys || send.purpose != e2eSendConfirmation) && send.purpose != e2eSendResponse {
			e.node.ops.Cancel(op)
			delete(e.e2eSends, op)
		}
	}
	s.pending = nil
	e.e2ePending--
}

func (e *sessionEngine) resetE2E(p *peerState, keep *e2eAttempt) {
	s := p.e2e
	if s == nil {
		return
	}
	if s.pending != keep {
		e.cancelE2E(p, false)
	}
	if s.current != nil {
		e.forgetE2E(s.current)
		s.current = nil
	}
	if s.previous != nil {
		e.forgetE2E(s.previous)
		s.previous = nil
	}
	s.keepalive, s.recoveryNeeded, s.watchDeadline = false, false, Never
	s.firstActivatedAt, s.useful = Never, false
}

func (e *sessionEngine) activateE2E(p *peerState, g *e2eGeneration) {
	s := p.e2e
	if s.previous != nil {
		e.forgetE2E(s.previous)
	}
	s.previous = s.current
	if s.previous != nil {
		s.previous.removeAt = min(After(e.node.now, previousLifetime), After(s.previous.born, receiveLifetime))
	}
	s.current = g
	e.cancelE2E(p, true)
	s.recoveryNeeded, s.failures, s.watchDeadline = false, 0, Never
	e.resetE2EBackoff(s)
	if s.firstActivatedAt == Never {
		s.firstActivatedAt = e.node.now
	}
}

func (e *sessionEngine) e2eGeneration(p *peerState, index uint32) *e2eGeneration {
	s := p.e2e
	if s == nil {
		return nil
	}
	for _, g := range []*e2eGeneration{s.current, s.previous} {
		if g != nil && g.index == index {
			return g
		}
	}
	if s.pending != nil && s.pending.index == index {
		return s.pending.generation
	}
	return nil
}

func (e *sessionEngine) forgetE2E(g *e2eGeneration) {
	delete(e.e2eIndices, g.index)
	// A delayed write completion can retain this generation for its identity
	// and RTT metadata, but must not retain discarded traffic keys.
	g.keys = nil
}

func (e *sessionEngine) e2eFailure(p *peerState) {
	s := p.e2e
	e.cancelE2E(p, false)
	s.failures = min(s.failures+1, 16)
	delay := min(Time(1)<<min(s.failures-1, 5), 30) * Second
	if s.queue.count > 0 || e.node.now < s.wantedUntil || e.diagnosticWaiting(p) {
		delay = 0
	} else if e.node.now >= After(s.lastProgress, 300*Second) {
		delay = min(60*Second<<min(s.slowStep, 6), 3600*Second)
		s.slowStep = min(s.slowStep+1, 6)
	}
	s.retryAt = After(e.node.now, delay)
}

func (e *sessionEngine) resetE2EBackoff(s *e2eSession) {
	s.retryAt, s.lastProgress = e.node.now, e.node.now
	s.failures, s.slowStep = 0, 0
}

func (e *sessionEngine) demandE2E(p *peerState) {
	s := e.ensureE2E(p)
	e.resetE2EBackoff(s)
	s.wantedUntil = After(e.node.now, 30*Second)
	if !e.initStopped && e.e2ePending < MaxPendingE2E && s.pending == nil {
		due := e.node.now
		if s.current != nil && !s.recoveryNeeded {
			due = s.current.rekeyAt
		}
		if due <= e.node.now {
			due = max(due, e.outgoing.when(e.node.now), p.e2eOutgoing.when(e.node.now))
		}
		e.scheduleMaintenance(due)
	}
	e.demand(p.identity.NodeID)
	e.warmMesh()
}

func (e *sessionEngine) sentE2EFrame(p *peerState, useful bool) {
	s := p.e2e
	s.lastSent, s.keepalive = e.node.now, false
	if useful {
		e.demandE2E(p)
		s.lastUseful, s.useful = e.node.now, true
		if s.watchDeadline == Never {
			s.watchDeadline = After(e.node.now, 15*Second)
			e.scheduleMaintenance(s.watchDeadline)
		}
	}
}

func (e *sessionEngine) receivedE2EFrame(p *peerState, g *e2eGeneration, arrival Time, useful bool) {
	s := p.e2e
	g.lastReceive = max(g.lastReceive, arrival)
	// An older receive generation does not prove that the current keys work.
	if g == s.current {
		s.watchDeadline = Never
	}
	if useful {
		e.demandE2E(p)
		s.lastUseful, s.useful, s.keepalive = e.node.now, true, true
		if e.e2eCanSend(s) {
			due := max(After(s.lastSent, 10*Second), s.keepaliveRetry)
			if due <= e.node.now {
				due = max(due, e.service.when(e.node.now), p.service.when(e.node.now))
			}
			e.scheduleMaintenance(due)
		}
	}
}
