package node

import (
	"net/netip"

	"tam/internal/roster"
	"tam/internal/session/noise"
	"tam/internal/wire"
)

const (
	// Pending cryptographic attempts and address checks are independently
	// bounded; an unresponsive peer cannot consume an unbounded generation list.
	MaxPendingLinks  = 64
	MaxPathChecks    = 32
	stageTimeout     = 10 * Second
	previousLifetime = 30 * Second
	sendLifetime     = 180 * Second
	receiveLifetime  = 210 * Second
	localRetry       = Second / 100

	// INIT computation has a short burst for startup, then a steady rate.
	// The source limit leaves capacity for other IPs under a single-peer flood;
	// the fixed source table prevents allocation for arbitrary unauthenticated IPs.
	linkInitBurst     = 64
	linkInitRate      = 32
	sourceInitBurst   = 4
	sourceInitRate    = 4
	maxPreauthSources = 256
	peerInitBurst     = 4
	peerInitRate      = 1
	// Lightweight encrypted probes have a separate budget so expensive INITs
	// cannot consume all capacity for maintaining established paths.
	linkServiceRate = 1024
	peerServiceRate = 32
)

// linkState holds a peer's Noise state for one transport and address family.
// UDP can move between address candidates. A stream stays bound to one
// connection across rekeys.
type linkState struct {
	peer              *peerState
	family            int
	slot              int // UDP4, UDP6, TCP4, TCP6, WSS.
	dial              roster.DialEndpoint
	candidates        map[netip.AddrPort]*candidateHistory // Observations of addresses still in the dial list.
	observedCandidate netip.AddrPort
	observedHistory   *candidateHistory
	stream            *Stream
	tcpUntil          Time           // Nonzero if the outgoing stream uses a retired key.
	tcpFallback       netip.AddrPort // Try the previous key once at this address.
	local             netip.AddrPort
	envelope          *udpEnvelope
	addresses         []netip.AddrPort // Borrowed immutable policy candidates.
	nextAddress       int
	learned           netip.AddrPort
	pending           *linkAttempt
	current, previous *linkGeneration
	retryAt           Time
	acceptInitUntil   Time // A failed crossed INIT leaves time for the peer to initiate.
	failures          uint8
	lastUseful        Time
	lastReceive       Time
	lastSent          Time
	sent              bool
	activeSince       Time
	useful, started   bool
	lastProgress      Time
	slowStep          uint8
	lost              bool
	lostAt            Time
	down              bool
	recoveries        uint8
	quality           *udpQuality // The observations survive rekey on the same path.
	dataTurn          bool        // Let queued DATA follow an ordinary CTRL on this link.
	paths             [2]*pathCheck
}

// A rekey attempt leaves ordinary traffic on the current generation. An
// initiator gets its new generation at RESP; both roles retain that generation
// here until the confirmation exchange activates it.
type linkAttempt struct {
	id                          uint64
	initiator                   bool
	crossed                     bool // The peer offered a concurrent initial UDP handshake.
	rekey                       bool // The initiator started while its current link was usable.
	handshake                   *noise.Handshake
	index                       uint32
	sequence                    uint32
	epoch                       uint64
	remote, local               netip.AddrPort
	catalog                     bool
	init                        [8 + wire.NoiseInitSize]byte
	response                    [12 + wire.NoiseRespSize]byte
	generation                  *linkGeneration
	deadline                    Time // Never until a successful actual write is reported.
	repeatAt                    Time
	sent, inFlight, wakeRetried bool
	budgeted                    bool // The initial INIT budget was reserved before creating keys.
	lastOutbound                Time
}

// A link owns at most current, previous (receive only), and pending generations.
// born is the local Split time; activation never restarts key-age limits.
type linkGeneration struct {
	index, remoteIndex           uint32
	keys                         *noise.Keys
	born, removeAt, rekeyAt      Time
	rekeyRetryAt                 Time // A failed rekey can leave time for the peer to initiate.
	endpoint, local              netip.AddrPort
	addressOK                    bool
	lastReceive                  Time
	packetsSent, packetsReceived uint64
	rtt                          Time
	rttSent                      Time
	rttAt                        Time
	remoteRevision               Revision
	rosterProbe                  Time // Send stamp of the latest probe answered with remoteRevision.
	confirmation                 probeExchange
	ordinary                     probeExchange
	pathProbe                    probeExchange // A validated path awaiting its MTU write completion.
	mtu                          [3]probeExchange
	nextProbe, nextMTU           Time
	idleProgress                 Time
	probeUrgent                  bool
	mtuOK                        bool
	mtuFailures                  uint8
	mtuBackoff                   uint8
	lastMTU                      Time // Arrival of the last successful full-size reply.
}

func (g *linkGeneration) noteRoster(rev Revision, probe Time) {
	if g.remoteRevision != rev {
		g.remoteRevision = rev
		g.rosterProbe = 0
	}
	if rev.Version != 0 {
		g.rosterProbe = max(g.rosterProbe, probe)
	}
}

type probeExchange struct {
	id, stamp                         uint64
	flags                             uint8
	remote, local                     netip.AddrPort
	sentAt, receivedAt                Time
	deadline, retryAt                 Time
	sent, replied, repeated, inFlight bool
}

type pathCheck struct {
	generation       uint32
	remote, local    netip.AddrPort
	token            [16]byte
	trigger          uint64
	credit, sent     int // Authenticated, nonduplicate input and total output bytes.
	verified         bool
	expires, retryAt Time
	probe            probeExchange
}

type sendPurpose uint8

const (
	sendInit sendPurpose = iota + 1
	sendResponse
	sendConfirmation
	sendOrdinary
	sendMTU
	sendPathMTU
	sendTransportTrial
)

type linkSend struct {
	link       *linkState
	stream     *Stream
	attempt    uint64
	generation *linkGeneration // Pointer identity survives numerical index reuse.
	probe      uint64
	purpose    sendPurpose
	dispatched Time
}

type preauthSource struct {
	address netip.Addr
	bucket  tokenBucket
	last    Time
}

// LinkStatus is a snapshot of one UDP family, without cryptographic material.
// A confirmed generation is not Usable until its address and full MTU pass.
type LinkStatus struct {
	Peer                                    uint8
	IPv6                                    bool
	Pending, Initiator                      bool
	Index, PreviousIndex                    uint32
	PeerEpoch                               uint64
	Endpoint                                netip.AddrPort
	Confirmed, AddressVerified, MTU, Usable bool
	RTT                                     Time
	Cost                                    Time   // Zero until a probe measures the path.
	LossPermille                            uint16 // Zero while the loss window is below its minimum.
	LossSamples                             uint8
}

func (n *Node) Link(peer uint8, ipv6 bool) LinkStatus {
	s := LinkStatus{Peer: peer, IPv6: ipv6}
	if n.sessions == nil || n.sessions.peers[peer] == nil {
		return s
	}
	p := n.sessions.peers[peer]
	s.PeerEpoch = p.epoch
	family := 0
	if ipv6 {
		family = 1
	}
	l := p.links[family]
	if l == nil {
		return s
	}
	if a := l.pending; a != nil {
		s.Pending, s.Initiator = true, a.initiator
	}
	if g := l.current; g != nil {
		s.Index, s.Endpoint, s.Confirmed = g.index, g.endpoint, true
		s.AddressVerified, s.MTU, s.RTT = g.addressOK, g.mtuOK, g.rtt
		s.Usable = n.sessions.usable(l)
		if g.rtt != 0 {
			s.Cost = l.cost()
		}
		if l.quality != nil {
			s.LossPermille, s.LossSamples = l.quality.permille, l.quality.count
		}
	}
	if l.previous != nil {
		s.PreviousIndex = l.previous.index
	}
	return s
}

func familyOf(a netip.AddrPort) int {
	if a.Addr().Unmap().Is4() {
		return 0
	}
	return 1
}
func normalized(a netip.AddrPort) netip.AddrPort {
	if a.IsValid() {
		return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	}
	return a
}
func (e *sessionEngine) listener(family int) (netip.AddrPort, bool) {
	if e.bootstrap != 0 {
		bind := e.bootstrapLocal[family]
		return bind, bind.IsValid()
	}
	if e.policy == nil {
		return netip.AddrPort{}, false
	}
	for _, ep := range e.policy.View.Self.Endpoints {
		if ep.Profile == roster.UDP && familyOf(ep.Listen) == family {
			return ep.Listen, true
		}
	}
	return netip.AddrPort{}, false
}
func (e *sessionEngine) acceptsLocal(local netip.AddrPort) bool {
	bound, ok := e.listener(familyOf(local))
	return ok && local.IsValid() && local.Port() == bound.Port() && (bound.Addr().IsUnspecified() || local.Addr() == bound.Addr())
}
func (e *sessionEngine) usable(l *linkState) bool {
	return e.policy != nil && e.pathUsable(l) && l.current.remoteRevision.Version != 0 && l.loss() <= maxLossPermille &&
		(l.stream == nil || !l.stream.flow.stalled)
}

// A confirmed path can carry roster traffic. Selecting it for routed traffic
// also requires a successful full-size probe and reply on the current path.
// UDP sends both without IP fragmentation.
func (e *sessionEngine) pathUsable(l *linkState) bool {
	g := l.current
	return e.pathConfirmed(l) && g.mtuOK
}

func (e *sessionEngine) pathConfirmed(l *linkState) bool {
	g := l.current
	return e.self != 0 && g != nil && !l.down && g.addressOK && e.node.now < After(g.born, sendLifetime) &&
		(l.slot < tcpSlot || l.stream != nil && !l.stream.Closed())
}
func (e *sessionEngine) dropLink(l *linkState) {
	e.cancel(l, false)
	if l.stream != nil {
		e.releaseStream(l)
	}
	l.quality = nil
	if l.current != nil {
		e.forgetLink(l.current)
		l.current = nil
	}
	if l.previous != nil {
		e.forgetLink(l.previous)
		l.previous = nil
	}
	e.clearPaths(l)
}
func (e *sessionEngine) cancel(l *linkState, keep bool) {
	if !keep {
		l.endCandidateAttempt(ProbeCanceled, e.node.now)
	}
	if !keep && l.peer.coldWrite.link == l {
		l.peer.coldWrite = coldLinkWrite{}
	}
	a := l.pending
	if a == nil {
		return
	}
	if a.handshake != nil {
		a.handshake.Abort()
	}
	if !keep {
		delete(e.linkIndices, a.index)
		if a.generation != nil {
			a.generation.keys = nil
		}
	}
	for op, s := range e.linkSends {
		if s.link == l && s.attempt == a.id && (!keep || s.purpose == sendInit || s.purpose == sendResponse) {
			// Keep pacing information for a queued response or an initial
			// write whose reply overtook its completion. Attempt IDs keep
			// these results from advancing any replacement handshake.
			if s.purpose == sendResponse || s.purpose == sendInit && a.id == l.peer.coldWrite.attempt {
				continue
			}
			e.node.ops.Cancel(op)
			delete(e.linkSends, op)
		}
	}
	l.pending = nil
	e.linkPending--
}
func (e *sessionEngine) clearPaths(l *linkState) {
	for i, c := range l.paths {
		if c != nil {
			e.pathCount--
			l.paths[i] = nil
		}
	}
}
func (e *sessionEngine) index() (uint32, error) {
	var b [4]byte
	for range 16 {
		if !e.random(b[:]) {
			return 0, ErrIndex
		}
		index := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
		if index != 0 && e.linkIndices[index] == nil {
			return index, nil
		}
	}
	return 0, ErrIndex
}

// Completion records retain generation identity after expiry, without keeping
// its discarded traffic keys alive.
func (e *sessionEngine) forgetLink(g *linkGeneration) {
	delete(e.linkIndices, g.index)
	g.keys = nil
}
