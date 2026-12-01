package node

import (
	"io"
	"net/netip"
	"slices"
	"time"

	"tam/internal/join"
	"tam/internal/roster"
	"tam/internal/session"
	"tam/internal/session/noise"
	"tam/internal/wire"
)

// peerState holds admission and freshness shared by both session layers.
// epoch is the highest authenticated BootEpoch accepted for this identity.
// A higher epoch discards older sessions in both layers; lower epochs cannot
// recreate them. The handshake that establishes the higher epoch is retained.
type peerState struct {
	identity                       roster.Identity
	epoch                          uint64
	replay                         [2]session.InitReplay // Link, then E2E; sequence uses the same order.
	sequence                       [2]uint32
	linkIncoming                   tokenBucket
	linkOutgoing                   tokenBucket
	service                        tokenBucket
	lastResponse                   Time
	responsePending                int
	wantedUntil                    Time
	bootstrapUntil                 Time
	idleCheckAt                    Time // Zero until a link opens. Rekey does not postpone an idle check.
	idleClosed                     bool // Direct links were closed locally while a relay path was available.
	nextCold, nextRekey            Time
	coldWrite                      coldLinkWrite
	initCursor                     int // Rotate INIT budget admission across candidate slots.
	coldStreamSlots                int // Additional outgoing streams admitted by the current backup plan.
	selectedLink                   *linkState
	transportTrial                 *transportTrial
	transportAfter                 Time // Earliest next comparison after a trial or failover.
	background                     bool
	direct                         bool
	links                          [linkSlots]*linkState
	e2e                            *e2eSession
	e2eIncoming, e2eOutgoing       tokenBucket
	e2eCompute, diagnosticIncoming tokenBucket
	e2eLastResponse                Time
	e2eResponsePending             int
	unknownAfter, diagnosticAfter  Time
	diagnosticSlot                 uint8     // Unsent request holding a permit, plus one; zero means none.
	lastReplyAt                    Time      // Orders replies processed out of arrival order.
	lastReplyWall                  time.Time // Wall time of the last matched probe or diagnostic reply.
	rosterHint                     roster.Revision
	lsaRosterHint                  roster.Revision // Revision announced by an LSA carried by this peer.
	lsaHintUntil                   Time
	rosterChecked                  roster.Revision // Last hint already covered by local history.
	rosterOverLimit                roster.Revision // Hint that could not resolve the conflict at its limit.
	rosterLimit                    *roster.Branches
	rosterRefresh                  Time // Most recent signing refresh that tried to connect.
	rosterAfter                    Time
	rosterFailures                 uint8
	lsa                            *lsaPeer
	transitService                 tokenBucket
}

// sessionEngine coordinates link and E2E sessions. Before the first view, an
// invitation can supply one link peer for roster exchange.
type sessionEngine struct {
	node                        *Node
	policy                      *Policy
	pins                        roster.Service
	self                        uint8
	bootstrap                   join.Direction
	bootstrapLocal              [2]netip.AddrPort
	bootstrapListen             netip.AddrPort // Temporary bind allowed to receive an INIT.
	peers                       [256]*peerState
	exitGrants                  [256]exitAccess
	servesIPv4Exit              bool
	servesIPv6Exit              bool
	proxyPeers                  bool
	byKey                       map[[32]byte]*peerState
	linkIndices                 map[uint32]*linkState
	linkSends                   map[OpID]linkSend
	streamSends                 map[OpID]*Stream
	streamReserve               uint64
	issuer                      session.InitIssuer
	serial                      uint64 // Identifies link and E2E attempts to their send completions.
	linkPending, pathCount      int
	incoming, outgoing, service tokenBucket
	sources                     [maxPreauthSources]preauthSource
	cursor                      uint8
	wake                        Time
	ever                        bool
	initStopped                 bool
	e2eIndices                  map[uint32]*peerState
	e2eSends                    map[OpID]e2eSend
	e2ePending                  int
	waitingBytes                int
	readyBytes                  int
	readyPackets                int
	queuedPackets               int
	queuedBytes                 int
	controlQueued               queueUsage
	localControlQueued          queueUsage
	e2eCompute                  tokenBucket
	diagnosticIncoming          tokenBucket
	diagnosticOutgoing          tokenBucket
	diagnostic                  [MaxPendingDiagnostics]diagnosticRequest
	trafficReports              []trafficReportRequest // Awaiting the current kernel snapshot.
	diagnosticCursor            uint8
	lsa                         *lsaExchange
	routes                      *meshRoutes
	udpEnvelope                 [2]*udpEnvelope
	envelopeScratch             []byte
	transit                     *transitState
	transitData                 tokenBucket
	data                        *dataScheduler
	queueOrder                  uint64
	flow                        flowLabeler
	// Reuse AAD scratch to avoid per-packet allocations through the cipher
	// interface. Cipher calls finish before the next event can use it.
	e2eAAD [wire.FrameAADSize]byte
}

// Packet activity updates only its own sessions. Earlier deadlines must pull
// the cached wakeup forward; later ones may leave a harmless early wakeup.
// Immediate work and non-DATA events run the shared coordinator, which also
// revisits peers waiting for global budgets or operation slots.
func (e *sessionEngine) scheduleMaintenance(at Time) {
	n := e.node
	n.sessionDeadline = min(n.sessionDeadline, at)
	if at <= n.now {
		n.sessionWork = true
	}
}

func newSessionEngine(n *Node, policy *Policy) (*sessionEngine, error) {
	e := &sessionEngine{node: n, byKey: make(map[[32]byte]*peerState), linkIndices: make(map[uint32]*linkState), linkSends: make(map[OpID]linkSend),
		incoming: newBucket(linkInitBurst, linkInitRate, n.now), outgoing: newBucket(linkInitBurst, linkInitRate, n.now), service: newBucket(linkServiceRate, linkServiceRate, n.now), wake: Never}
	e.e2eIndices, e.e2eSends = make(map[uint32]*peerState), make(map[OpID]e2eSend)
	e.e2eCompute, e.diagnosticOutgoing = newBucket(16, 16, n.now), newBucket(diagnosticSendBurst, diagnosticSendRate, n.now)
	e.transitData = newTransitDataBucket(n.env.TransitMaxMbps, n.now)
	if err := e.install(policy); err != nil {
		return nil, err
	}
	return e, nil
}

// install revalidates every session before the next packet or timer can use it.
// Retained peer objects carry the exact admitted identity. Unrelated revisions
// keep attempts and keys; changed identities, profiles, listeners or withdrawn
// catalog targets cancel the affected state synchronously.
// The caller owns durable acceptance and DATA gating. An installation error
// disables sessions rather than leaving the prior snapshot active.
func (e *sessionEngine) install(policy *Policy) (err error) {
	defer func() {
		if err != nil {
			e.close()
		}
	}()
	n := e.node
	bootstrap := e.bootstrap
	if policy != nil {
		if n.env.Pool == nil || n.env.Pool.BufferSize() < wire.MaxLinkMessage {
			return ErrEnvironment
		}
		if err := roster.ValidateService(policy.Service); err != nil {
			return err
		}
		if bootstrap != 0 {
			if e.pins.NetPublic != policy.Service.NetPublic {
				return roster.ErrNetwork
			}
		} else if e.pins.NetPublic != (roster.Key{}) {
			if err := roster.CheckNetwork(policy.Service, e.pins); err != nil {
				return err
			}
		}
		e.pins = policy.Service
		v := policy.View
		if n.env.Keys.IsClosed() || roster.ValidateView(v, policy.Service) != nil || v.Self.Identity.DHPublic != roster.Key(n.env.Keys.DHPublic()) || v.Self.Identity.SignPublic != roster.Key(n.env.Keys.SignPublic()) || policy.Revision.Version == 0 || policy.Revision.Hash == (roster.Key{}) {
			return ErrPolicy
		}
	}
	if policy == nil {
		e.close()
		return nil
	}
	oldID := uint8(0)
	if e.policy != nil {
		oldID = e.policy.View.Self.Identity.NodeID
	}
	if oldID != 0 && oldID != policy.View.Self.Identity.NodeID {
		e.close()
	}
	if !e.flow.initialized {
		e.flow, err = newFlowLabeler(n.env.Keys)
		if err != nil {
			return err
		}
	}
	e.policy = policy
	e.self = policy.View.Self.Identity.NodeID
	previousListeners := e.udpEnvelope
	if err := e.installUDPListeners(policy.View.Self.Endpoints); err != nil {
		return err
	}
	e.clearBootstrap()
	e.configureDiagnosticBudget(len(policy.Service.Members))
	var admitted [256]roster.Identity
	var admissions [256]*roster.Admission
	var dials [256][]roster.DialEndpoint
	var background [256]bool
	for _, r := range policy.View.Background {
		background[r.NodeID] = true
	}
	for i := range policy.View.Admissions {
		a := &policy.View.Admissions[i]
		admissions[a.Node.NodeID] = a
	}
	for _, p := range policy.View.Peers {
		id := p.Identity.NodeID
		if admissions[id] != nil {
			admitted[id] = p.Identity
		}
	}
	for _, dial := range policy.View.Dial {
		dials[dial.Node.NodeID] = dial.Endpoints
	}
	clear(e.byKey)
	for id := 1; id < 255; id++ {
		identity := admitted[id]
		p := e.peers[id]
		// The invitation knows only the link key. Keep the epoch, replay
		// window and confirmed link for the same peer in the first view.
		if bootstrap != 0 && p != nil && p.identity.Ref() == identity.Ref() {
			p.identity = identity
			if bootstrap&join.Dial != 0 {
				// The real listener can replace the temporary dial socket.
				// Reconnect from the new port while the peer is reachable.
				p.wantedUntil = After(n.now, 30*Second)
			}
		}
		if p != nil && p.identity != identity {
			e.dropQueue(p)
			e.dropPeer(p, nil, nil)
			e.peers[id] = nil
			p = nil
		}
		if identity.NodeID == 0 {
			continue
		}
		if p == nil {
			p = e.newPeer(identity)
			e.peers[id] = p
		}
		admission := admissions[id]
		p.direct = len(admission.Profiles) != 0
		if p.direct {
			e.byKey[[32]byte(identity.DHPublic)] = p
		}
		p.background = background[id]
		udpAllowed := slices.Contains(admission.Profiles, roster.UDP)
		for family := range 2 {
			local, ok := e.listener(family)
			l := p.links[family]
			if !ok || !udpAllowed {
				if l != nil {
					e.dropLink(l)
					p.links[family] = nil
				}
				continue
			}
			if l == nil {
				l = &linkState{peer: p, slot: family, family: family, local: local, retryAt: n.now}
				p.links[family] = l
			}
			keys := admission.UDPEnvelope[family]
			codec, err := n.installUDPEnvelope(l.envelope, keys)
			if err != nil {
				return err
			}
			if g := l.current; g != nil && ((codec == nil) != (l.envelope == nil) ||
				(e.udpEnvelope[family] == nil) != (previousListeners[family] == nil)) {
				// Enabling or removing the envelope changes the probed size.
				e.clearPaths(l)
				clear(g.mtu[:])
				g.mtuOK, g.mtuFailures, g.mtuBackoff, g.nextMTU = false, 0, 0, n.now
			}
			l.envelope = codec
			if l.local != local {
				e.dropLink(l)
				l.local = local
				e.resetBackoff(l)
				if p.e2e != nil {
					e.resetE2EBackoff(p.e2e)
				}
			}
			var dial roster.DialEndpoint
			for _, ep := range dials[id] {
				if ep.Profile == roster.UDP && familyOf(ep.Addresses[0]) == family {
					dial = ep
					break
				}
			}
			addresses := dial.Addresses
			if !slices.Equal(l.addresses, addresses) {
				l.pruneCandidates(addresses)
				if p.e2e != nil {
					e.resetE2EBackoff(p.e2e)
				}
				if slices.Contains(l.addresses, l.learned) && !slices.Contains(addresses, l.learned) {
					l.learned = netip.AddrPort{}
				}
				e.resetBackoff(l)
				l.nextAddress = 0
				if l.current != nil {
					l.current.rekeyRetryAt = 0
				}
			}
			l.addresses, l.dial = addresses, dial
			if a := l.pending; a != nil && a.catalog && !slices.Contains(addresses, a.remote) {
				e.cancel(l, false)
			}
		}
		e.installStreamLinks(p, admission.Profiles, dials[id], policy.View.Self.Endpoints)
	}
	e.refreshExitGrants()
	e.ever = true
	e.markDataRoutesChanged()
	if n.roster != nil {
		if e.lsa == nil {
			e.lsa = newLSAExchange(e)
		}
		changedAuthors := e.lsa.install(policy)
		if !e.canRelay() {
			e.closeTransit()
		}
		if e.routes == nil {
			e.routes = &meshRoutes{deadline: Never}
		} else {
			e.routes.reset(changedAuthors)
		}
	}
	return nil
}

func (e *sessionEngine) newPeer(identity roster.Identity) *peerState {
	now := e.node.now
	p := &peerState{identity: identity, linkIncoming: newBucket(peerInitBurst, peerInitRate, now), linkOutgoing: newBucket(peerInitBurst, peerInitRate, now),
		service: newBucket(peerServiceRate, peerServiceRate, now), lastResponse: -Second, e2eLastResponse: -Second}
	p.e2eIncoming, p.e2eOutgoing = newBucket(4, 1, now), newBucket(4, 1, now)
	p.e2eCompute, p.diagnosticIncoming = newBucket(4, 4, now), newBucket(4, 1, now)
	return p
}

func (e *sessionEngine) close() {
	e.closeTransit()
	e.dropData(true, false, 0)
	e.data = nil
	for _, p := range e.peers {
		if p != nil {
			e.dropQueue(p)
			e.dropPeer(p, nil, nil)
		}
	}
	clear(e.peers[:])
	clear(e.byKey)
	e.trafficReports = nil
	for op := range e.linkSends {
		e.node.ops.Cancel(op)
	}
	clear(e.linkSends)
	for op := range e.e2eSends {
		e.node.ops.Cancel(op)
	}
	clear(e.e2eSends)
	e.policy = nil
	e.flow = flowLabeler{}
	e.lsa = nil
	e.routes = nil
	e.udpEnvelope = [2]*udpEnvelope{}
	e.envelopeScratch = nil
	e.self = 0
	e.clearBootstrap()
}
func (e *sessionEngine) dropPeer(p *peerState, keep *linkAttempt, keepE2E *e2eAttempt) {
	p.idleCheckAt = 0
	p.idleClosed = false
	e.resetE2E(p, keepE2E)
	for _, l := range p.links {
		if l != nil {
			if l.stream != nil && (keep == nil || l.pending != keep) {
				e.dropLink(l)
			}
			if l.pending != keep {
				e.cancel(l, false)
			}
			if l.current != nil {
				e.forgetLink(l.current)
				l.current = nil
			}
			if l.previous != nil {
				e.forgetLink(l.previous)
				l.previous = nil
			}
			e.clearPaths(l)
			l.down = true
			l.retryAt = e.node.now
		}
	}
}
func (e *sessionEngine) random(dst []byte) bool {
	if _, err := io.ReadFull(e.node.env.Rand, dst); err != nil {
		e.node.status.Counters.Random++
		return false
	}
	return true
}

func (e *sessionEngine) handshakeIDAvailable() bool {
	if e.serial != ^uint64(0) {
		return true
	}
	e.node.status.SessionErr, e.initStopped = ErrOperation, true
	return false
}

func (e *sessionEngine) layerHandshake(context noise.Context, initiator bool, peer [32]byte) (*noise.Handshake, error) {
	private, err := e.node.env.Keys.DHPrivate()
	if err != nil {
		return nil, err
	}
	defer clear(private[:])
	return noise.New(noise.Config{Context: context, Initiator: initiator,
		LocalPrivate: private, PeerPublic: peer, Random: e.node.env.Rand})
}
