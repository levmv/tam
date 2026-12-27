package node

import (
	"net/netip"

	"tam/internal/wire"
)

var zeroAddress netip.AddrPort

const (
	transportFallbackDelay = 600 * Second / 1000
	directLinkIdleTimeout  = 180 * Second
)

// The gate lasts until the first write result or until its link is abandoned.
// The peer can confirm the link before the adapter reports that write.
type coldLinkWrite struct {
	link    *linkState
	attempt uint64
}

func (p *peerState) nextColdAttempt() Time {
	if p.coldWrite.link != nil {
		return Never
	}
	return p.nextCold
}

// Keep room for a stream backup once a usable path exists. Until then, let
// cold attempts overlap. Established and incoming streams may carry traffic
// in the other direction, so only cancel surplus outbound dials before RESP.
func (e *sessionEngine) planColdStreams(p *peerState) int {
	var readyStreams, coldStreams int
	for _, l := range p.links[tcpSlot:] {
		if l != nil {
			if e.usable(l) {
				readyStreams++
			}
			if l.current == nil && l.hasCandidate() {
				coldStreams++
			}
		}
	}
	if coldStreams == 0 {
		return 0
	}
	spare := coldStreams
	if readyStreams != 0 {
		spare = max(0, 2-readyStreams)
	}
	for _, l := range p.links[:tcpSlot] {
		if l != nil && e.usable(l) {
			spare = max(0, 1-readyStreams)
			break
		}
	}
	// A stream that reached Noise RESP gets to finish confirming its keys.
	for _, l := range p.links[tcpSlot:] {
		if l != nil && l.current == nil && l.pending != nil && l.pending.generation != nil {
			spare = max(0, spare-1)
		}
	}
	for _, l := range p.links[tcpSlot:] {
		if l == nil || l.current != nil || l.pending == nil || l.pending.generation != nil {
			continue
		}
		if spare != 0 {
			spare--
		} else if l.pending.initiator {
			e.dropLink(l)
		}
	}
	return spare
}

func (e *sessionEngine) linkInitAt(l *linkState) Time {
	if e.initStopped || e.linkPending >= MaxPendingLinks || l.pending != nil || !e.desired(l) || !l.hasCandidate() {
		return Never
	}
	p := l.peer
	now := e.node.now
	after := l.retryAt
	if after > now && p.wantedUntil > now && e.routeLink(p) == nil {
		after = now
	}
	if g := l.current; g == nil {
		if l.slot >= tcpSlot && p.coldStreamSlots == 0 {
			return Never
		}
		after = max(after, p.nextColdAttempt(), l.acceptInitUntil)
	} else {
		after = max(after, p.nextRekey)
		if !l.down {
			due := l.rekeyDue()
			if g.keys != nil && g.keys.NeedsRekey() {
				due = g.rekeyRetryAt
			}
			after = max(after, due)
		}
	}
	return max(after, e.outgoing.when(now), p.linkOutgoing.when(now))
}

func (e *sessionEngine) takeLinkInit(l *linkState) {
	e.outgoing.take(e.node.now)
	l.peer.linkOutgoing.take(e.node.now)
	l.peer.initCursor = (l.slot + 1) % linkSlots
}

func (e *sessionEngine) resetBackoff(l *linkState) {
	l.retryAt = e.node.now
	l.failures = 0
	l.slowStep = 0
	l.lastProgress = e.node.now
}

func (l *linkState) retryAfterFailure(now Time, hasAlternative bool) {
	l.failures = min(l.failures+1, 16)
	delay := min(Time(1)<<min(l.failures-1, 6), 60) * Second
	if !hasAlternative {
		delay = min(delay, 30*Second)
		if l.peer.wantedUntil > now || l.useful && now < After(l.lastUseful, 30*Second) || l.lost && now < After(l.lostAt, 30*Second) {
			delay = 0
		}
	}
	if (hasAlternative || l.peer.wantedUntil <= now) && now >= After(l.lastProgress, 300*Second) {
		delay = min(Time(60)<<min(l.slowStep, 6), 3600) * Second
		l.slowStep = min(l.slowStep+1, 7)
	}
	l.retryAt = After(now, delay)
}

// A relay may become the only path to an active destination after a long
// retry was scheduled. Shorten it once, without restarting the backoff.
// Background relay maintenance also sets p.wantedUntil, so use E2E demand.
func (e *sessionEngine) limitRelayRetry(l *linkState) {
	const limit = 60 * Second
	now, p := e.node.now, l.peer
	if l.retryAt-now <= limit || p.e2e == nil || p.e2e.wantedUntil <= now {
		return
	}
	if hop := e.meshLink(p.identity.NodeID); hop != nil && hop.peer != p && e.bestLink(p) == nil {
		l.retryAt = After(now, limit)
	}
}

func (e *sessionEngine) networkChanged() {
	for _, p := range e.peers {
		if p != nil {
			p.transportTrial = nil
			p.transportAfter = 0
			if p.e2e != nil {
				e.resetE2EBackoff(p.e2e)
			}
			for _, l := range p.links {
				if l != nil {
					e.resetBackoff(l)
					e.clearPaths(l)
					l.quality = nil
					if e.active(l) {
						l.activeSince = e.node.now
					}
					if l.current != nil {
						g := l.current
						g.rekeyRetryAt = 0
						if l.stream != nil {
							continue
						}
						// The route can change while both UDP addresses stay the same.
						// Old probe replies must not revalidate the new network path.
						g.mtuOK, g.mtuFailures, g.mtuBackoff = false, 0, 0
						clear(g.mtu[:])
						g.ordinary, g.pathProbe = probeExchange{}, probeExchange{}
						g.rtt, g.rttSent, g.rttAt = 0, 0, 0
						g.nextProbe, g.nextMTU, g.probeUrgent = e.node.now, e.node.now, true
					}
				}
			}
		}
	}
}

func (e *sessionEngine) networkResumed() {
	// A TCP or WebSocket may survive locally after a sleeping host has
	// lost its network path. Open fresh streams instead of waiting for TCP.
	for _, p := range e.peers {
		if p == nil {
			continue
		}
		for _, l := range p.links[tcpSlot:] {
			if l != nil && l.stream != nil {
				e.dropLink(l)
			}
		}
	}
	e.networkChanged()
}

func (e *sessionEngine) active(l *linkState) bool {
	if s := l.stream; s != nil && (s.flow.sent != s.flow.acked || s.flow.stalled) {
		return true
	}
	if l.useful && e.node.now < After(l.lastUseful, Second) {
		return true
	}
	if e.routes != nil && e.node.now < e.routes.activeUntil && l.peer.background && e.lsa.authors[l.peer.identity.NodeID].Relay {
		return true
	}
	s := l.peer.e2e
	return s != nil && (s.queue.count+s.readyData.packets > 0 || s.pending != nil) || e.diagnosticWaiting(l.peer)
}

func (e *sessionEngine) livenessDeadline(l *linkState, g *linkGeneration) Time {
	if s := l.stream; s != nil && s.flow.sent != s.flow.acked {
		return Never // The stream has separate deadlines for ACK progress.
	}
	if e.active(l) {
		floor := 600 * Second / 1000
		if l.slot < tcpSlot {
			floor = 700 * Second / 1000
		}
		return After(max(l.lastReceive, l.activeSince), max(floor, 4*g.rtt))
	}
	return After(l.lastReceive, idleReceiveTimeout)
}
func (e *sessionEngine) desired(l *linkState) bool {
	if e.bootstrap != 0 && len(l.addresses) == 0 {
		return false
	}
	return l.peer.background || max(l.peer.wantedUntil, l.peer.bootstrapUntil) > e.node.now || l.current != nil
}

func (e *sessionEngine) canIdleDirect(p *peerState) bool {
	// A relay can have subscribers whose local policy is the only place that
	// lists this link as background. Keep links with a relay at either end.
	return e.routes != nil && e.routes.graph != nil &&
		!e.canRelay() && !e.lsa.authors[p.identity.NodeID].Relay
}

func (e *sessionEngine) idleLinkDeadline(p *peerState) Time {
	if p.idleCheckAt == 0 || !e.canIdleDirect(p) {
		return Never
	}
	return p.idleCheckAt
}

func (e *sessionEngine) closeIdleLinks(p *peerState) {
	connected := false
	for _, l := range p.links {
		if l != nil && l.current != nil {
			connected = true
			if e.active(l) {
				p.idleCheckAt = After(e.node.now, directLinkIdleTimeout)
				return
			}
		}
	}
	if !connected {
		p.idleCheckAt = 0
		return
	}
	if until := max(p.wantedUntil, p.bootstrapUntil); until > e.node.now {
		p.idleCheckAt = until
		return
	}
	p.idleCheckAt = After(e.node.now, directLinkIdleTimeout)
	if !e.routes.hasRelayPath(e, p.identity.NodeID) {
		return
	}
	for _, l := range p.links {
		if l != nil {
			e.dropLink(l)
			e.resetBackoff(l)
		}
	}
	p.idleCheckAt = 0
	p.idleClosed = true
}

func (l *linkState) rekeyDue() Time {
	g := l.current
	return max(g.rekeyAt, g.rekeyRetryAt)
}

func (e *sessionEngine) withdrawMTU(l *linkState, g *linkGeneration) {
	g.mtuOK = false
	if l.stream != nil {
		e.markDown(l)
		return
	}
	// Keep the confirmed UDP path for short control messages. A different
	// advertised address can still be tried before the next scheduled rekey.
	for _, address := range l.addresses {
		if address != g.endpoint {
			l.learned = zeroAddress
			g.rekeyAt = e.node.now
			break
		}
	}
}

func (e *sessionEngine) markDown(l *linkState) {
	if l.down && l.stream == nil {
		return
	}
	l.down = true
	e.scheduleMaintenance(e.node.now)
	l.lost = true
	l.lostAt = e.node.now
	l.recoveries = 0
	if l.stream != nil {
		e.dropLink(l)
		l.retryAt = e.node.now
		return
	}
	// A path failure can be a latency increase. Retaining a short RTT here
	// would discard every slower probe before it could teach us the new RTT.
	if g := l.current; g != nil {
		g.rtt, g.rttSent, g.rttAt = 0, 0, 0
		l.quality = nil
		g.nextProbe, g.probeUrgent = e.node.now, true
		if g.mtuOK {
			// Keep idle results only while the path stays live. An old probe
			// reply cannot confirm the path after it has gone down.
			g.mtuOK, g.mtuFailures = false, 0
			clear(g.mtu[:])
			g.nextMTU = e.node.now
		}
	}
	e.cancel(l, false)
	l.retryAt = e.node.now
}

// Expiry is inclusive and precedes event handling, matching Loop's timer
// priority. Liveness expiry retains receive keys until their removal deadline.
func (e *sessionEngine) expire() {
	now := e.node.now
	for _, p := range e.peers {
		if p != nil {
			if now >= e.idleLinkDeadline(p) {
				e.closeIdleLinks(p)
			}
			for _, l := range p.links {
				if l != nil {
					e.expireStream(l)
					if l.tcpUntil != 0 && now >= l.tcpUntil {
						e.dropLink(l)
						l.retryAt = now
					}
					if a := l.pending; a != nil && (now >= a.deadline || a.generation != nil && now >= After(a.generation.born, receiveLifetime)) {
						e.node.status.Counters.Timeout++
						l.noteHandshake(ProbeTimeout, now)
						e.failure(l)
					}
					if g := l.previous; g != nil && now >= g.removeAt {
						e.forgetLink(g)
						l.previous = nil
					}
					if g := l.current; g != nil {
						if now >= After(g.born, sendLifetime) {
							e.clearPaths(l)
						}
						if now >= After(g.born, receiveLifetime) {
							e.markDown(l)
							if l.current != nil {
								e.forgetLink(g)
								l.current = nil
								e.clearPaths(l)
							}
						} else {
							if now >= e.livenessDeadline(l, g) {
								if !l.down && g.mtuOK {
									l.noteReachability(ProbeTimeout, now)
								}
								e.markDown(l)
							}
							if l.quality != nil && now >= l.quality.deadline {
								wasUsable := l.loss() <= maxLossPermille
								l.quality.update(now)
								if wasUsable && l.loss() > maxLossPermille {
									g.nextProbe, g.probeUrgent = now, true
								}
							}
							for i := range g.mtu {
								probe := &g.mtu[i]
								if probe.id != 0 && !probe.replied && now >= probe.deadline {
									l.candidate(probe.remote).note(probeEvent{l.fullProbeStage(), ProbeTimeout, now})
									*probe = probeExchange{}
									if g.mtuFailures < mtuFailureLimit {
										g.mtuFailures++
										if g.mtuFailures == mtuFailureLimit {
											e.withdrawMTU(l, g)
										}
									}
									if l.slot < tcpSlot && g.mtuFailures == mtuFailureLimit {
										e.backoffMTU(g)
										break
									}
								}
							}
						}
					}
					for i, c := range l.paths {
						if c != nil && (now >= c.expires || l.current == nil || l.current.index != c.generation) {
							l.paths[i] = nil
							e.pathCount--
						}
					}
				}
			}
		}
	}
}

// drive visits all peers from a rotating start. Buckets and the pending cap
// limit admitted work; moving the start prevents a fixed low-NodeID preference
// when a refill or completion frees only one slot.
func (e *sessionEngine) drive(out *[]Action) {
	e.driveDiagnostics(out)
	if e.self == 0 {
		return
	}
	now := e.node.now
	e.wake = Never
	for offset := range 254 {
		id := (int(e.cursor)+offset)%254 + 1
		p := e.peers[id]
		if p == nil {
			continue
		}
		p.coldStreamSlots = e.planColdStreams(p)
		start := p.initCursor
		for i := range linkSlots {
			l := p.links[(start+i)%linkSlots]
			if l == nil || !streamWriterReady(l) {
				continue
			}
			e.limitRelayRetry(l)
			g := l.current
			if e.linkInitAt(l) <= now {
				e.takeLinkInit(l)
				e.begin(l)
				if l.pending != nil {
					if g == nil {
						p.coldWrite = coldLinkWrite{link: l, attempt: l.pending.id}
						if l.slot >= tcpSlot {
							p.coldStreamSlots--
						}
					} else {
						p.nextRekey = After(now, Second)
					}
				}
			}
			if a := l.pending; a != nil {
				if a.initiator && a.generation == nil && !a.inFlight && now >= a.repeatAt {
					ready := max(e.outgoing.when(now), p.linkOutgoing.when(now))
					if a.budgeted {
						ready = now
					}
					if ready > now {
						a.repeatAt = ready
					} else if e.emitRaw(l, a.remote, a.local, a.init[:], linkSend{link: l, attempt: a.id, purpose: sendInit}, out) {
						if !a.budgeted {
							e.takeLinkInit(l)
						}
						a.budgeted = false
						a.inFlight = true
					} else {
						a.repeatAt = After(now, localRetry)
					}
				} else if !a.initiator && !a.sent && !a.inFlight && now >= a.repeatAt {
					if e.allowService(p) && e.emitRaw(l, a.remote, a.local, a.response[:], linkSend{link: l, attempt: a.id, purpose: sendResponse}, out) {
						a.inFlight = true
						p.responsePending++
					} else {
						a.repeatAt = After(now, localRetry)
					}
				} else if a.initiator && a.generation != nil {
					probe := &a.generation.confirmation
					if !probe.replied && !probe.inFlight && now >= probe.retryAt {
						e.sendProbe(l, a.generation, probe, sendConfirmation, a.id, out)
					}
				}
			}
			g = l.current
			e.driveStreamControl(l, out)
			if g == nil || now >= After(g.born, sendLifetime) || !streamWriterReady(l) {
				continue
			}
			if g.addressOK {
				e.deferIdleProbe(l, g)
				if now >= e.mtuDue(l, g) {
					for i := range g.mtu {
						if g.mtu[i].id == 0 || g.mtu[i].replied && !g.mtu[i].inFlight {
							g.mtu[i] = e.newProbe(wire.ProbeFlagMTU, g.endpoint, g.local)
							break
						}
					}
					g.nextMTU = After(now, e.mtuInterval(g.mtuBackoff))
				}
				for i := range g.mtu {
					probe := &g.mtu[i]
					if probe.id != 0 && !probe.sent && !probe.inFlight && now >= probe.retryAt {
						e.sendProbe(l, g, probe, sendMTU, 0, out)
						// A failing UDP size check cannot replace the short reachability probe.
						if probe.inFlight && (g.mtuFailures == 0 || l.slot >= tcpSlot) {
							g.nextProbe, g.probeUrgent = After(now, e.probeInterval(l)), false
							if ordinary := &g.ordinary; !ordinary.sent && !ordinary.inFlight {
								*ordinary = probeExchange{}
							}
						}
					}
				}
				probe := &g.ordinary
				if (probe.id == 0 || probe.sent && !probe.inFlight) && now >= g.nextProbe {
					*probe = e.newProbe(0, g.endpoint, g.local)
					g.nextProbe = After(now, e.probeInterval(l))
				}
				if probe.id != 0 && !probe.sent && !probe.inFlight && now >= probe.retryAt {
					e.sendProbe(l, g, probe, sendOrdinary, 0, out)
					if probe.inFlight {
						g.probeUrgent = false
					}
				}
			}
			for _, c := range l.paths {
				if c != nil {
					if !c.verified && now >= c.retryAt {
						e.challenge(l, g, c, out)
					}
					if c.verified && c.probe.id != 0 && !c.probe.sent && !c.probe.inFlight && now >= c.probe.retryAt {
						e.sendProbe(l, g, &c.probe, sendPathMTU, 0, out)
					}
				}
			}
		}
		selected := p.selectedLink
		e.selectTransport(p, out)
		if p.selectedLink != selected {
			e.markDataRoutesChanged()
			// Losing the last route makes a backed-off UDP path worth trying now.
			if selected != nil && p.selectedLink == nil && p.wantedUntil > now && e.meshLink(p.identity.NodeID) == nil {
				for _, l := range p.links[:tcpSlot] {
					if l != nil && l.current != nil && l.current.mtuBackoff != 0 {
						l.current.nextMTU = min(l.current.nextMTU, now)
					}
				}
			}
		}
	}
	e.cursor = uint8((int(e.cursor) + 1) % 254)
	if e.lsa != nil {
		e.lsa.drive(out)
		if e.node.dataReady() {
			e.routes.drive(e)
		}
	}
	e.driveE2E(out)
	e.driveTransit(out)
	e.driveData(out)
}

func (e *sessionEngine) nextDeadline() Time {
	if e.self == 0 {
		return Never
	}
	now := e.node.now
	next := e.wake
	if e.data != nil {
		next = min(next, e.data.deadline)
	}
	if e.transit != nil {
		next = min(next, e.transit.deadline)
	}
	if e.lsa != nil {
		next = min(next, e.lsa.deadline)
		if e.node.dataReady() {
			next = min(next, e.routes.deadline)
		}
	}
	for _, p := range e.peers {
		if p != nil {
			next = min(next, e.idleLinkDeadline(p))
			for _, l := range p.links {
				if l != nil {
					writable := streamWriterReady(l)
					if l.stream != nil {
						next = min(next, l.stream.flow.deadline(l.current != nil))
					}
					if l.tcpUntil != 0 {
						next = min(next, l.tcpUntil)
					}
					if a := l.pending; a != nil {
						next = min(next, a.deadline)
						if writable && !a.inFlight && (a.generation == nil || !a.initiator) {
							if a.initiator || !a.sent {
								next = min(next, a.repeatAt)
							}
						}
						if a.generation != nil {
							next = min(next, After(a.generation.born, receiveLifetime))
							if writable && a.initiator && !a.generation.confirmation.replied && !a.generation.confirmation.inFlight {
								next = min(next, a.generation.confirmation.retryAt)
							}
						}
					} else if writable {
						next = min(next, e.linkInitAt(l))
					}
					if l.previous != nil {
						next = min(next, l.previous.removeAt)
					}
					if g := l.current; g != nil {
						if l.quality != nil {
							next = min(next, l.quality.deadline)
						}
						next = min(next, After(g.born, receiveLifetime))
						if !l.down {
							next = min(next, e.livenessDeadline(l, g))
						}
						if now < After(g.born, sendLifetime) && g.addressOK {
							if writable && !g.ordinary.inFlight {
								if g.ordinary.id == 0 || g.ordinary.sent {
									next = min(next, g.nextProbe)
								} else {
									next = min(next, g.ordinary.retryAt)
								}
							}
							if writable {
								next = min(next, e.mtuDue(l, g))
							}
							for i := range g.mtu {
								probe := &g.mtu[i]
								if probe.id != 0 && !probe.replied {
									next = min(next, probe.deadline)
									if writable && !probe.sent && !probe.inFlight {
										next = min(next, probe.retryAt)
									}
								}
							}
						}
					}
					for _, c := range l.paths {
						if c != nil {
							next = min(next, c.expires)
							if !c.verified {
								next = min(next, c.retryAt)
							} else if c.probe.id != 0 && !c.probe.sent && !c.probe.inFlight {
								next = min(next, c.probe.retryAt)
							}
						}
					}
				}
			}
		}
	}
	return min(next, e.e2eDeadline(), e.diagnosticDeadline())
}
