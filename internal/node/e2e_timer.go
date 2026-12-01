package node

import "tam/internal/wire"

func (e *sessionEngine) e2eNeeded(p *peerState) bool {
	s := p.e2e
	if s == nil {
		return false
	}
	if s.recoveryNeeded {
		return true
	}
	waiting := s.queue.count+s.readyData.packets > 0
	useful := waiting || e.diagnosticWaiting(p) || s.keepalive || s.useful && e.node.now < After(s.lastUseful, Second)
	if s.current == nil {
		return waiting || e.node.now < s.wantedUntil || e.diagnosticWaiting(p)
	}
	if !useful {
		return false
	}
	g := s.current
	return e.node.now >= g.rekeyAt || g.keys != nil && g.keys.NeedsRekey()
}

func (e *sessionEngine) expireE2E() {
	now := e.node.now
	for _, p := range e.peers {
		if p == nil || p.e2e == nil {
			continue
		}
		s := p.e2e
		e.expireQueue(p)
		idle := s.firstActivatedAt
		if s.useful {
			idle = s.lastUseful
		}
		if idle != Never && now >= After(idle, e2eIdleLifetime) {
			e.resetE2E(p, nil)
			s.firstActivatedAt, s.useful = Never, false
			if s.queue.count+s.readyData.packets == 0 && !e.diagnosticWaiting(p) {
				p.e2e = nil
				continue
			}
		}
		if a := s.pending; a != nil && (now >= a.deadline || a.generation != nil && now >= After(a.generation.born, receiveLifetime)) {
			e.node.status.Counters.Timeout++
			e.e2eFailure(p)
		}
		if g := s.previous; g != nil && now >= g.removeAt {
			e.forgetE2E(g)
			s.previous = nil
		}
		if g := s.current; g != nil && now >= After(g.born, receiveLifetime) {
			e.forgetE2E(g)
			s.current = nil
		}
		if now >= s.watchDeadline {
			e.demand(p.identity.NodeID)
			s.recoveryNeeded, s.retryAt, s.watchDeadline = true, now, Never
		}
		e.updateQueueBudget(p, !e.e2eCanSend(s))
		if s.readyData.packets != 0 && !e.e2eCanSend(s) {
			e.markDataRoutesChanged()
		}
	}
}

func (e *sessionEngine) driveE2E(out *[]Action) {
	now := e.node.now
	for offset := range 254 {
		id := (int(e.cursor)+offset)%254 + 1
		p := e.peers[id]
		if p == nil || p.e2e == nil {
			continue
		}
		s := p.e2e
		if !e.initStopped && e.e2ePending < MaxPendingE2E && s.pending == nil && e.e2eNeeded(p) && now >= s.retryAt && e.routeLink(p) != nil && e.outgoing.when(now) <= now && p.e2eOutgoing.when(now) <= now {
			e.outgoing.take(now)
			p.e2eOutgoing.take(now)
			e.beginE2E(p)
		}
		if a := s.pending; a != nil {
			if a.generation == nil && !a.inFlight && now >= a.retryAt {
				ready := max(e.outgoing.when(now), p.e2eOutgoing.when(now))
				if a.budgeted {
					ready = now
				}
				if now < ready {
					a.retryAt = ready
				} else if e.sendE2EHandshake(p, a.init[:], e2eSend{peer: p, attempt: a.id, purpose: e2eSendInit}, out) {
					if !a.budgeted {
						e.outgoing.take(now)
						p.e2eOutgoing.take(now)
					}
					a.inFlight, a.budgeted = true, false
				} else {
					a.retryAt = After(now, localRetry)
				}
			} else if !a.initiator && !a.sent && !a.inFlight && now >= a.retryAt {
				if e.sendE2EHandshake(p, a.response[:], e2eSend{peer: p, attempt: a.id, purpose: e2eSendResponse}, out) {
					a.inFlight = true
					p.e2eResponsePending++
				} else {
					a.retryAt = After(now, localRetry)
				}
			} else if a.initiator && a.generation != nil && !a.generation.confirm.received && !a.generation.confirm.inFlight && now >= a.generation.confirm.retryAt {
				e.sendE2EConfirmation(p, a.generation, wire.ConfirmRequest, out)
			}
		}
		e.updateQueueBudget(p, !e.e2eCanSend(s))
		e.promoteQueuedData(p)
		for s.queue.count > 0 && e.e2eCanSend(s) {
			item := s.queue.packets[s.queue.head]
			if item.typ == wire.TypeData {
				break // DATA is still waiting for a route.
			}
			if item.routeReplyTo != 0 && !e.allowRouteReport(p, item.routeReplyTo) {
				e.popPacket(p).buffer.Release()
				continue
			}
			if !e.sendE2EFrame(p, s.current, item, nil, out) {
				// Stream credit and writer availability both wake the engine
				// through completions, ACKs or connection timers.
				if l := e.routeLink(p); l != nil && l.stream == nil {
					e.wake = min(e.wake, After(now, localRetry))
				}
				break
			}
			e.popPacket(p)
		}
		if s.keepalive && e.e2eCanSend(s) && now >= max(After(s.lastSent, 10*Second), s.keepaliveRetry) && e.routeLink(p) != nil {
			s.keepaliveRetry = After(now, localRetry)
			b, ok := e.node.env.Pool.Acquire()
			if !ok {
				e.node.status.Counters.NoBuffer++
				e.wake = min(e.wake, After(now, localRetry))
				continue
			}
			b = b.Window(0, 4)
			_, _ = wire.EncodeControl(b.Bytes(), wire.Control{Op: wire.ControlKeepalive})
			if !e.sendE2EFrame(p, s.current, queuedPacket{buffer: b, at: now, typ: wire.TypeControl}, nil, out) {
				b.Release()
				e.wake = min(e.wake, After(now, localRetry))
			}
		}
	}
}

func (e *sessionEngine) e2eDeadline() Time {
	next, now := Never, e.node.now
	for _, p := range e.peers {
		if p == nil || p.e2e == nil {
			continue
		}
		s := p.e2e
		idle := s.firstActivatedAt
		if s.useful {
			idle = s.lastUseful
		}
		if idle != Never {
			next = min(next, After(idle, e2eIdleLifetime))
		}
		next = min(next, s.watchDeadline)
		if s.queue.count > 0 {
			next = min(next, After(s.queue.packets[s.queue.head].at, packetLifetime))
		}
		if s.previous != nil {
			next = min(next, s.previous.removeAt)
		}
		if s.current != nil {
			next = min(next, After(s.current.born, receiveLifetime))
		}
		route := e.routeLink(p) != nil
		if a := s.pending; a != nil {
			next = min(next, a.deadline)
			if a.generation != nil {
				next = min(next, After(a.generation.born, receiveLifetime))
			}
			if route {
				if a.generation == nil && !a.inFlight || !a.initiator && !a.sent && !a.inFlight {
					next = min(next, a.retryAt)
				}
				if a.initiator && a.generation != nil && !a.generation.confirm.inFlight && !a.generation.confirm.received {
					next = min(next, a.generation.confirm.retryAt)
				}
			}
		} else if route && !e.initStopped && e.e2ePending < MaxPendingE2E && e.e2eNeeded(p) {
			next = min(next, max(s.retryAt, e.outgoing.when(now), p.e2eOutgoing.when(now)))
		}
		if route && s.keepalive && e.e2eCanSend(s) {
			next = min(next, max(After(s.lastSent, 10*Second), s.keepaliveRetry, e.service.when(now), p.service.when(now)))
		}
		if route && s.current != nil && !s.recoveryNeeded && s.pending == nil && (s.queue.count+s.readyData.packets > 0 || e.diagnosticWaiting(p) || s.keepalive || s.useful && now < After(s.lastUseful, Second)) {
			if when := s.current.rekeyAt; when > now {
				next = min(next, when)
			}
		}
	}
	return next
}
