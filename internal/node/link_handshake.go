package node

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"

	"tam/internal/roster"
	"tam/internal/session"
	"tam/internal/session/noise"
	"tam/internal/wire"
)

func (e *sessionEngine) demand(id uint8) bool {
	p := e.peers[id]
	if e.policy == nil || p == nil {
		return false
	}
	now := e.node.now
	if p.idleCheckAt != 0 {
		p.idleCheckAt = After(now, directLinkIdleTimeout)
	}
	wakeIdlePeer := now >= p.wantedUntil && (p.idleClosed || e.routeLink(p) == nil)
	found := false
	for _, l := range p.links {
		if l != nil && l.hasCandidate() {
			if !e.active(l) {
				e.scheduleMaintenance(now)
				l.activeSince = now
				if g := l.current; g != nil {
					g.nextProbe, g.probeUrgent = now, true
					if g.mtuBackoff != 0 && e.routeLink(p) == nil {
						g.nextMTU = now
					}
				}
			}
			if wakeIdlePeer {
				e.resetBackoff(l)
			}
			if !e.initStopped && e.linkPending < MaxPendingLinks && l.pending == nil && now >= l.retryAt &&
				(l.current == nil || l.down || now >= l.rekeyDue()) {
				e.scheduleMaintenance(now)
			}
			l.lastUseful = now
			l.useful = true
			found = true
		}
	}
	if found || p.idleClosed {
		// Demand can also reopen an inbound-only path after traffic arrives
		// through a relay, even if we have no address of our own to dial.
		p.wantedUntil = After(now, 30*Second)
	}
	return found
}

// wakeIdleLinkRetry speeds up reopening a direct UDP link after idle closure.
// A direct INIT can outrun the relayed E2E packet and be dropped by the peer's
// idleClosed guard; once an authenticated relayed E2E frame returns from that
// peer, its demand window is open and one immediate retransmit avoids waiting
// a full second (and avoids premature TCP fallback on multi-transport peers).
func (e *sessionEngine) wakeIdleLinkRetry(p *peerState) {
	if !e.canIdleDirect(p) {
		return
	}
	now := e.node.now
	for _, l := range p.links[:tcpSlot] {
		if l == nil || !p.idleClosed && !l.down {
			continue
		}
		a := l.pending
		if a != nil && a.initiator && a.generation == nil && a.sent && !a.inFlight && !a.wakeRetried {
			a.wakeRetried = true
			a.repeatAt = min(a.repeatAt, now)
			e.scheduleMaintenance(now)
		}
	}
}

func (e *sessionEngine) linkHandshake(initiator bool, peer [32]byte) (*noise.Handshake, error) {
	return e.layerHandshake(noise.Context{NetID: [16]byte(e.pins.NetID), Layer: noise.Link}, initiator, peer)
}

func (e *sessionEngine) begin(l *linkState) {
	n := e.node
	if !e.handshakeIDAvailable() {
		return
	}
	if e.linkPending >= MaxPendingLinks {
		n.status.Counters.Budget++
		e.wake = min(e.wake, After(n.now, localRetry))
		return
	}
	if !l.started {
		l.started = true
		l.lastProgress = n.now
	}
	seq, err := e.issuer.Next(l.peer.sequence[0])
	if err != nil {
		n.status.SessionErr = err
		e.initStopped = true
		return
	}
	l.peer.sequence[0] = seq
	index, err := e.index()
	if err != nil {
		n.status.SessionErr = err
		e.failure(l)
		return
	}
	var remote netip.AddrPort
	catalog, previous := false, false
	if l.stream != nil && l.current != nil {
		remote = l.current.endpoint
	} else if l.tcpFallback.IsValid() && e.tcpKeyDeadline(l.dial.Envelope.PreviousUntil) > n.now {
		remote, catalog, previous = l.tcpFallback, true, true
		l.tcpFallback = netip.AddrPort{}
	} else {
		remote = l.learned
		catalog = remote.IsValid() && slices.Contains(l.addresses, remote)
		if !remote.IsValid() && len(l.addresses) != 0 {
			remote = l.addresses[l.nextAddress%len(l.addresses)]
			l.nextAddress = (l.nextAddress + 1) % len(l.addresses)
			catalog = true
		}
	}
	if !remote.IsValid() && l.slot != wssSlot {
		return
	}
	h, err := e.linkHandshake(true, [32]byte(l.peer.identity.DHPublic))
	if err != nil {
		n.status.SessionErr = err
		e.failure(l)
		return
	}
	var payload [wire.InitPayloadSize]byte
	_, _ = wire.EncodeInitPayload(payload[:], wire.InitPayload{MinVersion: wire.Version, MaxVersion: wire.Version, SenderIndex: index, BootEpoch: n.status.BootEpoch, InitSeq: seq})
	var encoded [wire.NoiseInitSize]byte
	message, _, err := h.Write(encoded[:0], payload[:])
	if err != nil {
		h.Abort()
		if errors.Is(err, noise.ErrRandom) {
			n.status.Counters.Random++
		}
		n.status.SessionErr = err
		e.failure(l)
		return
	}
	e.serial++
	stage := ProbeNoise
	if l.slot >= tcpSlot && l.stream == nil {
		stage = ProbeConnect
		l.stream = &Stream{
			profile: l.dial.Profile, target: l.dial, remote: remote, previous: previous, done: make(chan struct{}), link: l,
		}
		if previous {
			l.tcpUntil = e.tcpKeyDeadline(l.dial.Envelope.PreviousUntil)
		}
	}
	a := &linkAttempt{id: e.serial, initiator: true, rekey: e.pathUsable(l), handshake: h, index: index, sequence: seq, remote: remote, local: l.local, catalog: catalog, deadline: Never, repeatAt: n.now, budgeted: true}
	_, _ = wire.EncodeLink(a.init[:], wire.LinkMessage{Kind: wire.KindInit, SenderIndex: index, Payload: message})
	l.pending = a
	l.candidate(remote).note(probeEvent{stage, ProbePending, n.now})
	e.linkIndices[index] = l
	e.linkPending++
}

func (e *sessionEngine) receive(ev Event, out *[]Action) {
	packet := ev.Packet
	consumed := false
	format := udpNoEnvelope
	defer func() {
		if !consumed {
			packet.Buffer.Release()
		}
		if packet.Stream != nil && packet.Stream.link == nil {
			packet.Stream.Close()
		}
	}()
	packet.Local, packet.Remote = normalized(packet.Local), normalized(packet.Remote)
	if packet.Stream == nil {
		if !packet.Remote.IsValid() || packet.Remote.Port() == 0 || packet.Remote.Addr().IsUnspecified() || packet.Remote.Addr().IsMulticast() || packet.Remote.Addr().Zone() != "" || packet.Remote.Addr() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || !e.acceptsLocal(packet.Local) || familyOf(packet.Local) != familyOf(packet.Remote) {
			e.node.status.Counters.Denied++
			return
		}
		format = e.openUDP(&packet)
		if format == udpInvalidEnvelope {
			return
		}
	} else if !e.acceptsStream(packet.Stream) {
		e.node.status.Counters.Denied++
		return
	}
	m, err := wire.DecodeLink(packet.Buffer.Bytes())
	if err != nil {
		e.node.status.Counters.InvalidPacket++
		if packet.Stream != nil {
			e.rejectStreamRecord(packet.Stream)
		}
		return
	}
	switch m.Kind {
	case wire.KindInit:
		if e.bootstrap != 0 && (packet.Stream != nil || !e.bootstrapListen.IsValid() || familyOf(e.bootstrapListen) != familyOf(packet.Local)) {
			return
		}
		e.scheduleMaintenance(e.node.now)
		e.initiation(packet, m, out)
	case wire.KindResp:
		e.scheduleMaintenance(e.node.now)
		e.response(packet, m, out)
	case wire.KindData:
		at := ev.At
		if at == 0 {
			at = e.node.now
		}
		if at < 0 || at > e.node.now {
			e.node.status.Counters.InvalidEvent++
			return
		}
		consumed = e.receiveLinkData(packet, m, at, format, out)
	}
}

func (e *sessionEngine) allowComputation(address netip.Addr) bool {
	now := e.node.now
	if !address.IsValid() {
		// The Unix proxy gives us no authenticated client address.
		if e.incoming.take(now) {
			return true
		}
		e.node.status.Counters.Budget++
		return false
	}
	var source *preauthSource
	oldest := 0
	for i := range e.sources {
		if e.sources[i].address == address {
			source = &e.sources[i]
			break
		}
		if !e.sources[i].address.IsValid() || e.sources[i].last < e.sources[oldest].last {
			oldest = i
		}
	}
	if source == nil {
		source = &e.sources[oldest]
		*source = preauthSource{address: address, bucket: newBucket(sourceInitBurst, sourceInitRate, now)}
	}
	source.last = now
	if source.bucket.when(now) > now || e.incoming.when(now) > now {
		e.node.status.Counters.Budget++
		return false
	}
	source.bucket.take(now)
	e.incoming.take(now)
	return true
}

func (e *sessionEngine) initiation(packet Packet, m wire.LinkMessage, out *[]Action) {
	n := e.node
	slot := familyOf(packet.Local)
	if packet.Stream != nil {
		slot = packet.Stream.slot()
	}
	// Cached responses are bound to the exact INIT, source and local listener.
	for _, p := range e.peers {
		if p != nil {
			l := p.links[slot]
			if l != nil && l.matches(packet) {
				if a := l.pending; a != nil && !a.initiator && a.remote == packet.Remote && a.local == packet.Local && bytes.Equal(a.init[:], packet.Buffer.Bytes()) {
					if packet.Stream == nil && a.sent && !a.inFlight && p.responsePending == 0 && n.now >= After(p.lastResponse, Second) && e.allowService(p) {
						if e.emitRaw(l, a.remote, a.local, a.response[:], linkSend{link: l, attempt: a.id, purpose: sendResponse}, out) {
							a.inFlight = true
							p.responsePending++
						}
					}
					return
				}
			}
		}
	}
	if !e.handshakeIDAvailable() || !e.allowComputation(packet.Remote.Addr()) {
		return
	}
	h, err := e.linkHandshake(false, [32]byte{})
	if err != nil {
		n.status.SessionErr = err
		return
	}
	defer h.Abort()
	plain, _, err := h.Read(m.Payload)
	if err != nil {
		n.status.Counters.Authentication++
		return
	}
	static, _ := h.PeerStatic()
	p := e.byKey[static]
	if p == nil {
		n.status.Counters.Denied++
		return
	}
	payload, err := wire.DecodeInitPayload(plain[:])
	if err != nil || payload.SenderIndex != m.SenderIndex || payload.MinVersion > wire.Version || payload.MaxVersion < wire.Version {
		n.status.Counters.InvalidPacket++
		return
	}
	if payload.BootEpoch < p.epoch || p.replay[0].Check(payload.BootEpoch, payload.InitSeq) != nil {
		n.status.Counters.Replay++
		return
	}
	l := p.links[slot]
	if l == nil {
		n.status.Counters.Denied++
		return
	}
	if s := packet.Stream; s != nil {
		if s.link != nil && s.link != l || s.link == nil && l.stream != nil && !l.stream.Closed() &&
			payload.BootEpoch == p.epoch && l.current != nil {
			n.status.Counters.Denied++
			return
		}
	}
	available := e.linkPending < MaxPendingLinks || l.pending != nil
	if !available && p.epoch != 0 && payload.BootEpoch > p.epoch {
		for _, other := range p.links {
			if other != nil && other.pending != nil {
				available = true
			}
		}
	}
	if !available || p.linkIncoming.when(n.now) > n.now {
		n.status.Counters.Budget++
		return
	}
	p.linkIncoming.take(n.now)
	// The wire INIT is identical for a new connection and a rekey. After
	// closing for idle, wait for demand (including E2E traffic via a relay),
	// a peer restart, or loss of the fallback before accepting another INIT.
	if payload.BootEpoch == p.epoch && p.idleClosed && n.now >= max(p.wantedUntil, p.bootstrapUntil) &&
		e.canIdleDirect(p) && e.routes.hasRelayPath(e, p.identity.NodeID) {
		return
	}
	if p.epoch != 0 && payload.BootEpoch > p.epoch {
		e.dropPeer(p, nil, nil)
	}
	p.epoch = payload.BootEpoch
	_ = p.replay[0].Accept(payload.BootEpoch, payload.InitSeq)
	if a := l.pending; a != nil {
		if a.initiator {
			// When INITs cross, the lower NodeID keeps its initiating attempt;
			// the higher NodeID cancels its own attempt and responds.
			if e.self < p.identity.NodeID {
				if packet.Stream == nil && l.current == nil && a.generation == nil {
					a.crossed = true
				}
				return
			}
		} else if a.epoch > payload.BootEpoch || a.epoch == payload.BootEpoch && a.sequence >= payload.InitSeq {
			return
		}
		e.cancel(l, false)
	}
	index, err := e.index()
	if err != nil {
		n.status.SessionErr = err
		e.failure(l)
		return
	}
	var responsePlain [wire.RespPayloadSize]byte
	_, _ = wire.EncodeRespPayload(responsePlain[:], wire.RespPayload{SelectedVersion: wire.Version, SenderIndex: index, ReceiverIndex: m.SenderIndex, BootEpoch: n.status.BootEpoch})
	var encoded [wire.NoiseRespSize]byte
	response, keys, err := h.Write(encoded[:0], responsePlain[:])
	if err != nil {
		if errors.Is(err, noise.ErrRandom) {
			n.status.Counters.Random++
		}
		n.status.SessionErr = err
		e.failure(l)
		return
	}
	if s := packet.Stream; s != nil && l.stream != s {
		e.dropLink(l)
		l.stream, s.link = s, l
	}
	e.serial++
	g := e.newGeneration(l, index, m.SenderIndex, keys, packet.Remote, packet.Local)
	a := &linkAttempt{id: e.serial, index: index, sequence: payload.InitSeq, epoch: payload.BootEpoch, remote: packet.Remote, local: packet.Local, generation: g, deadline: Never, repeatAt: n.now}
	copy(a.init[:], packet.Buffer.Bytes())
	_, _ = wire.EncodeLink(a.response[:], wire.LinkMessage{Kind: wire.KindResp, SenderIndex: index, ReceiverIndex: m.SenderIndex, Payload: response})
	l.pending = a
	e.linkIndices[index] = l
	e.linkPending++
	if e.allowService(p) && e.emitRaw(l, a.remote, a.local, a.response[:], linkSend{link: l, attempt: a.id, purpose: sendResponse}, out) {
		a.inFlight = true
		p.responsePending++
	}
}

func (e *sessionEngine) response(packet Packet, m wire.LinkMessage, out *[]Action) {
	n := e.node
	l := e.linkIndices[m.ReceiverIndex]
	if l == nil || !l.matches(packet) {
		n.status.Counters.NoSession++
		return
	}
	a := l.pending
	if a == nil || !a.initiator || a.index != m.ReceiverIndex || a.generation != nil {
		n.status.Counters.NoSession++
		return
	}
	if !e.allowComputation(packet.Remote.Addr()) {
		return
	}
	var payload wire.RespPayload
	invalid := false
	_, keys, err := a.handshake.ReadChecked(m.Payload, func(plain [20]byte, _ [32]byte) error {
		var err error
		payload, err = wire.DecodeRespPayload(plain[:])
		if err != nil || payload.SelectedVersion != wire.Version || payload.SenderIndex != m.SenderIndex || payload.ReceiverIndex != a.index || payload.BootEpoch < l.peer.epoch {
			invalid = true
			return wire.ErrValue
		}
		return nil
	})
	if err != nil {
		if invalid {
			n.status.Counters.InvalidPacket++
		} else {
			n.status.Counters.Authentication++
		}
		return
	}
	if l.peer.epoch != 0 && payload.BootEpoch > l.peer.epoch {
		e.dropPeer(l.peer, a, nil)
	}
	l.peer.epoch = payload.BootEpoch
	a.epoch = payload.BootEpoch
	g := e.newGeneration(l, a.index, m.SenderIndex, keys, packet.Remote, packet.Local)
	a.generation = g
	a.deadline = Never
	a.sent = false
	a.inFlight = false
	g.confirmation = e.newProbe(0, packet.Remote, packet.Local)
	if g.confirmation.id == 0 {
		e.cancel(l, false)
		e.failure(l)
		return
	}
	// A changed response address is not itself proof of reachability. A reply
	// to the new-key probe must come from this same address before it is trusted.
	e.sendProbe(l, g, &g.confirmation, sendConfirmation, a.id, out)
}

func (e *sessionEngine) newGeneration(l *linkState, index, remote uint32, keys *noise.Keys, address, local netip.AddrPort) *linkGeneration {
	g := &linkGeneration{index: index, remoteIndex: remote, keys: keys, born: e.node.now, rekeyAt: e.planRekey(l.peer.identity.NodeID), removeAt: Never, endpoint: address, local: local, lastReceive: e.node.now, nextProbe: Never, nextMTU: Never, idleProgress: Never}
	// Rekey does not erase a measurement for the same path. Otherwise a slow
	// established link would revert to aggressive unknown-RTT confirmations.
	if previous := l.current; previous != nil && previous.endpoint == address && previous.local == local {
		g.rtt, g.rttSent, g.rttAt = previous.rtt, previous.rttSent, previous.rttAt
	}
	return g
}

func (e *sessionEngine) allowService(p *peerState) bool {
	now := e.node.now
	if e.service.when(now) > now || p.service.when(now) > now {
		e.node.status.Counters.Budget++
		e.wake = min(e.wake, After(now, localRetry))
		return false
	}
	e.service.take(now)
	p.service.take(now)
	return true
}

func (e *sessionEngine) emitRaw(l *linkState, remote, local netip.AddrPort, data []byte, record linkSend, out *[]Action) bool {
	if !streamWriterReady(l) {
		return false
	}
	n := e.node
	b, ok := n.env.Pool.Acquire()
	if !ok {
		n.status.Counters.NoBuffer++
		e.wake = min(e.wake, After(n.now, localRetry))
		return false
	}
	if cap(b.Bytes()) < len(data) {
		b.Release()
		n.status.SessionErr = ErrEnvironment
		return false
	}
	op, err := n.ops.Start(SendOperation)
	if err != nil {
		b.Release()
		n.status.Counters.Budget++
		e.wake = min(e.wake, After(n.now, localRetry))
		return false
	}
	b = b.Window(0, len(data))
	copy(b.Bytes(), data)
	record.dispatched = n.now
	record.stream = l.stream
	e.linkSends[op] = record
	e.noteLinkSend(l, remote, local, n.now)
	e.sendLink(l, 0, 0, Action{Kind: Send, Op: op, Report: true, Packet: Packet{Buffer: b, Local: sendLocal(local), Remote: remote}}, out)
	return true
}

func (e *sessionEngine) failure(l *linkState) {
	now := e.node.now
	l.endCandidateAttempt(ProbeFailed, now)
	if a := l.pending; a != nil && a.crossed && a.generation == nil {
		// The peer's INIT arrived, but ours could be blocked. Keep the
		// next attempt free for that peer, even when demand is urgent.
		l.acceptInitUntil = After(now, stageTimeout)
	}
	e.dropFailedStream(l, now)
	e.yieldNATRekey(l, now)
	// A learned address gets one recovery attempt; a failed path must not
	// permanently hide the remaining addresses from the signed directory.
	if a := l.pending; a != nil && a.remote == l.learned && len(l.addresses) != 0 {
		l.learned = netip.AddrPort{}
	}
	e.cancel(l, false)
	route := e.routeLink(l.peer)
	l.retryAfterFailure(now, route != nil && route != l)
}

func (e *sessionEngine) dropFailedStream(l *linkState, now Time) {
	s := l.stream
	if s == nil || !s.Closed() && l.current != nil {
		return
	}
	if s.Closed() && l.current != nil && l.pending == nil {
		l.noteReachability(ProbeClosed, now)
	}
	// Retry a cold dial with the prior key if the receiver may still be on
	// the old roster. The new attempt opens a fresh stream.
	if a := l.pending; s.profile == roster.TCP && !s.incoming && !s.previous && l.current == nil &&
		a != nil && a.generation == nil && s.target.Envelope == l.dial.Envelope &&
		e.tcpKeyDeadline(l.dial.Envelope.PreviousUntil) > now {
		l.tcpFallback = s.remote
	}
	e.dropLink(l)
}

func (e *sessionEngine) yieldNATRekey(l *linkState, now Time) {
	a := l.pending
	if a == nil || !a.rekey || a.generation != nil || len(l.addresses) != 0 || !e.pathUsable(l) ||
		e.self >= l.peer.identity.NodeID {
		return
	}
	// A learned NAT endpoint can pass DATA but drop our INITs. Give the
	// peer time to start its own rekey before trying again.
	g := l.current
	if g.keys.NeedsRekey() {
		// Either end can hit the key usage limit before the normal window.
		g.rekeyRetryAt = After(now, stageTimeout)
		return
	}
	// Give the peer a full INIT stage after its later window, plus a second
	// for the difference in when the two sides derived the keys.
	g.rekeyRetryAt = After(g.born, lateRekey+rekeyWindow+stageTimeout+Second)
}

func (e *sessionEngine) sent(ev Event) {
	s, ok := e.linkSends[ev.Op]
	if !ok {
		return
	}
	delete(e.linkSends, ev.Op)
	l := s.link
	if s.purpose == sendResponse && l.peer.responsePending > 0 {
		l.peer.responsePending--
	}
	staleStream := s.stream != nil && (s.stream != l.stream || s.stream.Closed())
	if ev.At < s.dispatched || ev.At > e.node.now {
		if ev.Err == nil {
			ev.Err = ErrOperation
		}
	}
	if s.purpose == sendInit && l.peer.coldWrite == (coldLinkWrite{link: l, attempt: s.attempt}) {
		l.peer.coldWrite = coldLinkWrite{}
		if !staleStream && ev.Err == nil {
			l.peer.nextCold = After(ev.At, transportFallbackDelay)
		}
	}
	if staleStream {
		return
	}
	if s.purpose == sendInit || s.purpose == sendResponse {
		a := l.pending
		if s.purpose == sendResponse && ev.Err == nil {
			l.peer.lastResponse = max(l.peer.lastResponse, ev.At)
		}
		if a == nil || a.id != s.attempt {
			return
		}
		if s.purpose == sendInit && a.generation != nil {
			return
		}
		a.inFlight = false
		if ev.Err != nil {
			l.noteHandshake(ProbeFailed, e.node.now)
			e.failure(l)
			return
		}
		if !a.sent {
			a.sent = true
			a.deadline = After(ev.At, stageTimeout)
			l.noteHandshake(ProbePending, ev.At)
		}
		e.noteLinkSend(l, a.remote, a.local, ev.At)
		if e.node.now >= a.deadline {
			e.node.status.Counters.Timeout++
			l.noteHandshake(ProbeTimeout, e.node.now)
			e.failure(l)
			return
		}
		if s.purpose == sendInit {
			a.repeatAt = Never
			if l.slot < tcpSlot {
				a.repeatAt = After(ev.At, e.initInterval(l))
			}
		}
		return
	}
	g := s.generation
	if g == nil || e.generation(l, g.index) != g {
		return
	}
	p := e.findProbe(l, g, s)
	if p == nil {
		return
	}
	p.inFlight = false
	if ev.Err != nil {
		if errors.Is(ev.Err, ErrBusy) && l.slot < tcpSlot && g == l.current && (s.purpose == sendOrdinary || s.purpose == sendMTU) {
			// A full local UDP queue prevented the probe from reaching the socket.
			// Retry without treating it as a failure of the established path.
			p.retryAt = After(e.node.now, udpProbeRetry)
			return
		}
		if s.purpose == sendMTU && l.slot < tcpSlot && g == l.current && errors.Is(ev.Err, ErrDatagramTooLarge) {
			// The kernel rejected the full-size datagram. Keep the confirmed
			// path available for smaller packets such as roster chunks.
			l.candidate(p.remote).note(probeEvent{ProbeUDPMTU, ProbeTooLarge, e.node.now})
			if g.mtuFailures == 0 {
				g.nextProbe, g.probeUrgent = e.node.now, true
			}
			if g.mtuFailures < mtuFailureLimit {
				g.mtuFailures = mtuFailureLimit
				e.withdrawMTU(l, g)
			}
			e.backoffMTU(g)
			return
		}
		if p == &g.pathProbe {
			*p = probeExchange{}
			return
		}
		if s.purpose == sendPathMTU {
			// Only the candidate write failed; the established endpoint has
			// not changed and may still be fully usable.
			for i, c := range l.paths {
				if c != nil && &c.probe == p {
					l.paths[i] = nil
					e.pathCount--
					break
				}
			}
			return
		}
		if s.purpose == sendConfirmation && l.pending != nil {
			l.noteHandshake(ProbeFailed, e.node.now)
			e.failure(l)
		} else {
			*p = probeExchange{}
			g.nextProbe = After(e.node.now, Second)
			if g == l.current {
				e.markDown(l)
			}
		}
		return
	}
	if !p.sent {
		p.sent, p.sentAt = true, ev.At
		if !p.replied {
			p.deadline = After(ev.At, e.probeTimeout(g))
		}
	}
	e.noteLinkSend(l, p.remote, p.local, ev.At)
	if s.purpose == sendConfirmation {
		if l.pending != nil && l.pending.id == s.attempt && !p.replied {
			l.pending.deadline = After(p.sentAt, stageTimeout)
			if e.node.now >= l.pending.deadline {
				e.node.status.Counters.Timeout++
				l.noteHandshake(ProbeTimeout, e.node.now)
				e.failure(l)
				return
			}
		}
		p.retryAt = After(ev.At, e.confirmInterval(g))
		if p.replied && !p.repeated && g.addressOK {
			g.updateRTT(p.sentAt, p.receivedAt)
		}
		return
	}
	if s.purpose != sendTransportTrial && g == l.current && p.remote == g.endpoint && (p.local == g.local || p.local.Addr().IsUnspecified()) {
		l.measureSent(g, p, e.node.now)
	}
	if p == &g.pathProbe {
		*p = probeExchange{}
	}
}

func (e *sessionEngine) initInterval(l *linkState) Time {
	delay := Second
	if l.current != nil {
		delay = max(delay, 2*l.current.rtt)
	}
	var random [4]byte
	if e.random(random[:]) {
		delay += Time(uint32(random[0])|uint32(random[1])<<8|uint32(random[2])<<16|uint32(random[3])<<24) % (Second/10 + 1)
	}
	return delay
}
func (e *sessionEngine) generation(l *linkState, index uint32) *linkGeneration {
	for _, g := range []*linkGeneration{l.current, l.previous} {
		if g != nil && g.index == index {
			return g
		}
	}
	if l.pending != nil && l.pending.generation != nil && l.pending.index == index {
		return l.pending.generation
	}
	return nil
}

// checkReplay distinguishes authenticated replay drops from failed AEAD.
func (e *sessionEngine) checkReplay(err error) {
	if err == session.ErrDuplicate || err == session.ErrTooOld {
		e.node.status.Counters.Replay++
	} else {
		e.node.status.Counters.Authentication++
	}
}

func sendLocal(local netip.AddrPort) netip.AddrPort {
	if local.IsValid() && local.Addr().IsUnspecified() {
		return netip.AddrPort{}
	}
	return local
}
