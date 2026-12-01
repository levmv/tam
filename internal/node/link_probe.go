package node

import (
	"encoding/binary"
	"net/netip"

	"tam/internal/wire"
)

func (e *sessionEngine) newProbe(flags uint8, remote, local netip.AddrPort) probeExchange {
	var bytes [8]byte
	for range 16 {
		if !e.random(bytes[:]) {
			return probeExchange{}
		}
		if id := binary.LittleEndian.Uint64(bytes[:]); id != 0 {
			return probeExchange{id: id, stamp: uint64(e.node.now), flags: flags, remote: remote, local: local, deadline: Never, retryAt: e.node.now}
		}
	}
	e.node.status.Counters.Random++
	return probeExchange{}
}

func (e *sessionEngine) sendProbe(l *linkState, g *linkGeneration, p *probeExchange, purpose sendPurpose, attempt uint64, out *[]Action) {
	if p.id == 0 || p.inFlight {
		return
	}
	p.retryAt = After(e.node.now, localRetry)
	if !streamWriterReady(l) {
		return
	}
	if !e.allowService(l.peer) {
		return
	}
	revision := e.node.advertisedRevision()
	probe := wire.Probe{ID: p.id, Stamp: p.stamp, Flags: p.flags, RosterVersion: revision.Version, RosterHash: [32]byte(revision.Hash), SentPackets: g.packetsSent, ReceivedPackets: g.packetsReceived}
	padding := 16
	if p.flags == wire.ProbeFlagMTU {
		padding = wire.MTUProbePadding
	}
	s := linkSend{link: l, attempt: attempt, generation: g, probe: p.id, purpose: purpose}
	randomFailures := e.node.status.Counters.Random
	if e.probePacket(l, g, p.remote, p.local, probe, false, padding, &s, out) {
		if purpose == sendMTU {
			l.candidate(p.remote).note(probeEvent{l.fullProbeStage(), ProbePending, e.node.now})
		}
		p.repeated = p.repeated || p.sent
		p.inFlight = true
	} else if purpose == sendConfirmation && e.node.status.Counters.Random != randomFailures {
		e.failure(l)
	}
}

func (e *sessionEngine) probePacket(l *linkState, g *linkGeneration, remote, local netip.AddrPort, p wire.Probe, reply bool, padding int, s *linkSend, out *[]Action) bool {
	body := wire.ProbeHeaderSize + padding
	return e.framePacket(l, g, remote, local, wire.TypeProbe, reply, body, func(dst []byte) bool {
		p.Padding = dst[wire.ProbeHeaderSize:body]
		if !e.random(p.Padding) {
			return false
		}
		_, err := wire.EncodeProbe(dst, p, reply)
		return err == nil
	}, s, out)
}

func (e *sessionEngine) framePacket(l *linkState, g *linkGeneration, remote, local netip.AddrPort, typ wire.Type, reply bool, body int, encode func([]byte) bool, s *linkSend, out *[]Action) bool {
	n := e.node
	frameSize := wire.FrameHeaderSize + body
	if g == l.previous || n.now >= After(g.born, sendLifetime) || !e.streamAllows(l, typ, frameSize) {
		return false
	}
	b, ok := n.env.Pool.Acquire()
	if !ok {
		n.status.Counters.NoBuffer++
		e.wake = min(e.wake, After(n.now, localRetry))
		return false
	}
	size := wire.LinkHeaderSize + frameSize + wire.TagSize
	if cap(b.Bytes()) < size {
		b.Release()
		n.status.SessionErr = ErrEnvironment
		return false
	}
	var op OpID
	if s != nil || l.stream != nil {
		var err error
		op, err = n.ops.Start(SendOperation)
		if err != nil {
			b.Release()
			n.status.Counters.Budget++
			e.wake = min(e.wake, After(n.now, localRetry))
			return false
		}
	}
	release := func() {
		b.Release()
		if op.Seq != 0 {
			n.ops.Complete(SendOperation, op)
		}
	}
	b = b.Window(0, size)
	dst := b.Bytes()
	counter, err := g.keys.Send.NextCounter()
	if err != nil {
		release()
		n.status.SessionErr = err
		return false
	}
	if reply && typ == wire.TypeProbe {
		typ = wire.TypeProbeReply
	}
	_ = wire.EncodeLinkDataHeader(dst, g.remoteIndex, counter)
	_ = wire.EncodeHeader(dst[wire.LinkHeaderSize:], wire.Header{Type: typ, TTL: 1, Src: e.self, Dst: l.peer.identity.NodeID})
	if encode != nil && !encode(dst[wire.LinkHeaderSize+wire.FrameHeaderSize:size-wire.TagSize]) {
		release()
		return false
	}
	_, err = g.keys.Send.Seal(dst[wire.LinkHeaderSize:wire.LinkHeaderSize], counter, dst[:wire.LinkHeaderSize], dst[wire.LinkHeaderSize:size-wire.TagSize])
	if err != nil {
		release()
		n.status.SessionErr = err
		return false
	}
	if s != nil {
		s.dispatched = n.now
		s.stream = l.stream
		e.linkSends[op] = *s
	}
	g.packetsSent++
	e.noteLinkSend(l, remote, local, n.now)
	e.sendLink(l, typ, frameSize, Action{Kind: Send, Op: op, Report: s != nil, Expires: After(g.born, sendLifetime), Packet: Packet{Buffer: b, Local: sendLocal(local), Remote: remote}}, out)
	return true
}

func (e *sessionEngine) mayReply(l *linkState, g *linkGeneration, packet Packet) bool {
	if g == l.previous {
		return false
	}
	if g == l.current && g.addressOK && packet.Remote == g.endpoint {
		return true
	}
	if a := l.pending; a != nil && a.generation == g && packet.Remote == a.remote {
		return true
	}
	for _, c := range l.paths {
		if c != nil && c.generation == g.index && c.remote == packet.Remote && c.verified {
			return true
		}
	}
	return false
}

func (e *sessionEngine) probeReply(l *linkState, g *linkGeneration, packet Packet, reply wire.Probe, arrival Time, out *[]Action) {
	var exchange *probeExchange
	var candidate *pathCheck
	for _, p := range []*probeExchange{&g.confirmation, &g.ordinary} {
		if p.id == reply.ID && p.stamp == reply.Stamp && p.flags == reply.Flags {
			exchange = p
			break
		}
	}
	if exchange == nil {
		for i := range g.mtu {
			p := &g.mtu[i]
			if p.id == reply.ID && p.stamp == reply.Stamp && p.flags == reply.Flags {
				exchange = p
				break
			}
		}
	}
	if exchange == nil {
		for _, c := range l.paths {
			if c != nil && c.generation == g.index && c.probe.id == reply.ID && c.probe.stamp == reply.Stamp && c.probe.flags == reply.Flags {
				exchange = &c.probe
				candidate = c
				break
			}
		}
	}
	if exchange == nil {
		if p := l.transportProbe(g, reply.ID); p != nil {
			if g == l.current && !p.replied && p.stamp == reply.Stamp && p.flags == reply.Flags &&
				(packet.Stream != nil || packet.Remote == p.remote && (packet.Local == p.local || p.local.Addr().IsUnspecified())) {
				p.replied, p.receivedAt = true, arrival
				e.notePeerReply(l.peer, arrival)
			}
			return
		}
		// Ordinary probes overlap in flight. A reply for an older probe can
		// still contribute to quality if it matches a recorded write.
		if g == l.current && (packet.Stream != nil || packet.Remote == g.endpoint && (packet.Local == g.local || g.local.Addr().IsUnspecified())) &&
			l.measureReply(g, reply.ID, reply.Stamp, reply.Flags, arrival, e.node.now) {
			e.notePeerReply(l.peer, arrival)
			e.observeProbeRoster(l, g, reply)
		}
		return
	}
	if exchange.replied {
		return
	}
	if packet.Stream == nil && exchange != &g.confirmation && (packet.Remote != exchange.remote || packet.Local != exchange.local && !exchange.local.Addr().IsUnspecified()) {
		return
	}
	exchange.replied, exchange.receivedAt = true, arrival
	e.notePeerReply(l.peer, arrival)
	if g == l.current && exchange == &g.ordinary && g.mtuOK {
		l.noteReachability(ProbeOK, arrival)
	}
	if s := l.stream; s != nil && g == l.current && exchange == &g.ordinary && s.flow.stalled {
		s.flow.probeReplies = min(s.flow.probeReplies+1, 3)
		s.flow.maybeRecover(e.node.now)
	}
	e.observeProbeRoster(l, g, reply)
	if exchange == &g.confirmation && l.pending != nil && l.pending.generation == g && l.pending.initiator {
		if exchange.sent && !exchange.repeated && (packet.Stream != nil || packet.Remote == exchange.remote) {
			g.updateRTT(exchange.sentAt, arrival)
		}
		g.addressOK = packet.Stream != nil || packet.Remote == exchange.remote
		e.activate(l, g)
		if !g.addressOK {
			e.observePath(l, g, packet, 0, wire.LinkHeaderSize+wire.FrameHeaderSize+wire.ProbeHeaderSize+len(reply.Padding)+wire.TagSize, out)
		}
	}
	if candidate != nil {
		if l.current != g || !candidate.verified {
			return
		}
		e.cancel(l, false)
		g.rtt, g.rttSent, g.rttAt = 0, 0, 0
		l.quality = nil
		g.endpoint, g.local, g.addressOK = candidate.remote, candidate.local, true
		l.sent, l.lastSent = true, Time(exchange.stamp)
		if exchange.sent {
			l.lastSent = exchange.sentAt
			l.measureSent(g, exchange, e.node.now)
		} else if exchange.inFlight {
			g.pathProbe = *exchange
		}
		l.learned = g.endpoint
		clear(g.mtu[:])
		g.ordinary = probeExchange{}
		g.nextProbe = After(e.node.now, e.probeInterval(l))
		g.nextMTU = After(e.node.now, Second)
		e.clearPaths(l)
	} else if g == l.current && exchange != &g.confirmation && exchange.sent {
		l.measureReply(g, reply.ID, reply.Stamp, reply.Flags, arrival, e.node.now)
	}
	if reply.Flags == wire.ProbeFlagMTU && g == l.current {
		l.candidate(g.endpoint).note(probeEvent{l.fullProbeStage(), ProbeOK, arrival})
		g.mtuOK, g.mtuFailures = true, 0
		if g.mtuBackoff != 0 {
			g.mtuBackoff = 0
			g.nextMTU = After(e.node.now, e.mtuInterval(0))
		}
		// Adapter queues can reorder replies; each path retains its newest result.
		if candidate != nil {
			g.lastMTU = arrival
		} else {
			g.lastMTU = max(g.lastMTU, arrival)
		}
		if l.slot < tcpSlot {
			l.learned = g.endpoint
		}
	}
	if g == l.current && l.down && g.mtuOK {
		l.recoveries++
		if l.recoveries >= 3 {
			l.down = false
			l.recoveries = 0
			l.quality = nil
		}
	}
}

func (e *sessionEngine) activate(l *linkState, g *linkGeneration) {
	l.rememberDial()
	if l.current == nil {
		l.peer.idleCheckAt = After(e.node.now, directLinkIdleTimeout)
		l.peer.idleClosed = false
	}
	l.candidate(g.endpoint).note(probeEvent{ProbeNoise, ProbeOK, e.node.now})
	l.tcpFallback = netip.AddrPort{}
	if a := l.pending; a != nil {
		if old := l.current; old == nil || old.endpoint != g.endpoint || old.local != g.local {
			l.lastSent = a.lastOutbound
		} else {
			l.lastSent = max(l.lastSent, a.lastOutbound)
		}
		l.sent = true
	}
	// MTU proves a path, not a traffic-key generation. Preserve its original
	// age only when both endpoints are unchanged; a new path needs a full probe.
	if old := l.current; old != nil && old.endpoint == g.endpoint && old.local == g.local {
		g.mtuOK, g.lastMTU = old.mtuOK, old.lastMTU
		if old.mtuOK {
			g.mtuFailures = old.mtuFailures
		}
		if !l.down && old.mtuBackoff != 0 {
			g.mtuFailures, g.mtuBackoff, g.nextMTU = old.mtuFailures, old.mtuBackoff, old.nextMTU
		}
		if l.quality != nil {
			if l.down {
				// Samples taken during an outage do not describe the reopened
				// path, even when the endpoint and MTU proof stayed the same.
				l.quality = nil
			} else {
				l.quality.discardPending(e.node.now)
			}
		}
	} else {
		l.quality = nil
	}
	if l.previous != nil {
		e.forgetLink(l.previous)
	}
	l.previous = l.current
	if l.previous != nil {
		l.previous.removeAt = min(After(e.node.now, previousLifetime), After(l.previous.born, receiveLifetime))
	}
	l.current = g
	l.acceptInitUntil = 0
	l.lastReceive = max(l.lastReceive, g.lastReceive)
	e.cancel(l, true)
	e.clearPaths(l)
	l.down = false
	l.lost = false
	l.lastProgress = e.node.now
	l.slowStep = 0
	l.recoveries = 0
	l.failures = 0
	g.nextProbe = After(e.node.now, e.probeInterval(l))
	if g.mtuOK {
		g.nextMTU = After(g.lastMTU, e.mtuInterval(0))
	} else if g.mtuBackoff == 0 {
		g.nextMTU = e.node.now
	}
}

func (e *sessionEngine) probeTimeout(g *linkGeneration) Time {
	if g.rtt == 0 {
		return stageTimeout
	}
	return max(Second, 4*g.rtt)
}
func (e *sessionEngine) confirmInterval(g *linkGeneration) Time {
	if g.rtt == 0 {
		return Second * 3 / 10
	}
	return min(2*Second, max(Second*3/10, 2*g.rtt))
}
func (e *sessionEngine) findProbe(l *linkState, g *linkGeneration, s linkSend) *probeExchange {
	if s.purpose == sendTransportTrial {
		return l.transportProbe(g, s.probe)
	}
	for _, p := range []*probeExchange{&g.confirmation, &g.ordinary, &g.pathProbe} {
		if p.id == s.probe {
			return p
		}
	}
	for i := range g.mtu {
		if g.mtu[i].id == s.probe {
			return &g.mtu[i]
		}
	}
	for _, c := range l.paths {
		if c != nil && c.generation == g.index && c.probe.id == s.probe {
			return &c.probe
		}
	}
	return nil
}
