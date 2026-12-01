package node

import (
	"bytes"
	"encoding/binary"
	"errors"

	"tam/internal/session/noise"
	"tam/internal/wire"
)

func (e *sessionEngine) e2eHandshake(p *peerState, initiator bool) (*noise.Handshake, error) {
	self, peer := e.policy.View.Self.Identity.NodeID, p.identity.NodeID
	first, second := self, peer
	static := [32]byte(p.identity.DHPublic)
	if !initiator {
		first, second, static = peer, self, [32]byte{}
	}
	return e.layerHandshake(noise.Context{NetID: [16]byte(e.pins.NetID), Layer: noise.E2E, InitiatorID: first, ResponderID: second}, initiator, static)
}

func (e *sessionEngine) e2eIndex() (uint32, error) {
	var raw [4]byte
	for range 16 {
		if !e.random(raw[:]) {
			return 0, ErrIndex
		}
		index := binary.LittleEndian.Uint32(raw[:])
		if index != 0 && e.e2eIndices[index] == nil {
			return index, nil
		}
	}
	return 0, ErrIndex
}

func (e *sessionEngine) beginE2E(p *peerState) {
	if !e.handshakeIDAvailable() {
		return
	}
	n, s := e.node, p.e2e
	seq, err := e.issuer.Next(p.sequence[1])
	if err != nil {
		n.status.SessionErr, e.initStopped = err, true
		return
	}
	p.sequence[1] = seq
	index, err := e.e2eIndex()
	if err != nil {
		n.status.SessionErr = err
		e.e2eFailure(p)
		return
	}
	h, err := e.e2eHandshake(p, true)
	if err != nil {
		n.status.SessionErr = err
		e.e2eFailure(p)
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
		e.e2eFailure(p)
		return
	}
	e.serial++
	a := &e2eAttempt{id: e.serial, initiator: true, handshake: h, index: index, sequence: seq, deadline: Never, retryAt: n.now, budgeted: true}
	_ = wire.EncodeHeader(a.init[:], wire.Header{Type: wire.TypeE2EInit, TTL: wire.MaxTTL, Src: e.policy.View.Self.Identity.NodeID, Dst: p.identity.NodeID})
	_, _ = wire.EncodeHandshake(a.init[wire.FrameHeaderSize:], wire.Handshake{SenderIndex: index, Noise: message}, false)
	s.pending, e.e2eIndices[index] = a, p
	e.e2ePending++
}

// Src is not authenticated until Noise succeeds, so computation is charged to
// the immediate link peer. The E2E sub-budget leaves half the common refill
// available for link handshakes even when many admitted peers send E2E INITs.
func (e *sessionEngine) allowE2EComputation(hop *peerState) bool {
	now := e.node.now
	if hop.e2eCompute.when(now) > now || e.e2eCompute.when(now) > now || e.incoming.when(now) > now {
		e.node.status.Counters.Budget++
		return false
	}
	hop.e2eCompute.take(now)
	e.e2eCompute.take(now)
	e.incoming.take(now)
	return true
}

func sameE2EInit(saved, incoming []byte) bool {
	return len(saved) == len(incoming) && saved[0] == incoming[0] && bytes.Equal(saved[2:], incoming[2:])
}

func (e *sessionEngine) e2eInit(hop, p *peerState, f wire.Frame, raw []byte, out *[]Action) {
	n := e.node
	message, err := wire.DecodeHandshake(f.Body, false)
	if err != nil {
		n.status.Counters.InvalidPacket++
		return
	}
	if s := p.e2e; s != nil && s.pending != nil && !s.pending.initiator {
		a := s.pending
		if sameE2EInit(a.init[:], raw) {
			if a.sent && !a.inFlight && p.e2eResponsePending == 0 && n.now >= After(p.e2eLastResponse, Second) {
				if e.sendE2EHandshake(p, a.response[:], e2eSend{peer: p, attempt: a.id, purpose: e2eSendResponse}, out) {
					a.inFlight = true
					p.e2eResponsePending++
				}
			}
			return
		}
	}
	if !e.handshakeIDAvailable() || !e.allowE2EComputation(hop) {
		return
	}
	h, err := e.e2eHandshake(p, false)
	if err != nil {
		n.status.SessionErr = err
		return
	}
	defer h.Abort()
	plain, _, err := h.Read(message.Noise)
	if err != nil {
		n.status.Counters.Authentication++
		return
	}
	static, _ := h.PeerStatic()
	if static != [32]byte(p.identity.DHPublic) {
		n.status.Counters.Denied++
		return
	}
	payload, err := wire.DecodeInitPayload(plain[:])
	if err != nil || payload.SenderIndex != message.SenderIndex || payload.MinVersion > wire.Version || payload.MaxVersion < wire.Version {
		n.status.Counters.InvalidPacket++
		return
	}
	if payload.BootEpoch < p.epoch || p.replay[1].Check(payload.BootEpoch, payload.InitSeq) != nil {
		n.status.Counters.Replay++
		return
	}
	s := p.e2e
	available := e.e2ePending < MaxPendingE2E || s != nil && s.pending != nil
	if !available || p.e2eIncoming.when(n.now) > n.now {
		n.status.Counters.Budget++
		return
	}
	p.e2eIncoming.take(n.now)
	if p.epoch != 0 && payload.BootEpoch > p.epoch {
		e.dropPeer(p, nil, nil)
	}
	p.epoch = payload.BootEpoch
	_ = p.replay[1].Accept(payload.BootEpoch, payload.InitSeq)
	if hop != p {
		e.wakeIdleLinkRetry(p)
	}
	s = e.ensureE2E(p)
	if a := s.pending; a != nil {
		if a.initiator {
			// Resolve crossed INITs by keeping the lower NodeID as initiator,
			// just as for link handshakes, including during rekey.
			if e.policy.View.Self.Identity.NodeID < p.identity.NodeID {
				return
			}
		} else if a.epoch > payload.BootEpoch || a.epoch == payload.BootEpoch && a.sequence >= payload.InitSeq {
			return
		}
		e.cancelE2E(p, false)
	}
	index, err := e.e2eIndex()
	if err != nil {
		n.status.SessionErr = err
		e.e2eFailure(p)
		return
	}
	var responsePlain [wire.RespPayloadSize]byte
	_, _ = wire.EncodeRespPayload(responsePlain[:], wire.RespPayload{SelectedVersion: wire.Version, SenderIndex: index, ReceiverIndex: message.SenderIndex, BootEpoch: n.status.BootEpoch})
	var encoded [wire.NoiseRespSize]byte
	response, keys, err := h.Write(encoded[:0], responsePlain[:])
	if err != nil {
		if errors.Is(err, noise.ErrRandom) {
			n.status.Counters.Random++
		}
		n.status.SessionErr = err
		e.e2eFailure(p)
		return
	}
	e.serial++
	g := e.newE2EGeneration(p, index, message.SenderIndex, keys, false)
	a := &e2eAttempt{id: e.serial, index: index, sequence: payload.InitSeq, epoch: payload.BootEpoch, generation: g, deadline: Never, retryAt: n.now}
	copy(a.init[:], raw)
	_ = wire.EncodeHeader(a.response[:], wire.Header{Type: wire.TypeE2EResp, TTL: wire.MaxTTL, Src: e.policy.View.Self.Identity.NodeID, Dst: p.identity.NodeID})
	_, _ = wire.EncodeHandshake(a.response[wire.FrameHeaderSize:], wire.Handshake{SenderIndex: index, ReceiverIndex: message.SenderIndex, Noise: response}, true)
	e.demand(p.identity.NodeID)
	s.pending, e.e2eIndices[index] = a, p
	e.e2ePending++
	if e.sendE2EHandshake(p, a.response[:], e2eSend{peer: p, attempt: a.id, purpose: e2eSendResponse}, out) {
		a.inFlight = true
		p.e2eResponsePending++
	}
}

func (e *sessionEngine) e2eResponse(hop, p *peerState, f wire.Frame, out *[]Action) {
	n, s := e.node, p.e2e
	message, err := wire.DecodeHandshake(f.Body, true)
	if err != nil {
		n.status.Counters.InvalidPacket++
		return
	}
	if s == nil || s.pending == nil || !s.pending.initiator || s.pending.index != message.ReceiverIndex || s.pending.generation != nil {
		n.status.Counters.NoSession++
		return
	}
	if !e.allowE2EComputation(hop) {
		return
	}
	a := s.pending
	var payload wire.RespPayload
	invalid := false
	_, keys, err := a.handshake.ReadChecked(message.Noise, func(raw [20]byte, _ [32]byte) error {
		var err error
		payload, err = wire.DecodeRespPayload(raw[:])
		if err != nil || payload.SelectedVersion != wire.Version || payload.SenderIndex != message.SenderIndex || payload.ReceiverIndex != a.index || payload.BootEpoch < p.epoch {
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
	if p.epoch != 0 && payload.BootEpoch > p.epoch {
		e.dropPeer(p, nil, a)
	}
	p.epoch = payload.BootEpoch
	a.epoch = payload.BootEpoch
	if hop != p {
		e.wakeIdleLinkRetry(p)
	}
	g := e.newE2EGeneration(p, a.index, message.SenderIndex, keys, true)
	a.generation, a.sent, a.inFlight, a.deadline = g, false, false, Never
	g.confirm.retryAt = n.now
	e.sendE2EConfirmation(p, g, wire.ConfirmRequest, out)
}

func (e *sessionEngine) newE2EGeneration(p *peerState, index, remote uint32, keys *noise.Keys, initiator bool) *e2eGeneration {
	g := &e2eGeneration{index: index, remoteIndex: remote, keys: keys, born: e.node.now, rekeyAt: e.planRekey(p.identity.NodeID), removeAt: Never, initiator: initiator}
	if p.e2e != nil && p.e2e.current != nil {
		g.rtt = p.e2e.current.rtt
	}
	if l := e.routeLink(p); l != nil {
		g.rtt = max(g.rtt, l.current.rtt)
	}
	return g
}

func (e *sessionEngine) sendE2EHandshake(p *peerState, frame []byte, report e2eSend, out *[]Action) bool {
	n := e.node
	l := e.routeLink(p)
	typ := wire.Type(frame[0])
	if l == nil || !e.streamAllows(l, typ, len(frame)) || !e.allowService(p) {
		return false
	}
	counter, err := l.current.keys.Send.NextCounter()
	if err != nil {
		n.status.SessionErr = err
		e.markDown(l)
		return false
	}
	b, ok := n.env.Pool.Acquire()
	if !ok {
		n.status.Counters.NoBuffer++
		return false
	}
	op, err := n.ops.Start(SendOperation)
	if err != nil {
		b.Release()
		n.status.Counters.Budget++
		return false
	}
	b = b.Window(0, wire.LinkHeaderSize+len(frame)+wire.TagSize)
	raw := b.Bytes()
	copy(raw[wire.LinkHeaderSize:], frame)
	_ = wire.EncodeLinkDataHeader(raw, l.current.remoteIndex, counter)
	if _, err := l.current.keys.Send.Seal(raw[wire.LinkHeaderSize:wire.LinkHeaderSize], counter, raw[:wire.LinkHeaderSize], raw[wire.LinkHeaderSize:wire.LinkHeaderSize+len(frame)]); err != nil {
		panic("node: validated handshake link seal failed")
	}
	report.dispatched = n.now
	report.stream = l.stream
	e.e2eSends[op] = report
	l.current.packetsSent++
	l.sent, l.lastSent = true, n.now
	e.sentE2EFrame(p, false)
	e.sendLink(l, typ, len(frame), Action{Kind: Send, Op: op, Report: true, Expires: After(l.current.born, sendLifetime), Packet: Packet{Buffer: b, Local: sendLocal(l.current.local), Remote: l.current.endpoint}}, out)
	return true
}

func (e *sessionEngine) sendE2EConfirmation(p *peerState, g *e2eGeneration, confirm wire.Confirm, out *[]Action) {
	n := e.node
	if g.confirm.inFlight && confirm == wire.ConfirmRequest {
		return
	}
	g.confirm.retryAt = After(n.now, localRetry)
	b, ok := n.env.Pool.Acquire()
	if !ok {
		n.status.Counters.NoBuffer++
		return
	}
	b = b.Window(0, 4)
	_, _ = wire.EncodeConfirm(b.Bytes(), confirm)
	var report *e2eSend
	var record e2eSend
	if confirm == wire.ConfirmRequest {
		record = e2eSend{peer: p, attempt: p.e2e.pending.id, generation: g, purpose: e2eSendConfirmation}
		report = &record
	}
	if !e.sendE2EFrame(p, g, queuedPacket{buffer: b, typ: wire.TypeE2EConfirm, at: n.now}, report, out) {
		b.Release()
		return
	}
	if confirm == wire.ConfirmRequest {
		g.confirm.repeated = g.confirm.repeated || g.confirm.sent
		g.confirm.inFlight = true
	}
}

func (e *sessionEngine) e2eConfirm(p *peerState, g *e2eGeneration, plain []byte, arrival Time, out *[]Action) {
	op, err := wire.DecodeConfirm(plain)
	if err != nil {
		e.node.status.Counters.InvalidPacket++
		return
	}
	s := p.e2e
	if g == s.previous {
		return
	}
	if op == wire.ConfirmRequest {
		if g.initiator {
			return
		}
		if a := s.pending; a != nil && a.generation == g {
			e.activateE2E(p, g)
		}
		if s.current != g {
			return
		}
		e.receivedE2EFrame(p, g, arrival, false)
		e.sendE2EConfirmation(p, g, wire.ConfirmReply, out)
		return
	}
	if !g.initiator || s.pending == nil || s.pending.generation != g || (!g.confirm.sent && !g.confirm.inFlight) {
		return
	}
	g.confirm.received, g.confirm.receivedAt = true, arrival
	e.sampleE2ERTT(g)
	e.activateE2E(p, g)
	e.receivedE2EFrame(p, g, arrival, false)
}

func (e *sessionEngine) sampleE2ERTT(g *e2eGeneration) {
	c := &g.confirm
	if c.sent && c.received && !c.repeated && c.receivedAt >= c.sentAt {
		g.rtt = c.receivedAt - c.sentAt
	}
}

func (e *sessionEngine) e2eSent(ev Event) {
	record, ok := e.e2eSends[ev.Op]
	if !ok {
		return
	}
	delete(e.e2eSends, ev.Op)
	p, now := record.peer, e.node.now
	if record.stream != nil && record.stream.Closed() && ev.Err == nil {
		ev.Err = ErrOperation
	}
	if ev.Err == nil && (ev.At < record.dispatched || ev.At > now) {
		ev.Err = ErrOperation
	}
	if record.purpose == e2eSendResponse {
		p.e2eResponsePending--
		if ev.Err == nil {
			p.e2eLastResponse = max(p.e2eLastResponse, ev.At)
		}
	}
	s := p.e2e
	if s == nil {
		return
	}
	a := s.pending
	if record.purpose != e2eSendConfirmation {
		if a == nil || a.id != record.attempt || record.purpose == e2eSendInit && a.generation != nil {
			return
		}
		a.inFlight = false
		if ev.Err != nil {
			e.e2eFailure(p)
			return
		}
		if !a.sent {
			a.sent, a.deadline = true, After(ev.At, stageTimeout)
		}
		if now >= a.deadline {
			e.node.status.Counters.Timeout++
			e.e2eFailure(p)
			return
		}
		if record.purpose == e2eSendInit {
			a.retryAt = After(ev.At, e.e2eInitInterval(p))
		}
		return
	}
	g := record.generation
	if g == nil || e.e2eGeneration(p, g.index) != g {
		return
	}
	g.confirm.inFlight = false
	if ev.Err != nil {
		if a != nil && a.id == record.attempt {
			e.e2eFailure(p)
		}
		return
	}
	if !g.confirm.sent {
		g.confirm.sent, g.confirm.sentAt = true, ev.At
	}
	if a != nil && a.id == record.attempt && !g.confirm.received {
		a.deadline = After(g.confirm.sentAt, stageTimeout)
		if now >= a.deadline {
			e.node.status.Counters.Timeout++
			e.e2eFailure(p)
			return
		}
		g.confirm.retryAt = After(ev.At, min(2*Second, max(Second*3/10, 2*g.rtt)))
	}
	e.sampleE2ERTT(g)
}

func (e *sessionEngine) e2eInitInterval(p *peerState) Time {
	rtt := Time(0)
	if p.e2e.current != nil {
		rtt = p.e2e.current.rtt
	}
	if l := e.routeLink(p); l != nil {
		rtt = max(rtt, l.current.rtt)
	}
	var raw [4]byte
	jitter := Time(0)
	if e.random(raw[:]) {
		jitter = Time(binary.LittleEndian.Uint32(raw[:])) % (Second/10 + 1)
	}
	return max(Second, 2*rtt) + jitter
}
