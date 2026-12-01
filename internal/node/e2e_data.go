package node

import (
	"tam/internal/buffer"
	"tam/internal/ipcheck"
	"tam/internal/wire"
)

func (e *sessionEngine) fromTun(b buffer.Buffer, out *[]Action) {
	var d ipcheck.Datagram
	var flowKey ipcheck.FlowKey
	var ok bool
	if e.inspectsServices() {
		d, flowKey, ok = ipcheck.InspectFlow(b.Bytes())
	} else {
		d.Addresses, flowKey, ok = ipcheck.CheckFlow(b.Bytes())
	}
	if !ok {
		e.node.status.Counters.InvalidIP++
		b.Release()
		return
	}
	p := e.peerForTun(d)
	if p == nil {
		e.node.status.Counters.Denied++
		b.Release()
		return
	}
	s := e.ensureE2E(p)
	item := queuedPacket{buffer: b, at: e.node.now, typ: wire.TypeData, flow: e.flow.label(&flowKey)}
	if s.queue.data.packets == 0 && e.e2eCanSend(s) {
		hop := e.routeLink(p)
		if !e.dataBacklog(hop, p.identity.NodeID) && e.sendE2EFrameOnLink(p, s.current, item, nil, hop, out) {
			return
		}
		if hop != nil {
			e.demandE2E(p)
			e.enqueueLocalData(p, hop, item)
			return
		}
	}
	e.demandE2E(p)
	e.queuePacket(p, item, out)
}

// sendE2EFrame retains unmodified plaintext when local resources are blocked.
// Both counters and operation slots are checked before in-place encryption.
// Once sealed, ownership passes to the adapter and the frame is never requeued.
func (e *sessionEngine) sendE2EFrame(p *peerState, g *e2eGeneration, item queuedPacket, report *e2eSend, out *[]Action) bool {
	return e.sendE2EFrameOnLink(p, g, item, report, e.routeLink(p), out)
}

func (e *sessionEngine) sendE2EFrameOnLink(p *peerState, g *e2eGeneration, item queuedPacket, report *e2eSend, l *linkState, out *[]Action) bool {
	n := e.node
	if l == nil || g == nil || g == p.e2e.previous || n.now >= After(g.born, sendLifetime) {
		return false
	}
	frameSize := wire.FrameHeaderSize + wire.ProtectedHeaderSize + item.buffer.Len() + wire.TagSize
	if !e.streamAllows(l, item.typ, frameSize) {
		return false
	}
	if item.routeReplyTo != 0 && !e.allowRouteReport(p, item.routeReplyTo) {
		return false
	}
	if item.typ != wire.TypeData && !e.allowService(p) {
		return false
	}
	if item.typ == wire.TypeData && !n.dataReady() {
		return false
	}
	link := l.current
	linkCounter, err := link.keys.Send.NextCounter()
	if err != nil {
		n.status.SessionErr = err
		e.markDown(l)
		return false
	}
	counter, err := g.keys.Send.NextCounter()
	if err != nil {
		n.status.SessionErr = err
		p.e2e.recoveryNeeded = true
		e.scheduleMaintenance(n.now)
		return false
	}
	var op OpID
	if report != nil || l.stream != nil {
		op, err = n.ops.Start(SendOperation)
		if err != nil {
			n.status.Counters.Budget++
			e.wake = min(e.wake, After(n.now, localRetry))
			return false
		}
	}
	length := item.buffer.Len()
	const offset = wire.ProtectedPayloadOffset
	size := offset + length + 2*wire.TagSize
	b := item.buffer.Window(0, size)
	raw := b.Bytes()
	if item.buffer.Offset() != offset {
		copy(raw[offset:offset+length], item.buffer.Bytes())
	}
	frame := raw[wire.LinkHeaderSize : size-wire.TagSize]
	_ = wire.EncodeHeader(frame, wire.Header{Type: item.typ, TTL: wire.MaxTTL, Src: e.policy.View.Self.Identity.NodeID, Dst: p.identity.NodeID, Flow: item.flow})
	_ = wire.EncodeProtectedHeader(frame[wire.FrameHeaderSize:], g.remoteIndex, counter)
	if item.typ == wire.TypeControl {
		e.diagnosticSendMetadata(p, l, item, raw[offset:offset+length])
	}
	wire.CopyFrameAAD(&e.e2eAAD, frame)
	if _, err := g.keys.Send.Seal(raw[offset:offset], counter, e.e2eAAD[:], raw[offset:offset+length]); err != nil {
		panic("node: validated E2E seal failed")
	}
	_ = wire.EncodeLinkDataHeader(raw, link.remoteIndex, linkCounter)
	if _, err := link.keys.Send.Seal(raw[wire.LinkHeaderSize:wire.LinkHeaderSize], linkCounter, raw[:wire.LinkHeaderSize], frame); err != nil {
		panic("node: validated link seal failed")
	}
	if report != nil {
		report.dispatched = n.now
		report.stream = l.stream
		e.e2eSends[op] = *report
	}
	link.packetsSent++
	l.sent, l.lastSent = true, n.now
	useful := item.typ == wire.TypeData || item.typ == wire.TypeControl && length != 4
	e.sentE2EFrame(p, useful)
	if item.typ == wire.TypeData {
		n.status.Counters.DataSent++
	}
	expiry := min(After(g.born, sendLifetime), After(link.born, sendLifetime), After(item.at, packetLifetime))
	if item.diagnostic != 0 {
		expiry = min(expiry, e.diagnostic[item.diagnostic-1].deadline)
	}
	e.sendLink(l, item.typ, frameSize, Action{Kind: Send, Op: op, Report: report != nil, Expires: expiry, Packet: Packet{Buffer: b, Local: sendLocal(link.local), Remote: link.endpoint}}, out)
	return true
}

func (e *sessionEngine) receiveE2E(hop *peerState, packet Packet, f wire.Frame, frame []byte, arrival Time, out *[]Action) bool {
	n := e.node
	if f.Dst != e.policy.View.Self.Identity.NodeID {
		n.status.Counters.NoRoute++
		return false
	}
	p := e.peers[f.Src]
	if p == nil {
		n.status.Counters.Denied++
		return false
	}
	if f.Type != wire.TypeData {
		e.scheduleMaintenance(n.now)
	}
	if f.Type == wire.TypeE2EInit {
		e.e2eInit(hop, p, f, frame, out)
		return false
	}
	if f.Type == wire.TypeE2EResp {
		e.e2eResponse(hop, p, f, out)
		return false
	}
	if f.Type != wire.TypeData && f.Type != wire.TypeControl && f.Type != wire.TypeE2EConfirm {
		n.status.Counters.InvalidPacket++
		return false
	}
	protected, err := wire.DecodeProtected(f.Body, f.Type)
	if err != nil {
		n.status.Counters.InvalidPacket++
		return false
	}
	if e.e2eIndices[protected.KeyID] != p {
		e.unknownE2E(p)
		return false
	}
	g := e.e2eGeneration(p, protected.KeyID)
	if g == nil || n.now >= After(g.born, receiveLifetime) || n.now >= g.removeAt {
		e.unknownE2E(p)
		return false
	}
	wire.CopyFrameAAD(&e.e2eAAD, frame)
	plain, err := g.keys.Receive.Open(protected.Ciphertext[:0], protected.Counter, e.e2eAAD[:], protected.Ciphertext)
	if err != nil {
		e.checkReplay(err)
		return false
	}
	if hop != p {
		e.wakeIdleLinkRetry(p)
	}
	if f.Type == wire.TypeE2EConfirm {
		e.e2eConfirm(p, g, plain, arrival, out)
		return false
	}
	if f.Type == wire.TypeControl {
		return e.receiveControl(p, g, packet, plain, arrival, out)
	}
	if !n.dataReady() {
		n.status.Counters.PolicyPaused++
		return false
	}
	var d ipcheck.Datagram
	var ok bool
	if e.inspectsServices() {
		d, ok = ipcheck.Inspect(plain)
	} else {
		d.Addresses, ok = ipcheck.Check(plain)
	}
	if !ok {
		n.status.Counters.InvalidIP++
		return false
	}
	if !e.acceptsData(p, d) {
		n.status.Counters.Denied++
		return false
	}
	e.receivedE2EFrame(p, g, arrival, true)
	n.status.Counters.DataReceived++
	b := packet.Buffer.Window(packet.Buffer.Offset()+wire.ProtectedPayloadOffset, len(plain))
	*out = append(*out, Action{Kind: WriteTun, Packet: Packet{Buffer: b}})
	return true
}

func (e *sessionEngine) unknownE2E(p *peerState) {
	e.node.status.Counters.NoSession++
	now := e.node.now
	s := p.e2e
	if now < p.unknownAfter || s != nil && e.e2eCanSend(s) && now < After(s.current.lastReceive, 2*Second) {
		return
	}
	p.unknownAfter = After(now, 2*Second)
	s = e.ensureE2E(p)
	s.recoveryNeeded, s.retryAt = true, now
	e.scheduleMaintenance(now)
	e.demand(p.identity.NodeID)
}
