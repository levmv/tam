package node

import (
	"net/netip"

	"tam/internal/wire"
)

// receiveLinkData reports whether a handler took ownership of the packet lease.
// Otherwise receive releases it, including on malformed or rejected input.
func (e *sessionEngine) receiveLinkData(packet Packet, m wire.LinkMessage, arrival Time, format udpRecordFormat, out *[]Action) bool {
	n := e.node
	l := e.linkIndices[m.ReceiverIndex]
	if l == nil || !l.matches(packet) {
		n.status.Counters.NoSession++
		if packet.Stream != nil {
			e.rejectStreamRecord(packet.Stream)
		}
		return false
	}
	g := e.generation(l, m.ReceiverIndex)
	if g == nil || n.now >= After(g.born, receiveLifetime) || n.now >= g.removeAt {
		n.status.Counters.NoSession++
		if packet.Stream != nil {
			e.rejectStreamRecord(packet.Stream)
		}
		return false
	}
	high, seen := g.keys.Receive.Highest()
	raw := packet.Buffer.Bytes()
	plain, err := g.keys.Receive.Open(raw[wire.LinkHeaderSize:wire.LinkHeaderSize], m.Counter, raw[:wire.LinkHeaderSize], m.Payload)
	if err != nil {
		e.checkReplay(err)
		if packet.Stream != nil {
			e.rejectStreamRecord(packet.Stream)
		}
		return false
	}
	f, err := wire.DecodeFrame(plain)
	if err != nil {
		n.status.Counters.InvalidPacket++
		if packet.Stream != nil {
			// Even a malformed operation consumes stream credit once its
			// authenticated common header establishes the frame class.
			h, headerErr := wire.DecodeHeader(plain)
			if headerErr != nil {
				e.rejectStreamRecord(packet.Stream)
			} else if countedStreamType(h.Type) {
				e.receiveStreamCount(l, len(plain))
			}
		}
		return false
	}
	// The authenticated frame type decides which UDP envelope is valid.
	if format == udpMaskedData && f.Type != wire.TypeData ||
		format == udpFullEnvelope && f.Type == wire.TypeData {
		n.status.Counters.InvalidPacket++
		return false
	}
	if f.Type == wire.TypeLinkAck {
		if e.receiveStreamAck(l, f.Header, f.Body, arrival) {
			g.packetsReceived++
			g.lastReceive = max(g.lastReceive, arrival)
			l.lastReceive = max(l.lastReceive, arrival)
		}
		return false
	}
	if packet.Stream != nil && countedStreamType(f.Type) && !e.receiveStreamCount(l, len(plain)) {
		return false
	}
	g.packetsReceived++
	g.lastReceive = max(g.lastReceive, arrival)
	l.lastReceive = max(l.lastReceive, arrival)
	current := g == l.current
	fresh := !seen || m.Counter > high
	if packet.Stream == nil && current && fresh && f.Type != wire.TypePathResponse {
		if packet.Remote == g.endpoint && g.addressOK {
			e.cancelOlderPaths(l, m.Counter)
		} else {
			e.observePath(l, g, packet, m.Counter, len(raw), out)
		}
	}
	if f.Type == wire.TypeRoster {
		if n.roster != nil && g == l.current && e.pathConfirmed(l) && packet.Remote == g.endpoint && f.Src == l.peer.identity.NodeID && f.Dst == e.self && f.TTL == 1 {
			message, err := wire.DecodeRoster(f.Body)
			if err == nil {
				if message.Kind == wire.RosterAnnounce && message.Version >= g.remoteRevision.Version {
					g.noteRoster(Revision{Version: message.Version, Hash: message.Hash}, 0)
				}
				n.roster.receive(l.peer, message)
			} else {
				n.status.Counters.InvalidPacket++
			}
		}
		return false
	}
	if f.Type == wire.TypeLSA || f.Type == wire.TypeLSASync {
		if e.lsa != nil && current && e.pathConfirmed(l) && packet.Remote == g.endpoint && g.remoteRevision.Version != 0 &&
			f.Src == l.peer.identity.NodeID && f.Dst == e.self && f.TTL == 1 && n.dataReady() && n.advertisedRevision().Version != 0 {
			if f.Type == wire.TypeLSA {
				e.lsa.receive(l.peer, f.Body)
			} else {
				e.lsa.receiveSync(l.peer)
			}
		} else {
			n.status.Counters.Denied++
		}
		return false
	}
	if f.Type != wire.TypeProbe && f.Type != wire.TypeProbeReply && f.Type != wire.TypePathChallenge && f.Type != wire.TypePathResponse {
		if e.policy == nil {
			n.status.Counters.Denied++
			return false
		}
		if f.Dst != e.self && e.routes != nil {
			if l.current == nil || g != l.current && g != l.previous || !g.addressOK || packet.Remote != g.endpoint || g.remoteRevision.Version == 0 {
				n.status.Counters.Denied++
				return false
			}
			return e.receiveTransit(l, packet, f, arrival, out)
		}
		return e.receiveE2E(l.peer, packet, f, plain, arrival, out)
	}
	e.scheduleMaintenance(n.now)
	if f.Src != l.peer.identity.NodeID || f.Dst != e.self {
		n.status.Counters.InvalidPacket++
		return false
	}
	if f.Type == wire.TypePathChallenge || f.Type == wire.TypePathResponse {
		if packet.Stream == nil {
			e.pathFrame(l, g, packet, f, out)
		}
		return false
	}
	if f.Type != wire.TypeProbe && f.Type != wire.TypeProbeReply {
		n.status.Counters.NoSession++
		return false
	}
	p, err := wire.DecodeProbe(f.Body, f.Type == wire.TypeProbeReply)
	if err != nil || f.Flow != 0 {
		n.status.Counters.InvalidPacket++
		return false
	}
	if f.Type == wire.TypeProbeReply {
		if p.Observed.IsValid() != (packet.Stream == nil) {
			n.status.Counters.InvalidPacket++
			return false
		}
		e.probeReply(l, g, packet, p, arrival, out)
		return false
	}
	if p.Observed.IsValid() {
		n.status.Counters.InvalidPacket++
		return false
	}
	g.noteRoster(Revision{Version: p.RosterVersion, Hash: p.RosterHash}, 0)
	if n.roster != nil {
		n.roster.observe(l.peer, g.remoteRevision)
	}
	confirmation := l.pending != nil && l.pending.generation == g && !l.pending.initiator
	if confirmation {
		a := l.pending
		if p.Flags != 0 {
			return false
		}
		g.addressOK = packet.Stream != nil || packet.Remote == a.remote && packet.Local == a.local
		e.activate(l, g)
		if !g.addressOK {
			e.observePath(l, g, packet, m.Counter, len(raw), out)
		}
	}
	if !e.mayReply(l, g, packet) || !e.allowService(l.peer) {
		return false
	}
	revision := n.advertisedRevision()
	var observed netip.AddrPort
	if packet.Stream == nil {
		observed = packet.Remote
	}
	reply := wire.Probe{ID: p.ID, Stamp: p.Stamp, Flags: p.Flags, RosterVersion: revision.Version, RosterHash: [32]byte(revision.Hash), SentPackets: g.packetsSent, ReceivedPackets: g.packetsReceived, Observed: observed}
	if packet.Stream != nil {
		f := &packet.Stream.flow
		if confirmation || !f.reply.confirmation && (f.reply.generation == nil || p.Flags == wire.ProbeFlagMTU || f.reply.probe.Flags == 0) {
			f.reply = streamProbeReply{probe: reply, generation: g, expires: After(n.now, stageTimeout), confirmation: confirmation}
		}
		return false
	}
	padding := 16
	if p.Flags == wire.ProbeFlagMTU {
		padding = wire.MTUProbePadding
	}
	e.probePacket(l, g, packet.Remote, packet.Local, reply, true, padding, nil, out)
	return false
}
