package node

import (
	"bytes"

	"tam/internal/session/envelope"
	"tam/internal/wire"
)

func (e *sessionEngine) observePath(l *linkState, g *linkGeneration, packet Packet, counter uint64, size int, out *[]Action) {
	if l.current != g || e.node.now >= After(g.born, sendLifetime) {
		return
	}
	if e.udpEnvelope[l.family] != nil {
		// DATA records carry at least this overhead, even with padding.
		size += envelope.DatagramOverhead
	}
	e.scheduleMaintenance(e.node.now)
	for _, c := range l.paths {
		if c != nil && c.remote == packet.Remote && c.generation == g.index {
			c.credit = min(64<<10, c.credit+size)
			return
		}
	}
	count := 0
	for _, other := range l.peer.links {
		if other != nil {
			for _, c := range other.paths {
				if c != nil {
					count++
				}
			}
		}
	}
	if count >= 2 || e.pathCount == MaxPathChecks {
		e.node.status.Counters.Budget++
		return
	}
	for i, c := range l.paths {
		if c == nil {
			c = &pathCheck{generation: g.index, remote: packet.Remote, local: packet.Local, trigger: counter, credit: size,
				expires: After(e.node.now, max(3*Second, 4*g.rtt)), retryAt: e.node.now}
			if !e.random(c.token[:]) {
				return
			}
			l.paths[i] = c
			e.pathCount++
			e.challenge(l, g, c, out)
			return
		}
	}
}

func (e *sessionEngine) challenge(l *linkState, g *linkGeneration, c *pathCheck, out *[]Action) {
	c.retryAt = After(e.node.now, Second*3/10)
	if c.verified || c.sent+pathDatagramSize(l.envelope != nil) > 3*c.credit || !e.allowService(l.peer) {
		return
	}
	if e.pathPacket(l, g, c, c.token, false, out) {
		c.retryAt = After(e.node.now, Second*3/10)
	} else {
		c.retryAt = After(e.node.now, localRetry)
	}
}

func pathDatagramSize(protected bool) int {
	size := wire.LinkHeaderSize + wire.FrameHeaderSize + 16 + wire.TagSize
	if protected {
		size += envelope.DatagramOverhead
	}
	return size
}

func (e *sessionEngine) pathPacket(l *linkState, g *linkGeneration, c *pathCheck, token [16]byte, reply bool, out *[]Action) bool {
	typ := wire.TypePathChallenge
	if reply {
		typ = wire.TypePathResponse
	}
	size := pathDatagramSize(l.envelope != nil)
	if !c.verified && c.sent+size > 3*c.credit {
		return false
	}
	ok := e.framePacket(l, g, c.remote, c.local, typ, false, 16, func(dst []byte) bool { _, err := wire.EncodePath(dst, token); return err == nil }, nil, out)
	if ok {
		c.sent += size
	}
	return ok
}

func (e *sessionEngine) pathFrame(l *linkState, g *linkGeneration, packet Packet, f wire.Frame, out *[]Action) {
	token, err := wire.DecodePath(f.Body)
	if err != nil || f.Flow != 0 {
		e.node.status.Counters.InvalidPacket++
		return
	}
	if f.Type == wire.TypePathResponse {
		if l.current != g {
			return
		}
		for i, c := range l.paths {
			if c != nil && c.generation == g.index && !c.verified && e.node.now < c.expires && bytes.Equal(c.token[:], token[:]) {
				// The echoed token proves the destination of our challenge, even
				// when the response arrives through a different source address.
				probe := e.newProbe(wire.ProbeFlagMTU, c.remote, c.local)
				if probe.id == 0 {
					l.paths[i] = nil
					e.pathCount--
					return
				}
				c.verified, c.probe = true, probe
				e.sendProbe(l, g, &c.probe, sendPathMTU, 0, out)
				return
			}
		}
		return
	}
	if !e.allowService(l.peer) {
		return
	}
	var candidate *pathCheck
	for _, c := range l.paths {
		if c != nil && c.generation == g.index && c.remote == packet.Remote {
			candidate = c
			break
		}
	}
	if candidate == nil {
		if g == l.previous && packet.Remote != g.endpoint {
			return
		}
		// A one-for-one response stays within the amplification allowance even
		// before a pending handshake has a stored address-validation candidate.
		candidate = &pathCheck{remote: packet.Remote, local: packet.Local, credit: pathDatagramSize(e.udpEnvelope[l.family] != nil)}
		candidate.verified = e.mayReply(l, g, packet)
	}
	e.pathPacket(l, g, candidate, token, true, out)
}

func (e *sessionEngine) cancelOlderPaths(l *linkState, counter uint64) {
	for i, c := range l.paths {
		if c != nil && counter > c.trigger {
			l.paths[i] = nil
			e.pathCount--
		}
	}
}
