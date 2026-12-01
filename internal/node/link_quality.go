package node

import "tam/internal/wire"

const (
	probeLossWindow = 12
	probeLossMin    = 8
	maxLossPermille = 300
	probeRTTWeight  = 4
	// Expire resolved loss samples once they are older than any active
	// 12-probe burst (~4-6 s). Idle links (20-25 s probes) then never build a
	// multi-minute loss ratio out of isolated keepalive drops, and a penalized
	// link that went idle after traffic moved off clears its stale loss
	// automatically without extra probe traffic.
	probeSampleMaxAge = 30 * Second
	// Leave room for unresolved probes in addition to the loss window.
	// The shortest active UDP interval is 250 ms and MTU probes are less frequent.
	probeSampleSlots = 32
)

type udpProbeSample struct {
	id, stamp     uint64
	sent, expires Time
	flags         uint8
	answered      bool
	onTime        bool
}

// udpQuality belongs to one UDP path. Only successful writes enter the window.
// A sample stays in the ring after expiry so a queued ReceiveUDP can still
// report that the reply arrived at the socket before the deadline.
type udpQuality struct {
	samples  [probeSampleSlots]udpProbeSample
	next     int
	count    uint8
	permille uint16
	deadline Time
}

func (q *udpQuality) sent(p *probeExchange, rtt, now Time) {
	window := Second
	if rtt > 0 {
		window = max(Second/2, 4*min(rtt, Second/2))
	}
	q.samples[q.next] = udpProbeSample{id: p.id, stamp: p.stamp, sent: p.sentAt, expires: After(p.sentAt, window), flags: p.flags}
	q.next = (q.next + 1) % len(q.samples)
	q.update(now)
}

func (q *udpQuality) reply(id, stamp uint64, flags uint8, arrival, now Time) (sent Time, ok bool) {
	for i := range q.samples {
		s := &q.samples[i]
		if s.id != id || s.stamp != stamp || s.flags != flags {
			continue
		}
		if s.answered || arrival < s.sent {
			return 0, false
		}
		s.answered, s.onTime = true, arrival < s.expires
		q.update(now)
		return s.sent, true
	}
	return 0, false
}

func (q *udpQuality) update(now Time) {
	q.deadline = Never
	var count, lost uint16
	oldestSent := Never
	for offset := range len(q.samples) {
		s := q.samples[(q.next+len(q.samples)-1-offset)%len(q.samples)]
		if s.id == 0 {
			continue
		}
		if !s.onTime && now < s.expires {
			q.deadline = min(q.deadline, s.expires)
			continue
		}
		if now >= After(s.sent, probeSampleMaxAge) {
			continue
		}
		if count < probeLossWindow {
			count++
			oldestSent = min(oldestSent, s.sent)
			if !s.onTime {
				lost++
			}
		}
	}
	q.count = uint8(count)
	q.permille = 0
	if count >= probeLossMin {
		q.permille = 1000 * lost / count
		if q.permille != 0 && oldestSent != Never {
			// Wake when the oldest counted sample ages out so a penalized
			// idle link clears its stale loss without extra probe traffic.
			q.deadline = min(q.deadline, After(oldestSent, probeSampleMaxAge))
		}
	}
}

func (q *udpQuality) discardPending(now Time) {
	for i := range q.samples {
		if s := &q.samples[i]; !s.onTime && now < s.expires {
			*s = udpProbeSample{}
		}
	}
	q.update(now)
}

func (l *linkState) cost() Time {
	return l.costAtRTT(l.current.rtt)
}

func (l *linkState) costAtRTT(rtt Time) Time {
	if rtt == 0 {
		return Never
	}
	if l.slot >= tcpSlot {
		return After(rtt, 15*Second/1000)
	}
	return After(rtt, Time(l.loss())*(Second/2000))
}

func (l *linkState) loss() uint16 {
	if l.slot >= tcpSlot || l.quality == nil {
		return 0
	}
	return l.quality.permille
}

func (g *linkGeneration) updateRTT(sent, arrival Time) {
	if arrival < sent || arrival-sent > stageTimeout || sent < g.rttSent {
		return
	}
	rtt := max(1, arrival-sent)
	if g.rtt == 0 {
		g.rtt = rtt
	} else {
		g.rtt += (rtt - g.rtt) / probeRTTWeight
	}
	g.rttSent, g.rttAt = sent, arrival
}

func (l *linkState) measureSent(g *linkGeneration, p *probeExchange, now Time) {
	if l.quality == nil {
		l.quality = new(udpQuality)
	}
	l.quality.sent(p, g.rtt, now)
	if p.replied {
		l.measureReply(g, p.id, p.stamp, p.flags, p.receivedAt, now)
	}
}

func (l *linkState) measureReply(g *linkGeneration, id, stamp uint64, flags uint8, arrival, now Time) bool {
	if l.quality != nil {
		if sent, ok := l.quality.reply(id, stamp, flags, arrival, now); ok {
			g.updateRTT(sent, arrival)
			return true
		}
	}
	return false
}

func (e *sessionEngine) observeProbeRoster(l *linkState, g *linkGeneration, p wire.Probe) {
	stamp := Time(p.Stamp)
	if p.RosterVersion > g.remoteRevision.Version || p.RosterVersion == g.remoteRevision.Version && stamp >= g.rosterProbe {
		g.noteRoster(Revision{Version: p.RosterVersion, Hash: p.RosterHash}, stamp)
		if e.node.roster != nil {
			e.node.roster.observe(l.peer, g.remoteRevision)
		}
	}
}
