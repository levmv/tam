package node

import (
	"net/netip"

	"tam/internal/wire"
)

const (
	transportHold     = 15 * Second
	transportProbeGap = 20 * Second / 1000
)

// A trial sends three full-size probes on the candidate while normal traffic
// stays on the selected link. It measures a short burst on the candidate's
// actual write and receive path, including any queue in a stream proxy.
type transportTrial struct {
	link          *linkState
	generation    *linkGeneration
	remote, local netip.AddrPort
	probes        [3]probeExchange
	issued        int
	next          Time
	deadline      Time
}

func (e *sessionEngine) bestLink(p *peerState) *linkState {
	if l := p.selectedLink; l != nil && e.usable(l) {
		return l
	}
	return e.cheapestLink(p)
}

func (e *sessionEngine) cheapestLink(p *peerState) *linkState {
	var best *linkState
	cost := Never
	for _, l := range p.links {
		if l != nil && e.usable(l) {
			if c := l.cost(); best == nil || c < cost {
				best, cost = l, c
			}
		}
	}
	return best
}

func cheaperTransport(cost, current Time) bool {
	return cost != Never && (current == Never || current-cost >= max(5*Second/1000, current*15/100))
}

// A failed link gives way immediately to a usable replacement. Switching to
// or from a stream for cost alone requires a successful trial.
func (e *sessionEngine) selectTransport(p *peerState, out *[]Action) {
	now := e.node.now
	current := p.selectedLink
	if current == nil || !e.usable(current) {
		if current != nil {
			e.finishTransportTrial(p, ProbeCanceled)
		}
		p.selectedLink = e.cheapestLink(p)
		p.transportTrial = nil
		return
	}
	if t := p.transportTrial; t != nil {
		if !e.usable(t.link) || t.link.current != t.generation || t.generation.endpoint != t.remote || t.generation.local != t.local ||
			!cheaperTransport(t.link.cost(), current.cost()) {
			e.finishTransportTrial(p, ProbeCanceled)
			return
		}
		e.driveTransportTrial(p, out)
		return
	}
	best := e.cheapestLink(p)
	if best == nil {
		// The adapter can close the last usable stream during the scan.
		p.selectedLink = nil
		e.finishTransportTrial(p, ProbeCanceled)
		return
	}
	if best == current || best.slot < tcpSlot && current.slot < tcpSlot {
		p.selectedLink = best
		return
	}
	if !cheaperTransport(best.cost(), current.cost()) {
		return
	}
	if now < p.transportAfter {
		e.wake = min(e.wake, p.transportAfter)
		return
	}
	g := best.current
	p.transportTrial = &transportTrial{
		link: best, generation: g, remote: g.endpoint, local: g.local, next: now,
		deadline: After(now, min(3*Second, max(Second/2, 4*g.rtt))),
	}
	e.driveTransportTrial(p, out)
}

func (e *sessionEngine) finishTransportTrial(p *peerState, result ProbeResult) {
	now := e.node.now
	if t := p.transportTrial; t != nil {
		t.link.candidate(t.remote).note(probeEvent{ProbeComparison, result, now})
	}
	p.transportTrial = nil
	p.transportAfter = After(now, transportHold)
	e.wake = min(e.wake, p.transportAfter)
}

func (e *sessionEngine) driveTransportTrial(p *peerState, out *[]Action) {
	t := p.transportTrial
	now := e.node.now
	if now >= t.deadline {
		e.finishTransportTrial(p, ProbeTimeout)
		return
	}
	var received int
	var largestRTT Time
	for i := range t.issued {
		probe := &t.probes[i]
		// Include time waiting for the local writer as well as the RTT.
		if dispatched := Time(probe.stamp); probe.sent && probe.replied && probe.receivedAt >= dispatched {
			received++
			largestRTT = max(largestRTT, probe.receivedAt-dispatched)
		}
	}
	if received == len(t.probes) {
		cost := t.link.costAtRTT(max(t.generation.rtt, largestRTT))
		result := ProbeFailed
		if cheaperTransport(cost, p.selectedLink.cost()) {
			p.selectedLink = t.link
			result = ProbeOK
		}
		e.finishTransportTrial(p, result)
		return
	}
	e.wake = min(e.wake, t.deadline)
	if t.issued == len(t.probes) || !streamWriterReady(t.link) {
		return
	}
	if now >= t.next {
		g := t.generation
		probe := &t.probes[t.issued]
		*probe = e.newProbe(wire.ProbeFlagMTU, t.remote, t.local)
		e.sendProbe(t.link, g, probe, sendTransportTrial, 0, out)
		if probe.inFlight {
			t.issued++
			t.next = After(now, transportProbeGap)
		} else {
			t.next = After(now, localRetry)
		}
	}
	if t.issued < len(t.probes) {
		e.wake = min(e.wake, t.next)
	}
}

func (l *linkState) transportProbe(g *linkGeneration, id uint64) *probeExchange {
	if t := l.peer.transportTrial; t != nil && t.link == l && t.generation == g {
		for i := range t.issued {
			if p := &t.probes[i]; p.id == id {
				return p
			}
		}
	}
	return nil
}
