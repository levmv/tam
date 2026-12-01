package node

import (
	"encoding/binary"
	"net/netip"
)

const (
	idleProbeMin       = 20 * Second
	idleProbeMax       = 25 * Second
	idleReceiveTimeout = 75 * Second
	mtuProbeMin        = Second * 4 / 5
	mtuProbeMax        = Second * 6 / 5
	mtuFailureLimit    = 3
	mtuBackoffSteps    = 7
	udpProbeRetry      = 25 * Second / 1000
	earlyRekey         = 120 * Second
	lateRekey          = 140 * Second
	rekeyWindow        = 10 * Second
)

func (e *sessionEngine) randomDuration(low, high Time) Time {
	var random [8]byte
	if !e.random(random[:]) {
		return low
	}
	return low + Time(binary.LittleEndian.Uint64(random[:])%uint64(high-low+1))
}

// The lower NodeID gets an earlier window. Both sides retain enough send-key
// lifetime for two ten-second stages after even the latest scheduled start.
func (e *sessionEngine) planRekey(peer uint8) Time {
	low := lateRekey
	if e.self < peer {
		low = earlyRekey
	}
	return After(e.node.now, e.randomDuration(low, low+rekeyWindow))
}

func (e *sessionEngine) probeInterval(l *linkState) Time {
	if e.active(l) || l.loss() > maxLossPermille {
		if l.slot < tcpSlot {
			return e.randomDuration(250*Second/1000, 350*Second/1000)
		}
		return e.randomDuration(Second*3/20, Second/4)
	}
	return e.randomDuration(idleProbeMin, idleProbeMax)
}

func (e *sessionEngine) mtuDue(l *linkState, g *linkGeneration) Time {
	if l.stream != nil && g.mtuOK {
		return Never
	}
	// A confirmed path keeps its MTU result in idle. If an active check
	// starts timing out, finish it even when the traffic was a single burst.
	if e.active(l) || !g.mtuOK || g.mtuFailures != 0 {
		return g.nextMTU
	}
	return Never
}

func (e *sessionEngine) mtuInterval(backoff uint8) Time {
	if backoff == 0 {
		return e.randomDuration(mtuProbeMin, mtuProbeMax)
	}
	delay := min(Time(1)<<(backoff-1), 60) * Second
	return e.randomDuration(9*delay/10, delay)
}

func (e *sessionEngine) backoffMTU(g *linkGeneration) {
	// Outstanding probes from the old cadence must not advance the backoff.
	clear(g.mtu[:])
	g.mtuBackoff = min(g.mtuBackoff+1, mtuBackoffSteps)
	g.nextMTU = After(e.node.now, e.mtuInterval(g.mtuBackoff))
}

// Incoming traffic alone cannot refresh a NAT mapping. Defer an idle probe
// only after both directions have progressed; replies then serve as the other
// end's idle maintenance without creating a second independent probe exchange.
func (e *sessionEngine) deferIdleProbe(l *linkState, g *linkGeneration) {
	if e.active(l) || l.loss() > maxLossPermille || g.probeUrgent || !l.sent {
		return
	}
	progress := min(l.lastSent, l.lastReceive)
	if progress != g.idleProgress {
		g.idleProgress = progress
		g.nextProbe = After(progress, e.probeInterval(l))
	}
}

// Only output on the established path refreshes its outbound activity.
// A pending path keeps its own timestamp until activation.
// Dispatch is the available timestamp for unreported DATA; successful reported
// writes can advance it when adapter queueing delayed the actual send.
func (e *sessionEngine) noteLinkSend(l *linkState, remote, local netip.AddrPort, at Time) {
	if a := l.pending; a != nil && remote == a.remote && (local == a.local || local.Addr().IsUnspecified() || a.local.Addr().IsUnspecified()) {
		a.lastOutbound = max(a.lastOutbound, at)
	}
	g := l.current
	if g != nil && remote == g.endpoint && (local == g.local || local.Addr().IsUnspecified()) {
		l.sent, l.lastSent = true, max(l.lastSent, at)
	}
}
