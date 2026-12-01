package node

import (
	"math"

	"tam/internal/wire"
)

// RoutePlan combines the installed local choice with two estimates from one
// immutable LSA graph. Each estimate is indexed by the reporting hop.
type RoutePlan struct {
	Self       uint8
	Local      wire.RouteReport
	Forward    [256]uint8
	Backward   [256]uint8
	Visible    [256]bool
	Relays     [256]bool
	Candidates []CandidateStatus
}

func (n *Node) controlRoutePlan(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID}
	e := n.sessions
	if n.status.Phase != BootReady || !n.dataReady() || e == nil || e.lsa == nil {
		a.Err = ErrPolicy
		return a
	}
	dest := e.knownID(c.Name)
	if dest == 0 || dest == e.self || e.lsa.authors[dest].Identity.NodeID == 0 {
		a.Err = ErrUnknownPeer
		return a
	}
	g := e.lsa.snapshot()
	plan := &RoutePlan{Self: e.self, Local: e.routeReport(dest, false), Forward: g.Toward(dest), Backward: g.Toward(e.self),
		Candidates: e.candidateStatuses(e.peers[dest])}
	for id, a := range e.lsa.authors {
		plan.Visible[id] = a.Identity.NodeID != 0
		plan.Relays[id] = a.Relay
	}
	a.Target = plan
	return a
}

func (e *sessionEngine) allowRouteReport(p *peerState, target uint8) bool {
	return e.lsa != nil && e.node.dataReady() && e.node.acceptedRevision().Version != 0 &&
		e.peers[p.identity.NodeID] == p && e.lsa.members[target] &&
		(target == p.identity.NodeID || e.canRelay() && e.lsa.grants[p.identity.NodeID].has(target))
}

func (e *sessionEngine) routeReport(target uint8, transit bool) wire.RouteReport {
	n := e.node
	rev := n.acceptedRevision()
	r := wire.RouteReport{Target: target, Relay: e.canRelay(), RosterVersion: rev.Version, RosterHash: rev.Hash}
	if e.routes != nil {
		r.Generation = e.routes.generation
	}
	l := e.meshLink(target)
	if l != nil {
		r.CostMS = e.routes.graph.EdgeCost(e.self, l.peer.identity.NodeID)
	} else if p := e.peers[target]; !transit && p != nil {
		l = e.bestLink(p)
		if l != nil {
			if cost := l.cost(); cost != Never {
				r.CostMS = uint16(min(1+(cost-1)/(Second/1000), Time(wire.LSACostUnavailable-1)))
			}
		}
	}
	if l != nil {
		g := l.current
		r.NextHop, r.Transport = l.peer.identity.NodeID, l.transport()
		if g.rtt != 0 {
			r.RTTMicroseconds = uint32(max(1, g.rtt/(Second/1_000_000)))
			r.RTTAgeMS = routeAge(n.now, g.rttAt)
		}
		r.MTU, r.MTUSize, r.MTUAgeMS = wire.RouteMTUConfirmed, wire.MaxLinkMessage, routeAge(n.now, g.lastMTU)
		return r
	}

	// If the previous direct or mesh hop has an invalidated MTU proof,
	// report its age without reporting an available next hop.
	if e.routes != nil {
		l = e.routes.links[e.routes.table[target].NodeID]
	}
	if l == nil && !transit && e.peers[target] != nil {
		for _, direct := range e.peers[target].links {
			if direct != nil && direct.current != nil && (l == nil || direct.current.lastMTU > l.current.lastMTU) {
				l = direct
			}
		}
	}
	if l != nil && l.current != nil {
		g := l.current
		if !g.mtuOK && g.lastMTU != 0 {
			r.MTU, r.MTUSize, r.MTUAgeMS = wire.RouteMTUStale, wire.MaxLinkMessage, routeAge(n.now, g.lastMTU)
		}
	}
	return r
}

func routeAge(now, measured Time) uint32 {
	return uint32(min(Time(math.MaxUint32), max(0, now-measured)/(Second/1000)))
}
