package node

import "tam/internal/routing"

const routeBatchDelay = Second / 10000

// meshRoutes belongs to the engine. Unpublished calculations never change
// the installed table. The current link mask is independent of LSA freshness.
type meshRoutes struct {
	table      routing.Table
	graph      *routing.Graph
	generation uint64
	links      [256]*linkState
	available  [256]bool

	preferred   *routing.Table // Retained choices while rebuilding after a policy change.
	calculation routing.Calculation
	calculating *routing.Graph
	input       [256]bool
	deadline    Time
	activeUntil Time
}

func (r *meshRoutes) reset(changedAuthors lsaSet) {
	preferred := r.preferred
	if r.graph != nil {
		// These hops are inputs to hysteresis under the new policy.
		// The old table may no longer be safe to use for forwarding.
		previous := r.table
		preferred = &previous
	}
	if preferred != nil {
		for id, hop := range preferred {
			if changedAuthors.has(uint8(id)) || changedAuthors.has(hop.NodeID) {
				preferred[id] = routing.NextHop{}
			}
		}
	}
	*r = meshRoutes{preferred: preferred, generation: r.generation, deadline: Never}
}

func (r *meshRoutes) drive(e *sessionEngine) {
	now := e.node.now
	var available [256]bool
	for id, p := range e.peers {
		if p != nil {
			if l := e.bestLink(p); l != nil {
				r.links[id] = l
				available[id] = true
			}
		} else {
			r.links[id] = nil
		}
	}
	if r.calculating != nil && available != r.input {
		// Loss of a local hop takes precedence over work for the old mask.
		r.calculating = nil
	}
	if r.calculating == nil {
		if r.graph != nil && r.graph == e.lsa.graph && r.available == available {
			r.deadline = Never
			return
		}
		r.calculating = e.lsa.snapshot()
		r.input = available
		previous := r.preferred
		if previous == nil {
			previous = &r.table
		}
		r.calculation.Begin(r.calculating, e.self, &r.input, previous)
	} else if now < r.deadline {
		return
	}
	batch := 4
	if r.calculating.Size() <= 16 {
		batch = 16
	}
	if !r.calculation.Step(batch) {
		r.deadline = After(now, routeBatchDelay)
		return
	}
	if e.data != nil && len(e.data.links) != 0 {
		for id, hop := range r.calculation.Table {
			if hop.NodeID != r.table[id].NodeID {
				e.markDataRoutesChanged()
				break
			}
		}
	}
	r.table, r.graph, r.available = r.calculation.Table, r.calculating, r.input
	r.generation++
	r.preferred = nil
	r.calculating, r.calculation = nil, routing.Calculation{}
	r.deadline = Never
	if r.graph != e.lsa.graph {
		r.deadline = After(now, routeBatchDelay)
	}
}

func (e *sessionEngine) meshLink(dst uint8) *linkState {
	if r := e.routes; r != nil {
		if l := r.links[r.table[dst].NodeID]; l != nil && e.usable(l) {
			return l
		}
	}
	return nil
}

// hasRelayPath checks for a route that survives closing all direct links to
// dst. The graph has reciprocal edges, and a non-relay source cannot be an
// intermediate hop in the relays' paths toward dst.
func (r *meshRoutes) hasRelayPath(e *sessionEngine, dst uint8) bool {
	if hop := e.meshLink(dst); hop != nil && hop.peer.identity.NodeID != dst {
		return true
	}
	toward := r.graph.Toward(dst)
	for id, p := range e.peers {
		if p != nil && toward[id] != 0 && e.lsa.authors[id].Relay &&
			r.graph.EdgeCost(e.self, uint8(id)) != 0 && e.bestLink(p) != nil {
			return true
		}
	}
	return false
}

// routeLink uses the installed mesh route. A direct link can carry the first
// frames as soon as its address and MTU are proven, before mutual LSAs arrive.
func (e *sessionEngine) routeLink(p *peerState) *linkState {
	if l := e.meshLink(p.identity.NodeID); l != nil {
		return l
	}
	return e.bestLink(p)
}

func (e *sessionEngine) warmMesh() {
	r := e.routes
	now := e.node.now
	if r == nil || After(now, Second/10) < r.activeUntil {
		return
	}
	if now >= r.activeUntil {
		for _, p := range e.peers {
			if p != nil && p.background && e.lsa.authors[p.identity.NodeID].Relay {
				e.demand(p.identity.NodeID)
			}
		}
	}
	r.activeUntil = After(now, Second)
}
