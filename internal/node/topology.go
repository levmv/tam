package node

import (
	"cmp"
	"slices"

	"tam/internal/roster"
)

// TopologyLink describes one mutual edge in the accepted LSA graph using the
// reporting node's advertised outgoing cost.
type TopologyLink struct {
	Peer   uint8  `json:"node_id"`
	CostMS uint16 `json:"cost_ms"`
}

// TopologyRoute captures the daemon's live routing state for one remote node
// at the exact moment TopologySnapshot is built, keeping PATH, active direct
// transport, and LSA topology consistent within one snapshot.
//
// Admitted is true for peers in the local session table (Status.Peers) and
// false for transit-only relays reachable via the mesh routing table without
// local session admission. Transport is populated only when NextHop == Peer.
type TopologyRoute struct {
	Peer        uint8 `json:"node_id"`
	NextHop     uint8 `json:"next_hop"`
	Transport   uint8 `json:"transport,omitzero"`
	UsableLinks int   `json:"usable_links,omitzero"`
	Admitted    bool  `json:"admitted,omitzero"`
}

// TopologyNode summarizes one node's state in the daemon's accepted LSA table.
// HasLSA is false only for a synthetic Self entry when Self has no confirmed
// links and has not published an LSA. Revision always matches the signed LSA
// record (zero when HasLSA is false); the daemon's current accepted roster
// revision is reported separately in TopologySnapshot.Revision.
//
// Links includes only reciprocal edges from the active routing graph; edges
// incident to Self additionally require a currently usable local link so
// pre-disconnect cached LSAs are not reported as live.
type TopologyNode struct {
	NodeID   uint8
	Relay    bool
	HasLSA   bool
	Revision roster.Revision
	Links    []TopologyLink
}

// TopologySnapshot captures the daemon's accepted LSA graph at one roster
// revision, atomic route choices for reachable peers and transit relays, and
// optional local transport candidate observations when a target peer is
// requested.
//
// Multi-hop relay chains are intentionally not computed here so control queries
// stay O(V+E) inside the single-owner packet loop; callers that need estimated
// relay chains can build a routing.Graph from Nodes outside the engine loop.
type TopologySnapshot struct {
	Self       uint8
	Revision   roster.Revision
	Nodes      []TopologyNode
	Routes     []TopologyRoute
	Candidates []CandidateStatus
}

func (n *Node) controlTopology(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID}
	e := n.sessions
	if n.status.Phase != BootReady || !n.dataReady() || e == nil || e.lsa == nil || e.policy == nil {
		a.Err = ErrPolicy
		return a
	}
	rev := n.acceptedRevision()
	if rev.Version == 0 || e.policy.Revision != rev {
		a.Err = ErrBusy
		return a
	}
	snap := &TopologySnapshot{Self: e.self, Revision: rev}
	if c.Name != "" {
		if id := e.knownID(c.Name); id != 0 && id != e.self {
			if p := e.peers[id]; p != nil {
				snap.Candidates = e.candidateStatuses(p)
			}
		}
	}

	var localUsable [256]bool
	for id := 1; id < 255; id++ {
		if uint8(id) == e.self {
			continue
		}
		p := e.peers[id]
		var link *linkState
		var usable int
		admitted := p != nil
		if admitted {
			for _, l := range p.links {
				if l != nil && e.usable(l) {
					usable++
				}
			}
			if usable > 0 {
				localUsable[id] = true
			}
			link = e.routeLink(p)
		} else {
			// A transit-only relay can have a live mesh route even when this
			// node has no direct session admission to it.
			link = e.meshLink(uint8(id))
		}
		if link == nil {
			continue
		}
		route := TopologyRoute{
			Peer:        uint8(id),
			NextHop:     link.peer.identity.NodeID,
			UsableLinks: usable,
			Admitted:    admitted,
		}
		if route.NextHop == uint8(id) {
			route.Transport = link.transport()
		}
		snap.Routes = append(snap.Routes, route)
	}

	g := e.lsa.snapshot()
	var listed [256]bool
	for active := e.lsa.live; active != (lsaSet{}); {
		id := active.first()
		active.remove(id)
		listed[id] = true
		rec := e.lsa.slots[id].record
		entry := TopologyNode{NodeID: id, Relay: e.lsa.authors[id].Relay, HasLSA: true, Revision: rec.revision()}
		for _, nb := range rec.Neighbors {
			cost := g.EdgeCost(id, nb.NodeID)
			if cost == 0 {
				continue
			}
			// Keep symmetry when filtering stale cached edges touching Self.
			if id == e.self && !localUsable[nb.NodeID] || nb.NodeID == e.self && !localUsable[id] {
				continue
			}
			entry.Links = append(entry.Links, TopologyLink{Peer: nb.NodeID, CostMS: cost})
		}
		snap.Nodes = append(snap.Nodes, entry)
	}
	if !listed[e.self] {
		// When Self has no confirmed links, lsaExchange skips publishing Self's
		// own LSA; expose Self with HasLSA=false, empty Revision, and no links.
		snap.Nodes = append(snap.Nodes, TopologyNode{
			NodeID: e.self,
			Relay:  e.lsa.authors[e.self].Relay,
			HasLSA: false,
		})
		slices.SortFunc(snap.Nodes, func(a, b TopologyNode) int { return cmp.Compare(a.NodeID, b.NodeID) })
	}
	a.Target = snap
	return a
}
