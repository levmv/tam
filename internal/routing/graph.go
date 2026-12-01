package routing

import (
	"cmp"
	"errors"
	"slices"

	"tam/internal/wire"
)

const (
	unreachable = ^uint32(0)

	// RelayHopPenaltyMS adds a fixed cost per intermediate relay hop so
	// healthy direct links stay direct over minor transit shortcuts and
	// multi-relay chains yield to shorter relay paths unless an extra hop
	// delivers a clear latency or loss advantage.
	RelayHopPenaltyMS uint32 = 15
)

var ErrTopology = errors.New("routing: invalid topology")

// Vertex supplies the current policy and the neighbors in one accepted LSA.
// Neighbors are ordered by NodeID. Hidden neighbors may appear in the list
// but contribute an edge only when their own vertex is present in the graph.
type Vertex struct {
	ID        uint8
	Relay     bool
	Neighbors []wire.LSANeighbor
}

type edge struct {
	from   uint8
	costMS uint16
}

// Graph owns an immutable snapshot of mutually announced links. Both ends
// must advertise a usable link, with each end supplying its own outgoing cost.
// The caller can reuse the input vertices and neighbor lists after construction.
type Graph struct {
	nodes    []uint8 // Ascending NodeID, for deterministic tie breaking.
	relay    [256]bool
	incoming [256][]edge
}

func NewGraph(vertices []Vertex) (*Graph, error) {
	if len(vertices) > wire.MaxLSANeighbors+1 {
		return nil, ErrTopology
	}
	var byID [256]*Vertex
	for i := range vertices {
		v := &vertices[i]
		if v.ID == 0 || v.ID == 255 || byID[v.ID] != nil {
			return nil, ErrTopology
		}
		var previous uint8
		for _, n := range v.Neighbors {
			if n.NodeID <= previous || n.NodeID == 255 || n.NodeID == v.ID || n.CostMS == 0 {
				return nil, ErrTopology
			}
			previous = n.NodeID
		}
		byID[v.ID] = v
	}

	g := &Graph{nodes: make([]uint8, 0, len(vertices))}
	for id, v := range byID {
		if v == nil {
			continue
		}
		g.nodes = append(g.nodes, uint8(id))
		g.relay[id] = v.Relay
		for _, n := range v.Neighbors {
			peer := byID[n.NodeID]
			if peer == nil || n.CostMS == wire.LSACostUnavailable {
				continue
			}
			i, found := slices.BinarySearchFunc(peer.Neighbors, v.ID, compareNeighbor)
			if found && peer.Neighbors[i].CostMS != wire.LSACostUnavailable {
				g.incoming[n.NodeID] = append(g.incoming[n.NodeID], edge{from: v.ID, costMS: n.CostMS})
			}
		}
	}
	return g, nil
}

func compareNeighbor(n wire.LSANeighbor, id uint8) int { return cmp.Compare(n.NodeID, id) }

// NextHop records the selected neighbor and the local path estimate: the
// cost of that link plus the shortest distance from it to the destination.
// NodeID zero means there is no route.
type NextHop struct {
	NodeID uint8
	CostMS uint32
}

type Table [256]NextHop // Indexed by destination NodeID.

// Calculation builds one table from a fixed graph and set of usable local
// links. The previous table is borrowed and must stay unchanged until Step
// finishes. Each step resolves whole destinations, which are independent.
type Calculation struct {
	Table      Table
	graph      *Graph
	previous   *Table
	localCosts [256]uint16
	neighbors  [wire.MaxLSANeighbors]uint8
	count      int
	next       int
	self       uint8
}

// Routes computes a replacement table for self. usable names the neighbors
// with a currently usable outbound link: obsolete local edges are excluded
// from all distance calculations, including the check for retaining a hop.
// previous supplies the installed hops, whose costs are recomputed from g.
func (g *Graph) Routes(self uint8, usable [256]bool, previous *Table) Table {
	var calc Calculation
	calc.Begin(g, self, &usable, previous)
	calc.Step(len(g.nodes))
	return calc.Table
}

func (c *Calculation) Begin(g *Graph, self uint8, usable *[256]bool, previous *Table) {
	*c = Calculation{graph: g, self: self, previous: previous}
	for _, next := range g.nodes {
		if !usable[next] {
			continue
		}
		for _, e := range g.incoming[next] {
			if e.from == self {
				c.localCosts[next] = e.costMS
				c.neighbors[c.count] = next
				c.count++
				break
			}
		}
	}
}

// Step computes up to limit destinations and returns whether the table is ready.
func (c *Calculation) Step(limit int) bool {
	if c.count == 0 {
		return true
	}
	g := c.graph
	end := min(c.next+limit, len(g.nodes))
	for _, dest := range g.nodes[c.next:end] {
		if dest == c.self {
			continue
		}
		dist, hops := g.distances(dest, c.self, &c.localCosts)
		best := dist[c.self]
		if best == unreachable {
			continue
		}
		bestHops := hops[c.self]
		var chosen NextHop
		for _, next := range c.neighbors[:c.count] {
			if next != dest && !g.relay[next] || dist[next] >= best {
				continue
			}
			var hopPenalty uint32
			nextHops := hops[next]
			if next != dest {
				hopPenalty = RelayHopPenaltyMS
				nextHops++
			}
			if uint32(c.localCosts[next])+dist[next]+hopPenalty == best && nextHops == bestHops {
				chosen = NextHop{NodeID: next, CostMS: best}
				break
			}
		}
		c.Table[dest] = chosen
		if c.previous == nil {
			continue
		}
		old := c.previous[dest].NodeID
		if old == 0 || old == chosen.NodeID || c.localCosts[old] == 0 || (old != dest && !g.relay[old]) || dist[old] >= best {
			continue
		}
		var oldPenalty uint32
		oldHops := hops[old]
		if old != dest {
			oldPenalty = RelayHopPenaltyMS
			oldHops++
		}
		// Never retain a longer-hop path via hysteresis when a strictly fewer-hop
		// path is already optimal under the relay-penalized metric.
		if bestHops < oldHops {
			continue
		}
		oldCost := uint32(c.localCosts[old]) + dist[old] + oldPenalty
		// Never retain a degraded relay that no longer beats a usable direct link.
		if directCost := uint32(c.localCosts[dest]); old != dest && directCost != 0 && oldCost >= directCost {
			continue
		}
		// Replace a still admissible hop only when the gain reaches both
		// thresholds. Path costs and their percentages fit in uint32.
		if oldCost-best < 5 || best*100 > oldCost*85 {
			c.Table[dest] = NextHop{NodeID: old, CostMS: oldCost}
		}
	}
	c.next = end
	return end == len(g.nodes)
}

// Size reports the number of vertices, including isolated ones.
func (g *Graph) Size() int { return len(g.nodes) }

// EdgeCost reports the announced cost of a directed edge, or zero if absent.
func (g *Graph) EdgeCost(from, to uint8) uint16 {
	edges := g.incoming[to]
	if i, ok := slices.BinarySearchFunc(edges, from, func(e edge, id uint8) int { return cmp.Compare(e.from, id) }); ok {
		return edges[i].costMS
	}
	return 0
}

// Toward estimates shortest next hops from this LSA graph alone. It omits
// local liveness and hysteresis, so it is suitable for diagnostics only.
func (g *Graph) Toward(dest uint8) [256]uint8 {
	var hops [256]uint8
	if !slices.Contains(g.nodes, dest) {
		return hops
	}
	dist, count := g.distances(dest, 0, &[256]uint16{})
	for _, next := range g.nodes {
		if dist[next] == unreachable || next != dest && !g.relay[next] {
			continue
		}
		var hopPenalty uint32
		nextHops := count[next]
		if next != dest {
			hopPenalty = RelayHopPenaltyMS
			nextHops++
		}
		for _, e := range g.incoming[next] {
			if hops[e.from] == 0 && dist[e.from] == dist[next]+uint32(e.costMS)+hopPenalty && count[e.from] == nextHops {
				hops[e.from] = next
			}
		}
	}
	return hops
}

// Reverse Dijkstra computes shortest (penalized cost, relay hop count) to dest.
// Every intermediate relay hop adds RelayHopPenaltyMS and one relay hop. An
// ordinary node may be a source or destination, so its distance matters, but it
// cannot expand a path for other sources unless it is the destination itself.
func (g *Graph) distances(dest, self uint8, localCosts *[256]uint16) (dist [256]uint32, hops [256]uint16) {
	for i := range dist {
		dist[i] = unreachable
	}
	var done [256]bool
	dist[dest] = 0
	for {
		var next uint8
		best := unreachable
		var bestHops uint16
		for _, id := range g.nodes {
			if (id == dest || g.relay[id]) && !done[id] &&
				(dist[id] < best || dist[id] == best && best != unreachable && hops[id] < bestHops) {
				next, best, bestHops = id, dist[id], hops[id]
			}
		}
		if next == 0 {
			return dist, hops
		}
		done[next] = true
		var hopPenalty uint32
		nextHops := bestHops
		if next != dest {
			hopPenalty = RelayHopPenaltyMS
			nextHops++
		}
		for _, e := range g.incoming[next] {
			if e.from == self && localCosts[next] == 0 {
				continue
			}
			cand := best + uint32(e.costMS) + hopPenalty
			if cand < dist[e.from] || cand == dist[e.from] && nextHops < hops[e.from] {
				dist[e.from] = cand
				hops[e.from] = nextHops
			}
		}
	}
}
