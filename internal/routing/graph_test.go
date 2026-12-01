package routing

import (
	"slices"
	"testing"

	"tam/internal/wire"
)

type announcement struct {
	from, to uint8
	cost     uint16
}

func topology(count int, relays []uint8, links ...announcement) []Vertex {
	vertices := make([]Vertex, count)
	for i := range vertices {
		id := uint8(i + 1)
		vertices[i] = Vertex{ID: id, Relay: slices.Contains(relays, id)}
		for _, link := range links {
			if link.from == id {
				vertices[i].Neighbors = append(vertices[i].Neighbors, wire.LSANeighbor{NodeID: link.to, CostMS: link.cost})
			}
		}
		slices.SortFunc(vertices[i].Neighbors, func(a, b wire.LSANeighbor) int { return int(a.NodeID) - int(b.NodeID) })
	}
	return vertices
}

func testGraph(t *testing.T, vertices []Vertex) *Graph {
	t.Helper()
	g, err := NewGraph(vertices)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func allUsable() [256]bool {
	var usable [256]bool
	for id := 1; id < 255; id++ {
		usable[id] = true
	}
	return usable
}

func TestRoutesUseDirectedMutualLinks(t *testing.T) {
	g := testGraph(t, topology(7, []uint8{2, 3},
		announcement{1, 2, 10}, announcement{2, 1, 50}, announcement{2, 4, 10}, announcement{4, 2, 45},
		announcement{1, 3, 15}, announcement{3, 1, 3}, announcement{3, 4, 12}, announcement{4, 3, 1},
		announcement{1, 4, 1},
		announcement{1, 5, 1}, announcement{5, 1, 1}, announcement{5, 4, 1}, announcement{4, 5, 1},
		announcement{1, 6, 1}, announcement{6, 1, wire.LSACostUnavailable},
		announcement{7, 1, 1},
	))
	usable := allUsable()
	forward := g.Routes(1, usable, nil)
	if forward[4] != (NextHop{2, 20 + RelayHopPenaltyMS}) || forward[5] != (NextHop{5, 1}) || forward[1] != (NextHop{}) || forward[6] != (NextHop{}) || forward[7] != (NextHop{}) {
		t.Fatalf("wrong routes from 1: %v", forward[1:8])
	}
	if reverse := g.Routes(4, usable, nil); reverse[1] != (NextHop{3, 4 + RelayHopPenaltyMS}) {
		t.Fatalf("wrong reverse path: %v", reverse[1])
	}
	usable[2] = false
	if restored := g.Routes(1, usable, &forward); restored[4] != (NextHop{3, 27 + RelayHopPenaltyMS}) {
		t.Fatalf("kept failed next hop: %v", restored[4])
	}
	usable[3] = false
	if blocked := g.Routes(1, usable, &forward); blocked[4] != (NextHop{}) {
		t.Fatalf("routed through a non-relay: %v", blocked[4])
	}
	if got := g.Routes(1, [256]bool{}, &forward); got != (Table{}) {
		t.Fatal("kept a route without any usable local links")
	}
}

func TestRoutesBreakTiesByNodeID(t *testing.T) {
	vertices := topology(4, []uint8{2, 3},
		announcement{1, 2, 4}, announcement{2, 1, 3}, announcement{2, 4, 7}, announcement{4, 2, 7},
		announcement{1, 3, 8}, announcement{3, 1, 3}, announcement{3, 4, 3}, announcement{4, 3, 7},
	)
	slices.Reverse(vertices)
	g := testGraph(t, vertices)
	if got := g.Routes(1, allUsable(), nil)[4]; got != (NextHop{2, 11 + RelayHopPenaltyMS}) {
		t.Fatalf("wrong tie break: %v", got)
	}
}

func TestHysteresisUsesCurrentDistances(t *testing.T) {
	// Switching between two equal-hop relays retains the active hop unless the
	// challenger improves penalized cost by both hysteresis thresholds (5 ms and 15%).
	for _, tc := range []struct {
		name                string
		oldFirst, oldSecond uint16
		newFirst, newSecond uint16
		want                NextHop
	}{
		{"retain when both gains are small", 10, 42, 10, 39, NextHop{2, 52 + RelayHopPenaltyMS}},
		{"retain below absolute threshold", 6, 8, 5, 5, NextHop{2, 14 + RelayHopPenaltyMS}},
		{"retain below relative threshold", 8, 26, 9, 20, NextHop{2, 34 + RelayHopPenaltyMS}},
		{"switch at absolute and relative threshold", 10, 15, 10, 9, NextHop{3, 19 + RelayHopPenaltyMS}},
		{"switch at relative threshold", 30, 55, 30, 40, NextHop{3, 70 + RelayHopPenaltyMS}},
		{"replace a hop that no longer decreases distance", 2, 50, 1, 30, NextHop{3, 31 + RelayHopPenaltyMS}},
	} {
		t.Run("relay-to-relay/"+tc.name, func(t *testing.T) {
			g := testGraph(t, topology(4, []uint8{1, 2, 3},
				announcement{1, 2, tc.oldFirst}, announcement{2, 1, 2}, announcement{2, 4, tc.oldSecond}, announcement{4, 2, 3},
				announcement{1, 3, tc.newFirst}, announcement{3, 1, 2}, announcement{3, 4, tc.newSecond}, announcement{4, 3, 3},
			))
			previous := Table{4: {NodeID: 2, CostMS: 1}}
			if got := g.Routes(1, allUsable(), &previous)[4]; got != tc.want {
				t.Fatalf("route = %v, want %v", got, tc.want)
			}
		})
	}

	// Each intermediate relay adds RelayHopPenaltyMS (15 ms). Direct links
	// win ties and modest shortcuts, return immediately from a relay once
	// direct <= relay + penalty, and keep a 5 ms / 15% deadband before leaving
	// an active direct link.
	for _, tc := range []struct {
		name                      string
		previous                  uint8
		first, second, directCost uint16
		want                      NextHop
	}{
		{"prefer direct over 10 ms raw relay shortcut", 0, 15, 11, 36, NextHop{3, 36}},
		{"return from relay when direct beats penalized relay", 2, 15, 11, 36, NextHop{3, 36}},
		{"return from relay on exact penalized tie", 2, 15, 11, 41, NextHop{3, 41}},
		{"stay on relay when direct still loses to penalized relay", 2, 15, 11, 45, NextHop{2, 41}},
		{"keep direct inside deadband below 15 percent", 3, 15, 11, 48, NextHop{3, 48}},
		{"leave direct when penalized relay beats both 5 ms and 15 percent", 3, 15, 11, 49, NextHop{2, 41}},
		{"prefer relay without previous when penalized relay beats direct", 0, 15, 11, 42, NextHop{2, 41}},
	} {
		t.Run("direct/"+tc.name, func(t *testing.T) {
			g := testGraph(t, topology(3, []uint8{1, 2},
				announcement{1, 2, tc.first}, announcement{2, 1, 2}, announcement{2, 3, tc.second}, announcement{3, 2, 3},
				announcement{1, 3, tc.directCost}, announcement{3, 1, 3},
			))
			var previous *Table
			if tc.previous != 0 {
				previous = &Table{3: {NodeID: tc.previous, CostMS: 1}}
			}
			if got := g.Routes(1, allUsable(), previous)[3]; got != tc.want {
				t.Fatalf("route = %v, want %v", got, tc.want)
			}
		})
	}

	// Collapse a 2-relay chain immediately to a cheaper 1-relay path instead of
	// trapping the extra relay hop behind 15% hysteresis.
	t.Run("relay-to-relay/collapse 2-relay chain to 1-relay", func(t *testing.T) {
		g := testGraph(t, topology(4, []uint8{2, 3},
			announcement{1, 2, 22}, announcement{2, 1, 22},
			announcement{2, 3, 12}, announcement{3, 2, 12},
			announcement{1, 3, 33}, announcement{3, 1, 33},
			announcement{3, 4, 176}, announcement{4, 3, 176},
		))
		previous := Table{4: {NodeID: 2, CostMS: 1}}
		want := NextHop{3, 33 + 176 + RelayHopPenaltyMS}
		if got := g.Routes(1, allUsable(), &previous)[4]; got != want {
			t.Fatalf("route = %v, want %v", got, want)
		}
		if toward := g.Toward(4); toward[1] != 3 || toward[2] != 3 || toward[3] != 4 {
			t.Fatalf("toward = %v, want 1->3, 2->3, 3->4", toward[1:4])
		}
	})

	// Never retain a degraded relay whose penalized cost no longer beats a
	// usable direct link, even when another relay is the fastest overall path.
	t.Run("direct/drop degraded relay when direct beats it", func(t *testing.T) {
		g := testGraph(t, topology(4, []uint8{1, 2, 3},
			announcement{1, 2, 40}, announcement{2, 1, 2}, announcement{2, 4, 45}, announcement{4, 2, 3},
			announcement{1, 3, 40}, announcement{3, 1, 2}, announcement{3, 4, 33}, announcement{4, 3, 3},
			announcement{1, 4, 95}, announcement{4, 1, 3},
		))
		previous := Table{4: {NodeID: 2, CostMS: 1}}
		want := NextHop{3, 73 + RelayHopPenaltyMS}
		if got := g.Routes(1, allUsable(), &previous)[4]; got != want {
			t.Fatalf("route = %v, want %v", got, want)
		}
	})
}

type oraclePath struct {
	cost uint32
	hops uint16
}

// The oracle computes all-pairs shortest (penalized cost, relay hops) by
// admitting relay vertices one at a time as intermediates. It is independent
// of the production traversal.
func oracle(vertices []Vertex, self uint8, usable [256]bool) [256][256]oraclePath {
	var advertised [256][256]uint16
	for _, v := range vertices {
		for _, n := range v.Neighbors {
			if n.CostMS != wire.LSACostUnavailable {
				advertised[v.ID][n.NodeID] = n.CostMS
			}
		}
	}
	var distances [256][256]oraclePath
	for _, from := range vertices {
		for _, to := range vertices {
			path := oraclePath{cost: unreachable}
			if from.ID == to.ID {
				path = oraclePath{}
			} else if a, b := advertised[from.ID][to.ID], advertised[to.ID][from.ID]; a != 0 && b != 0 && (from.ID != self || usable[to.ID]) {
				path = oraclePath{cost: uint32(a)}
			}
			distances[from.ID][to.ID] = path
		}
	}
	for _, via := range vertices {
		if !via.Relay {
			continue
		}
		for _, from := range vertices {
			if from.ID == via.ID {
				continue
			}
			for _, to := range vertices {
				if to.ID == via.ID {
					continue
				}
				a, b := distances[from.ID][via.ID], distances[via.ID][to.ID]
				if a.cost != unreachable && b.cost != unreachable {
					cand := oraclePath{cost: a.cost + b.cost + RelayHopPenaltyMS, hops: a.hops + b.hops + 1}
					cur := distances[from.ID][to.ID]
					if cand.cost < cur.cost || cand.cost == cur.cost && cand.hops < cur.hops {
						distances[from.ID][to.ID] = cand
					}
				}
			}
		}
	}
	return distances
}

func TestFullAndPartialGraphAgainstOracle(t *testing.T) {
	const nodes = 8
	for shape := range 12 {
		var links []announcement
		for from := 1; from <= nodes; from++ {
			for to := 1; to <= nodes; to++ {
				if from != to && (from*17+to*43+shape)%13 > 1 {
					links = append(links, announcement{uint8(from), uint8(to), uint16(1 + (from*23+to*67+shape*13)%47)})
				}
			}
		}
		vertices := topology(nodes, []uint8{2, 3, 6}, links...)
		// Keep all relays and a subset of ordinary vertices. Announcements
		// still mention some of the vertices removed from the local view.
		visible := slices.DeleteFunc(slices.Clone(vertices), func(v Vertex) bool { return v.ID == 5 || v.ID == 8 })
		full, partial := testGraph(t, vertices), testGraph(t, visible)
		for _, source := range visible {
			usable := allUsable()
			usable[1+shape%nodes] = false
			want := oracle(vertices, source.ID, usable)
			a, b := full.Routes(source.ID, usable, nil), partial.Routes(source.ID, usable, nil)
			for _, dest := range visible {
				best := want[source.ID][dest.ID]
				route := a[dest.ID]
				if route != b[dest.ID] {
					t.Fatalf("shape %d %d->%d: full %v, partial %v", shape, source.ID, dest.ID, route, b[dest.ID])
				}
				if source.ID == dest.ID || best.cost == unreachable {
					if route != (NextHop{}) {
						t.Fatalf("unexpected route %d->%d: %v", source.ID, dest.ID, route)
					}
					continue
				}
				var first uint8
				for _, n := range source.Neighbors {
					candidate := vertices[n.NodeID-1]
					if !usable[n.NodeID] || (!candidate.Relay && candidate.ID != dest.ID) {
						continue
					}
					reciprocal := slices.ContainsFunc(candidate.Neighbors, func(link wire.LSANeighbor) bool {
						return link.NodeID == source.ID && link.CostMS != wire.LSACostUnavailable
					})
					if !reciprocal || n.CostMS == wire.LSACostUnavailable {
						continue
					}
					remaining := want[candidate.ID][dest.ID]
					var hopPenalty uint32
					candHops := remaining.hops
					if candidate.ID != dest.ID {
						hopPenalty = RelayHopPenaltyMS
						candHops++
					}
					if remaining.cost < best.cost && uint32(n.CostMS)+remaining.cost+hopPenalty == best.cost && candHops == best.hops {
						first = candidate.ID
						break
					}
				}
				expected := NextHop{first, best.cost}
				if first == 0 || route != expected {
					t.Fatalf("shape %d %d->%d: route %v, oracle %v", shape, source.ID, dest.ID, route, expected)
				}
			}
		}
	}
}

func TestRouteCostAcrossMaximumTopology(t *testing.T) {
	const nodes = 254
	var links []announcement
	var relays []uint8
	for id := 1; id < nodes; id++ {
		links = append(links, announcement{uint8(id), uint8(id + 1), 65534}, announcement{uint8(id + 1), uint8(id), 1})
		if id > 1 {
			relays = append(relays, uint8(id))
		}
	}
	g := testGraph(t, topology(nodes, relays, links...))
	want := NextHop{2, 253*65534 + 252*RelayHopPenaltyMS}
	if got := g.Routes(1, allUsable(), nil)[nodes]; got != want {
		t.Fatalf("maximum path cost: %v, want %v", got, want)
	}
}

func TestGraphOwnsSnapshotAndRejectsInvalidVertices(t *testing.T) {
	vertices := topology(2, nil, announcement{1, 2, 9}, announcement{2, 1, 8})
	g := testGraph(t, vertices)
	vertices[0].Neighbors[0].CostMS = 0
	if got := g.Routes(1, allUsable(), nil)[2]; got != (NextHop{2, 9}) {
		t.Fatalf("snapshot depends on input: %v", got)
	}
	for _, invalid := range [][]Vertex{
		{{ID: 0}}, {{ID: 255}}, {{ID: 1}, {ID: 1}}, vertices,
		{{ID: 1, Neighbors: []wire.LSANeighbor{{NodeID: 2, CostMS: 1}, {NodeID: 2, CostMS: 2}}}},
	} {
		if _, err := NewGraph(invalid); err != ErrTopology {
			t.Fatalf("invalid graph returned %v", err)
		}
	}
}
