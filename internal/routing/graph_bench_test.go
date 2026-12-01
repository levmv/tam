package routing

import (
	"fmt"
	"testing"

	"tam/internal/wire"
)

func BenchmarkRouteTable(b *testing.B) {
	for _, count := range []int{4, 64, 254} {
		for _, dense := range []bool{false, true} {
			b.Run(fmt.Sprintf("nodes=%d/dense=%t", count, dense), func(b *testing.B) {
				vertices := make([]Vertex, count)
				for from := 1; from <= count; from++ {
					v := &vertices[from-1]
					v.ID = uint8(from)
					v.Relay = dense || from == 1 || from%4 == 0
					for to := 1; to <= count; to++ {
						if from != to && (dense || from == 1 || to == 1 || from/4 == to/4) {
							v.Neighbors = append(v.Neighbors, wire.LSANeighbor{
								NodeID: uint8(to), CostMS: uint16(1 + (17*from+53*to)%103),
							})
						}
					}
				}
				g, err := NewGraph(vertices)
				if err != nil {
					b.Fatal(err)
				}
				usable := allUsable()
				previous := g.Routes(1, usable, nil)
				b.ReportAllocs()
				for b.Loop() {
					g.Routes(1, usable, &previous)
				}
			})
		}
	}
}
