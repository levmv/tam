package sim

import (
	"fmt"
	"testing"

	"tam/internal/node"
)

var deadlineResult node.Time

// BenchmarkLinkMaintenance isolates timer lookup and event maintenance with
// established idle links. Invalid UDP avoids measuring cryptography or DATA.
// Network setup, policy compilation and action recording are outside the timer.
func BenchmarkLinkMaintenance(b *testing.B) {
	for _, count := range []int{2, 32, 254} {
		b.Run(fmt.Sprintf("nodes_%d", count), func(b *testing.B) {
			s := newSessionWorldN(b, 601, count, false)
			if err := s.world.RunUntil(12 * node.Second); err != nil {
				b.Fatal(err)
			}
			n := s.nodes[0]
			if n.Status().UsableLinks != count-1 {
				b.Fatal("incomplete benchmark setup")
			}
			b.Run("deadline", func(b *testing.B) {
				b.ReportAllocs()
				var next node.Time
				for range b.N {
					next = n.NextDeadline()
				}
				deadlineResult = next
			})
			b.Run("invalid_udp", func(b *testing.B) {
				b.ReportAllocs()
				var out []node.Action
				pool := s.world.hosts[0].pool
				for range b.N {
					packet, ok := pool.Acquire()
					if !ok {
						b.Fatal("packet pool exhausted")
					}
					packet = packet.Window(0, 1)
					packet.Bytes()[0] = 0
					n.Handle(12*node.Second, node.Event{Kind: node.ReceiveUDP, At: 12 * node.Second, Packet: node.Packet{Buffer: packet, Local: addressA, Remote: addressB}}, &out)
					if len(out) != 0 {
						for _, a := range out {
							a.Packet.Buffer.Release()
						}
						b.Fatal("fixed-time event unexpectedly started new work")
					}
				}
			})
		})
	}
}
