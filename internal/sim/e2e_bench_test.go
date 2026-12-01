package sim

import (
	"fmt"
	"testing"

	"tam/internal/node"
)

func dataBothDirections(t testing.TB, s sessionWorld, packets [2][]byte) {
	t.Helper()
	for i := range 2 {
		if err := s.world.InjectTun(s.hosts[i], packets[i]); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, s.world.Now()+10)
	for i := range 2 {
		if len(s.world.Tun(s.hosts[i])) != 1 {
			t.Fatal("missing DATA delivery")
		}
		s.world.ClearCaptures(s.hosts[i])
	}
	// Trace storage is bounded; resetting the cursor avoids measuring logging
	// growth while retaining network scheduling, both ciphers and TUN writes.
	s.world.trace = s.world.trace[:0]
}

func dataBenchmarkWorld(t testing.TB, size int, ipv6 bool) (sessionWorld, [2][]byte) {
	t.Helper()
	s := newSessionWorld(t, 290, false)
	runSession(t, s, node.Second/10)
	if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, node.Second/5)
	for i := range 2 {
		s.world.hosts[i].engine.(*recordingNode).packets = nil
		s.world.ClearCaptures(s.hosts[i])
	}
	packets := [2][]byte{meshPacket(t, s.policies[0].Service, 1, 2, size, ipv6), meshPacket(t, s.policies[1].Service, 2, 1, size, ipv6)}
	dataBothDirections(t, s, packets)
	return s, packets
}

func TestE2EDataSteadyStateAllocations(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, size := range []int{64, 1280} {
			t.Run(fmt.Sprintf("ipv6=%v/%d", ipv6, size), func(t *testing.T) {
				s, packets := dataBenchmarkWorld(t, size, ipv6)
				allocs := testing.AllocsPerRun(100, func() { dataBothDirections(t, s, packets) })
				if allocs != 0 {
					t.Fatalf("two DATA deliveries allocated %g times", allocs)
				}
			})
		}
	}
}

// One operation includes TUN ingress on both nodes, two link+E2E encryptions,
// virtual UDP dispatch/delivery, two decryptions per receiver and both TUN writes.
func BenchmarkDataBothDirections(b *testing.B) {
	for _, size := range []int{64, 1280} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			s, packets := dataBenchmarkWorld(b, size, false)
			b.SetBytes(int64(2 * size))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				dataBothDirections(b, s, packets)
			}
		})
	}
}
