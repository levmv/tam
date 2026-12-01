package sim

import (
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

func TestTransportChoiceUnderLoad(t *testing.T) {
	s := newSessionWorldN(t, 541, 2, false, udpAndTCP)
	w := s.world
	const step = node.Second / 20
	const packetSize = 768
	const dataSize = wire.MaxLinkMessage - wire.MaxPacket + packetSize
	packets := [2][]byte{
		meshPacket(t, s.fixture.Service, 1, 2, packetSize, false),
		meshPacket(t, s.fixture.Service, 2, 1, packetSize, false),
	}
	var stream [2]bool
	var lastChange [2]node.Time
	var changes, asymmetric int
	shortest := node.Never
	for phase, test := range []struct {
		name    string
		seconds node.Time
		delay   node.Time
		loss    uint16
		rate    uint64
	}{
		{name: "clean UDP", seconds: 3},
		{name: "slower UDP, constrained TCP", seconds: 20, delay: 40 * node.Second / 1000, rate: 20 * 1024},
		{name: "UDP loss, restored TCP", seconds: 30, loss: 45},
		{name: "clean UDP again", seconds: 18},
	} {
		for i, h := range s.hosts {
			delay := max(node.Second/200, test.delay)
			path := Path{MinDelay: delay, MaxDelay: delay}
			if i == 0 {
				path.LossPermille = test.loss
			}
			if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), path); err != nil {
				t.Fatal(err)
			}
			if err := w.SetStreamPath(h, s.hosts[1-i], roster.TCP, StreamPath{Delay: node.Second / 200, BytesPerSecond: test.rate}); err != nil {
				t.Fatal(err)
			}
		}
		var udp, tcp, fullTCP, delivered [2]int
		for end := w.Now() + test.seconds*node.Second; w.Now() < end; {
			for i, h := range s.hosts {
				if err := w.InjectTun(h, packets[i]); err != nil {
					t.Fatal(err)
				}
			}
			runSession(t, s, w.Now()+step)
			var seen [2]bool
			for i, h := range s.hosts {
				for _, p := range s.sent[i] {
					if p.stream && len(p.data) == wire.MaxLinkMessage {
						fullTCP[i]++
					}
					if len(p.data) != dataSize {
						continue
					}
					seen[i] = true
					if p.stream != stream[i] {
						changes++
						if lastChange[i] != 0 {
							shortest = min(shortest, p.at-lastChange[i])
						}
						stream[i], lastChange[i] = p.stream, p.at
					}
					if p.stream {
						tcp[i]++
					} else {
						udp[i]++
					}
				}
				delivered[1-i] += len(w.Tun(h))
				s.sent[i] = s.sent[i][:0]
				w.ClearCaptures(h)
			}
			if seen[0] && seen[1] && stream[0] != stream[1] {
				asymmetric++
			}
		}
		t.Logf("%s: DATA sent by direction UDP=%v TCP=%v, delivered=%v, full-size TCP probes and replies=%v", test.name, udp, tcp, delivered, fullTCP)
		if phase < 2 && (tcp != [2]int{} || min(udp[0], udp[1]) == 0) {
			t.Fatal("expected to keep UDP while it is cheaper under load")
		}
		if phase == 1 && min(fullTCP[0], fullTCP[1]) == 0 {
			t.Fatal("TCP was not tried under bounded load")
		}
		if phase == 2 && min(tcp[0], tcp[1]) == 0 {
			t.Fatal("restored TCP did not win the comparison in both directions")
		}
		if phase == 3 && stream != [2]bool{} {
			t.Fatal("did not return to UDP once loss cleared")
		}
	}
	t.Logf("observed transport changes=%d, shortest gap=%d ms, steps with different transports in the two directions=%d", changes, shortest/(node.Second/1000), asymmetric)
	if shortest < 5*node.Second || asymmetric == 0 {
		t.Fatal("expected independent directions with at least 5s between planned changes")
	}
}
