package sim

import (
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/wire"
)

func TestIdleLinksReuseProbeExchange(t *testing.T) {
	s := newSessionWorld(t, 601, false)
	runSession(t, s, node.Second)
	for i := range s.sent {
		s.sent[i] = nil
	}
	runSession(t, s, 119*node.Second)
	packets := 0
	var firstGap node.Time
	var varied bool
	for i := range s.sent {
		last := node.Second
		for _, packet := range s.sent[i] {
			if len(packet.data) == wire.MaxLinkMessage {
				t.Fatal("idle link repeated its full MTU check")
			}
			gap := packet.at - last
			if gap > 25*node.Second+node.Second/100 {
				t.Fatal("outbound idle gap exceeded its bound", gap)
			}
			if last != node.Second {
				quantized := gap / (node.Second / 100)
				if firstGap == 0 {
					firstGap = quantized
				} else if firstGap != quantized {
					varied = true
				}
			}
			last = packet.at
			packets++
		}
		if s.world.Now()-last > 25*node.Second+node.Second/100 {
			t.Fatal("idle maintenance stopped")
		}
	}
	if packets < 8 || packets > 12 || !varied {
		t.Fatal("idle probes did not share exchanges with bounded jitter", packets, varied)
	}
}

func TestIncomingEchoAfterLongNATIdle(t *testing.T) {
	s := newSessionWorld(t, 602, false)
	public := netip.MustParseAddrPort("203.0.113.70:40000")
	if err := s.world.SetNAT(s.hosts[0], sessionAddress(0), public); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetNATIdleTimeout(s.hosts[0], sessionAddress(0), 30*node.Second); err != nil {
		t.Fatal(err)
	}
	path := Path{MinDelay: node.Second / 20, MaxDelay: node.Second / 20}
	if err := s.world.SetPath(public, sessionAddress(1), path); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetPath(sessionAddress(1), public, path); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 360*node.Second)
	lastOutbound := node.Time(0)
	for _, packet := range s.sent[0] {
		if packet.at-lastOutbound > 25*node.Second+node.Second/10 {
			t.Fatal("NAT maintenance left an outbound gap across rekey", packet.at-lastOutbound)
		}
		lastOutbound = packet.at
	}
	if s.world.Now()-lastOutbound > 25*node.Second+node.Second/10 {
		t.Fatal("NAT maintenance stopped before the incoming request")
	}
	for i := range s.sent {
		if !s.link(i).Confirmed || s.nodes[i].E2E(uint8(2-i)).Confirmed {
			t.Fatal("idle maintenance lost link keys or created E2E state")
		}
		for _, packet := range s.sent[i] {
			if packet.at > node.Second && len(packet.data) == wire.MaxLinkMessage {
				t.Fatal("rekey restarted full MTU probing on the idle path")
			}
		}
	}
	for _, event := range s.world.Trace() {
		if event.Kind == TraceDrop && event.Code == DropNATExpired {
			t.Fatal("idle maintenance let the NAT mapping expire")
		}
	}
	start := s.world.Now()
	if err := s.world.Control(s.hosts[1], node.Control{Kind: node.ControlPing, ID: 1, Peer: 1}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, start+node.Second)
	responses := s.world.Responses(s.hosts[1])
	if len(responses) != 1 || responses[0].Err != nil {
		t.Fatal("incoming echo failed after idle", responses, s.nodes[0].Status(), s.nodes[1].Status())
	}
	if !s.link(0).Usable || !s.link(1).Usable {
		t.Fatal("first demand did not refresh full MTU in both directions")
	}
}

func TestNATIdleTimeoutRequiresActualOutboundWrite(t *testing.T) {
	w := testWorld(t, 603, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	received := func() int {
		count := 0
		for _, event := range w.Engine(a).(*probe).events {
			if event.kind == node.ReceiveUDP {
				count++
			}
		}
		return count
	}
	public := netip.MustParseAddrPort("203.0.113.71:40000")
	if err := w.SetNAT(a, addressA, public); err != nil {
		t.Fatal(err)
	}
	if err := w.SetNATIdleTimeout(a, addressA, 10); err != nil {
		t.Fatal(err)
	}
	emit(t, w, b, public, 1, false)
	run(t, w, 9)
	if received() != 1 {
		t.Fatal("fresh NAT mapping was not reachable")
	}
	if err := w.PlanSend(a, SendPlan{Delay: 5}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 2, false)
	emit(t, w, b, public, 3, false)
	run(t, w, 13)
	if received() != 1 {
		t.Fatal("inbound traffic or a queued send refreshed the mapping")
	}
	run(t, w, 15)
	emit(t, w, b, public, 4, false)
	run(t, w, 16)
	if received() != 2 {
		t.Fatal("actual outbound write did not reopen the mapping")
	}
}

func TestIdleAndActiveFailuresHaveSeparateDeadlines(t *testing.T) {
	for _, name := range []string{"idle", "active"} {
		t.Run(name, func(t *testing.T) {
			active := name == "active"
			s := newSessionWorld(t, 604, false)
			start, before, after := node.Second, 74*node.Second, 76*node.Second
			if active {
				start, before, after = 10*node.Second, 10*node.Second+node.Second*59/100, 10*node.Second+node.Second*7/10
			}
			runSession(t, s, start)
			if err := s.world.SetPath(sessionAddress(0), sessionAddress(1), Path{LossPermille: 1000}); err != nil {
				t.Fatal(err)
			}
			if err := s.world.SetPath(sessionAddress(1), sessionAddress(0), Path{LossPermille: 1000}); err != nil {
				t.Fatal(err)
			}
			if active {
				packet := meshPacket(t, s.policies[0].Service, 1, 2, 64, false)
				if err := s.world.InjectTun(s.hosts[0], packet); err != nil {
					t.Fatal(err)
				}
			}
			recovery := func() bool {
				for _, packet := range s.sent[0] {
					if packet.at < start {
						continue
					}
					message, err := wire.DecodeLink(packet.data)
					if err != nil {
						t.Fatal(err)
					}
					if message.Kind == wire.KindInit {
						return true
					}
				}
				return false
			}
			runSession(t, s, before)
			if recovery() {
				t.Fatal("failure was declared before its liveness deadline")
			}
			runSession(t, s, after)
			if !recovery() {
				t.Fatal("failure did not start recovery within its liveness bound")
			}
		})
	}
}

func TestFirstDataAfterIdleCompletesMTURecheck(t *testing.T) {
	s := newSessionWorld(t, 605, false)
	runSession(t, s, node.Second/10)
	if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 131*node.Second)
	if !s.nodes[0].E2E(2).Confirmed {
		t.Fatal("setup lost E2E state")
	}
	if !s.link(0).Usable || !s.link(1).Usable {
		t.Fatal("idle path lost its MTU proof", s.link(0), s.link(1))
	}
	path := Path{MaxDatagram: wire.MaxLinkMessage - 1, MinDelay: node.Second / 20, MaxDelay: node.Second / 20}
	if err := s.world.SetPath(sessionAddress(0), sessionAddress(1), path); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetPath(sessionAddress(1), sessionAddress(0), path); err != nil {
		t.Fatal(err)
	}
	packet := meshPacket(t, s.policies[0].Service, 1, 2, 1280, false)
	if err := s.world.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 135*node.Second)
	status := s.nodes[0].Status()
	if len(s.world.Tun(s.hosts[1])) != 0 || status.Counters.DataSent != 1 || s.link(0).Usable {
		t.Fatal("one DATA write did not trigger a complete MTU recheck", status, s.link(0))
	}
	path.MaxDatagram = 0
	if err := s.world.SetPath(sessionAddress(0), sessionAddress(1), path); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetPath(sessionAddress(1), sessionAddress(0), path); err != nil {
		t.Fatal(err)
	}
	if err := s.world.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 138*node.Second)
	if len(s.world.Tun(s.hosts[1])) != 1 {
		t.Fatal("restored full MTU did not admit the new DATA packet", s.nodes[0].Status(), s.nodes[0].E2E(2), s.link(0), s.nodes[1].Status(), s.nodes[1].E2E(1), s.link(1))
	}
}
