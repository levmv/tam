package sim

import (
	"bytes"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func meshPacket(t testing.TB, service roster.Service, src, dst uint8, size int, ipv6 bool) []byte {
	t.Helper()
	a, err := service.Address(src, ipv6, false)
	if err != nil {
		t.Fatal(err)
	}
	b, err := service.Address(dst, ipv6, false)
	if err != nil {
		t.Fatal(err)
	}
	return testnet.UDPPacket(a, b, size)
}

func runSession(t testing.TB, s sessionWorld, until node.Time) {
	t.Helper()
	if err := s.world.RunUntil(until); err != nil {
		t.Fatal(err)
	}
}

func TestE2EDataBothDirections(t *testing.T) {
	for _, both := range []bool{false, true} {
		for _, ipv6 := range []bool{false, true} {
			s := newSessionWorld(t, 201, both)
			runSession(t, s, node.Second/10)
			packets := [2][]byte{}
			for i := range 2 {
				packets[i] = meshPacket(t, s.policies[i].Service, uint8(i+1), uint8(2-i), 1280, ipv6)
				if err := s.world.InjectTun(s.hosts[i], packets[i]); err != nil {
					t.Fatal(err)
				}
			}
			runSession(t, s, node.Second)
			for i := range 2 {
				captures := s.world.Tun(s.hosts[i])
				if len(captures) != 1 || !bytes.Equal(captures[0].Data[:captures[0].Size], packets[1-i]) {
					t.Fatalf("host %d captures=%d e2e=%+v status=%+v", i, len(captures), s.nodes[i].E2E(uint8(2-i)), s.nodes[i].Status())
				}
			}
		}
	}
}

func TestE2EEchoSizes(t *testing.T) {
	s := newSessionWorld(t, 202, false)
	runSession(t, s, node.Second/10)
	for i, size := range []uint16{64, 1280} {
		start := s.world.Now()
		if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: uint64(i + 1), Peer: 2, Size: size}); err != nil {
			t.Fatal(err)
		}
		runSession(t, s, start+2*node.Second)
		replies := s.world.Responses(s.hosts[0])
		if len(replies) != i+1 || replies[i].Err != nil || replies[i].Echo.Size != size || replies[i].Echo.FirstHop != 2 || replies[i].Echo.ReturnFirstHop != 1 {
			t.Fatalf("replies=%+v status=%+v e2e=%+v", replies, s.nodes[0].Status(), s.nodes[0].E2E(2))
		}
	}
}

func TestE2EOneWayAndIdle(t *testing.T) {
	for _, sender := range []int{0, 1} {
		s := newSessionWorld(t, uint64(210+sender), false)
		runSession(t, s, node.Second/10)
		raw := meshPacket(t, s.policies[0].Service, uint8(sender+1), uint8(2-sender), 64, false)
		for tick := 1; tick <= 400; tick++ {
			if err := s.world.InjectTun(s.hosts[sender], raw); err != nil {
				t.Fatal(err)
			}
			runSession(t, s, node.Time(tick)*node.Second/10+node.Second/10)
			s.world.ClearCaptures(s.hosts[1-sender])
		}
		for i := range 2 {
			st := s.nodes[i].E2E(uint8(2 - i))
			if !st.CanSend || st.Pending || s.nodes[i].Status().Counters.Timeout != 0 {
				t.Fatalf("sender=%d host=%d e2e=%+v status=%+v", sender, i, st, s.nodes[i].Status())
			}
		}
		runSession(t, s, 221*node.Second)
		for i := range 2 {
			if st := s.nodes[i].E2E(uint8(2 - i)); st.Confirmed || st.Pending {
				t.Fatalf("idle session survived: %+v", st)
			}
		}
	}
}

func TestE2ERekeyUnderTraffic(t *testing.T) {
	for _, sender := range []int{0, 1} {
		s := newSessionWorld(t, uint64(220+sender), false)
		runSession(t, s, node.Second/10)
		raw := meshPacket(t, s.policies[0].Service, uint8(sender+1), uint8(2-sender), 64, false)
		var first uint32
		received := 0
		for tick := 1; tick <= 1400; tick++ {
			if err := s.world.InjectTun(s.hosts[sender], raw); err != nil {
				t.Fatal(err)
			}
			runSession(t, s, node.Time(tick)*node.Second/10+node.Second/10)
			received += len(s.world.Tun(s.hosts[1-sender]))
			s.world.ClearCaptures(s.hosts[1-sender])
			if tick == 10 {
				first = s.nodes[0].E2E(2).Index
			}
		}
		if got := s.nodes[0].E2E(2); !got.CanSend || got.Index == first || got.Pending {
			t.Fatal("rekey did not finish", got)
		}
		if received != 1400 {
			t.Fatal("traffic lost during rekey", len(s.world.Tun(s.hosts[1-sender])))
		}
	}
}

func TestE2ELateSendCompletions(t *testing.T) {
	s := newSessionWorld(t, 230, false)
	runSession(t, s, node.Second/10)
	for _, h := range s.hosts {
		plans := make([]SendPlan, 20)
		for i := range plans {
			plans[i].CompletionDelay = 2 * node.Second
		}
		if err := s.world.PlanSend(h, plans...); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, node.Second)
	if !s.nodes[0].E2E(2).Confirmed || len(s.world.Responses(s.hosts[0])) != 1 {
		t.Fatal("early reply did not finish")
	}
	index := s.nodes[0].E2E(2).Index
	runSession(t, s, 15*node.Second)
	if st := s.nodes[0].E2E(2); st.Index != index || st.Pending {
		t.Fatal("late completion rearmed a completed stage", st)
	}
}

func TestE2ERecoversFromNATChangeDuringLinkRekey(t *testing.T) {
	for _, moved := range []int{0, 1} {
		t.Run(fmt.Sprintf("host%d", moved), func(t *testing.T) {
			s := newSessionWorld(t, 270, false)
			runSession(t, s, 119*node.Second)
			var packets [2][]byte
			for i := range 2 {
				packets[i] = meshPacket(t, s.policies[i].Service, uint8(i+1), uint8(2-i), 1280, false)
				if err := s.world.InjectTun(s.hosts[i], packets[i]); err != nil {
					t.Fatal(err)
				}
			}
			runSession(t, s, s.world.Now()+node.Second/10)
			for i := range 2 {
				if len(s.world.Tun(s.hosts[i])) != 1 {
					t.Fatal("setup did not establish bidirectional E2E traffic")
				}
				s.world.ClearCaptures(s.hosts[i])
			}
			old := [2]uint32{s.link(0).Index, s.link(1).Index}
			// Hold the rekey at RESP while the current generation still works.
			if err := s.world.SetPath(addressB, addressA, Path{LossPermille: 1000, LossKind: wire.KindResp}); err != nil {
				t.Fatal(err)
			}
			for !s.link(0).Pending && s.world.Now() < 132*node.Second {
				runSession(t, s, s.world.Now()+node.Second/10)
			}
			if !s.link(0).Pending || s.link(0).Index != old[0] {
				t.Fatal("setup did not leave rekey pending", s.link(0))
			}
			public := netip.MustParseAddrPort("203.0.113.92:45678")
			local, other := sessionAddress(moved), sessionAddress(1-moved)
			if err := s.world.SetNAT(s.hosts[moved], local, public); err != nil {
				t.Fatal(err)
			}
			// Short traffic can validate keys and addresses, but full MTU is
			// temporarily unavailable on the new path in either direction.
			for _, pair := range [][2]netip.AddrPort{{public, other}, {other, public}} {
				if err := s.world.SetPath(pair[0], pair[1], Path{MaxDatagram: wire.MaxLinkMessage - 1}); err != nil {
					t.Fatal(err)
				}
			}
			sent := s.nodes[moved].Status().Counters.DataSent
			for i := range 2 {
				if err := s.world.InjectTun(s.hosts[i], packets[i]); err != nil {
					t.Fatal(err)
				}
			}
			runSession(t, s, s.world.Now()+node.Second/2)
			if s.nodes[moved].Status().Counters.DataSent != sent {
				t.Fatal("network change allowed DATA to use the previous MTU proof")
			}
			for i := range 2 {
				if len(s.world.Tun(s.hosts[i])) != 0 {
					t.Fatal("DATA bypassed the new path's MTU check")
				}
			}
			for _, pair := range [][2]netip.AddrPort{{public, other}, {other, public}} {
				if err := s.world.SetPath(pair[0], pair[1], Path{}); err != nil {
					t.Fatal(err)
				}
			}
			// The original rekey may need its ten-second stage deadline
			// before a fresh attempt can use the new endpoint.
			until := s.world.Now() + 15*node.Second
			var received [2]int
			for s.world.Now() < until {
				for i := range 2 {
					if err := s.world.InjectTun(s.hosts[i], packets[i]); err != nil {
						t.Fatal(err)
					}
				}
				runSession(t, s, s.world.Now()+node.Second/10)
				for i := range 2 {
					for _, packet := range s.world.Tun(s.hosts[i]) {
						if !bytes.Equal(packet.Data[:packet.Size], packets[1-i]) {
							t.Fatal("recovered DATA changed in transit")
						}
						received[i]++
					}
					s.world.ClearCaptures(s.hosts[i])
				}
			}
			for i := range 2 {
				link := s.link(i)
				if !link.Usable || link.Pending || link.Index == old[i] || !s.nodes[i].E2E(uint8(2-i)).CanSend || received[i] == 0 {
					t.Fatalf("host %d did not recover: link=%+v e2e=%+v received=%d", i, link, s.nodes[i].E2E(uint8(2-i)), received[i])
				}
			}
			if s.link(1-moved).Endpoint != public {
				t.Fatal("recovered link did not retain the new NAT endpoint")
			}
		})
	}
}

// Application replies enter the same TUN ingress as ordinary local packets.
func exchangeRecoveryPacket(t testing.TB, s sessionWorld, raw []byte, until node.Time, alive [2]bool, first *[2]node.Time) {
	t.Helper()
	if alive[0] {
		if err := s.world.InjectTun(s.hosts[0], raw); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, until)
	for i := range 2 {
		captures := s.world.Tun(s.hosts[i])
		if len(captures) > 0 && first[i] == node.Never {
			first[i] = captures[0].At
		}
		if i == 1 && alive[1] {
			for _, packet := range captures {
				reply := bytes.Clone(packet.Data[:packet.Size])
				copy(reply[12:16], raw[16:20])
				copy(reply[16:20], raw[12:16])
				if err := s.world.InjectTun(s.hosts[1], reply); err != nil {
					t.Fatal(err)
				}
			}
		}
		s.world.ClearCaptures(s.hosts[i])
	}
}

func TestE2ERestartRecoverySweep(t *testing.T) {
	t.Parallel()
	offsets := []node.Time{0, node.Second / 20, node.Second / 2, node.Second - 1}
	downtime := []node.Time{0, 10*node.Second - 1, 10 * node.Second, 10*node.Second + 1, 25 * node.Second}
	var mu sync.Mutex
	cases, deadlineCases := 0, 0
	worst := node.Time(0)
	t.Cleanup(func() {
		t.Logf("cases=%d deadline_cases=%d network_rtt_ns=%d worst_recovery_ns=%d", cases, deadlineCases, node.Second/10, worst)
	})
	for _, restart := range []int{0, 1} {
		for _, crashAt := range []node.Time{node.Second, 119 * node.Second, 131 * node.Second} {
			for _, off := range offsets {
				for _, pause := range downtime {
					cases++
					t.Run(fmt.Sprintf("host%d/crash%d/offset%d/pause%d", restart, crashAt, off, pause), func(t *testing.T) {
						t.Parallel()
						s := newSessionWorld(t, 240, false)
						client := sessionAddress(0)
						public := netip.MustParseAddrPort("203.0.113.99:45678")
						server := sessionAddress(1)
						if err := s.world.SetNAT(s.hosts[0], client, public); err != nil {
							t.Fatal(err)
						}
						path := Path{MinDelay: node.Second / 20, MaxDelay: node.Second / 20}
						if err := s.world.SetPath(public, server, path); err != nil {
							t.Fatal(err)
						}
						path.LossKind, path.LossPermille = wire.KindInit, 1000
						if err := s.world.SetPath(server, public, path); err != nil {
							t.Fatal(err)
						}
						raw := meshPacket(t, s.policies[0].Service, 1, 2, 64, false)
						first := [2]node.Time{node.Never, node.Never}
						alive := [2]bool{true, true}
						// Warm up with a 1s cadence while reaching rekey times (119s/131s),
						// then switch to 100ms packets in the final 2s before the crash.
						fineStart := max(node.Second/10, crashAt-2*node.Second)
						for at := node.Second / 10; at < fineStart; at += node.Second {
							exchangeRecoveryPacket(t, s, raw, at, alive, &first)
						}
						for at := fineStart; at <= crashAt; at += node.Second / 10 {
							exchangeRecoveryPacket(t, s, raw, at, alive, &first)
						}
						for at := s.world.Now() + node.Second/10; at <= crashAt+off; at += node.Second / 10 {
							exchangeRecoveryPacket(t, s, raw, at, alive, &first)
						}
						if s.world.Now() < crashAt+off {
							exchangeRecoveryPacket(t, s, raw, crashAt+off, alive, &first)
						}
						if err := s.world.Crash(s.hosts[restart]); err != nil {
							t.Fatal(err)
						}
						alive[restart] = false
						resume := s.world.Now() + pause
						localDeadline := false
						if restart == 1 && pause >= 10*node.Second-1 && pause <= 10*node.Second+1 {
							// Observe the surviving attempt after liveness has
							// settled, then place readiness exactly around its
							// actual first-write deadline, rather than around
							// an assumed ten seconds since the crash.
							survivor := 1 - restart
							s.sent[survivor] = nil
							settled := s.world.Now() + 2*node.Second
							for at := s.world.Now() + node.Second/10; at <= settled; at += node.Second / 10 {
								exchangeRecoveryPacket(t, s, raw, at, alive, &first)
							}
							inits := packetsOfKind(s.sent[survivor], wire.KindInit)
							if len(inits) == 0 {
								t.Fatal("missing recovery INIT")
							}
							last := inits[len(inits)-1]
							firstWrite := last.at
							for _, packet := range inits {
								if bytes.Equal(packet.data, last.data) {
									firstWrite = packet.at
									break
								}
							}
							resume = firstWrite + pause
							localDeadline = true
						}
						for at := s.world.Now() + node.Second/10; at <= resume; at += node.Second / 10 {
							exchangeRecoveryPacket(t, s, raw, at, alive, &first)
						}
						runSession(t, s, resume)
						if err := s.world.Restart(s.hosts[restart]); err != nil {
							t.Fatal(err)
						}
						alive[restart] = true
						runSession(t, s, resume)
						if s.nodes[restart].Status().Phase != node.BootReady {
							t.Fatal("restart not durably ready")
						}
						ready := s.world.Now()
						first = [2]node.Time{node.Never, node.Never}
						for i := range 2 {
							s.world.ClearCaptures(s.hosts[i])
						}
						for at := ready + node.Second/10; at <= ready+2*node.Second; at += node.Second / 10 {
							exchangeRecoveryPacket(t, s, raw, at, alive, &first)
						}
						localWorst := node.Time(0)
						for i := range 2 {
							if first[i] == node.Never || first[i]-ready > 2*node.Second {
								t.Fatalf("restart=%d crash=%v offset=%v pause=%v host=%d first=%v e2e=%+v link=%+v status=%+v", restart, crashAt, off, pause, i, first[i]-ready, s.nodes[i].E2E(uint8(2-i)), s.link(i), s.nodes[i].Status())
							}
							localWorst = max(localWorst, first[i]-ready)
						}
						mu.Lock()
						if localDeadline {
							deadlineCases++
						}
						worst = max(worst, localWorst)
						mu.Unlock()
						s.world.Close()
					})
				}
			}
		}
	}
}

func TestEchoDoesNotRequireApplicationEchoRight(t *testing.T) {
	s := newSessionWorldN(t, 260, 2, false, func(f *testnet.Network) {
		for i := range f.Source.Rules {
			f.Source.Rules[i].Rights.Echo = false
		}
	})
	runSession(t, s, node.Second/10)
	if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, node.Second)
	replies := s.world.Responses(s.hosts[0])
	if len(replies) != 1 || replies[0].Err != nil {
		t.Fatal("diagnostic incorrectly requires application Echo right", replies)
	}
}

func TestE2EDeterminismWithNetworkFaults(t *testing.T) {
	scenario := func() [32]byte {
		s := newSessionWorld(t, 261, true)
		path := Path{MinDelay: node.Second / 200, MaxDelay: node.Second / 20, LossPermille: 50, DuplicatePermille: 200}
		if err := s.world.SetPath(sessionAddress(0), sessionAddress(1), path); err != nil {
			t.Fatal(err)
		}
		if err := s.world.SetPath(sessionAddress(1), sessionAddress(0), path); err != nil {
			t.Fatal(err)
		}
		runSession(t, s, node.Second)
		for tick := 1; tick <= 50; tick++ {
			for i := range 2 {
				packet := meshPacket(t, s.policies[i].Service, uint8(i+1), uint8(2-i), 64, false)
				if err := s.world.InjectTun(s.hosts[i], packet); err != nil {
					t.Fatal(err)
				}
			}
			runSession(t, s, node.Second+node.Time(tick)*node.Second/10)
		}
		if s.nodes[0].Status().Counters.DataReceived == 0 || s.nodes[1].Status().Counters.DataReceived == 0 {
			t.Fatal("fault scenario did not deliver DATA")
		}
		return s.world.TraceHash()
	}
	first, second := scenario(), scenario()
	if first != second {
		t.Fatal("same seed changed E2E trace")
	}
}

func TestDelayedWriteHonorsExpiry(t *testing.T) {
	for _, delay := range []node.Time{9, 10, 11} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) {
			w := testWorld(t, 270, Options{})
			a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
			if err := w.PlanSend(a, SendPlan{Delay: delay}); err != nil {
				t.Fatal(err)
			}
			h := w.live(a)
			op, err := h.engine.(*probe).ops.Start(node.SendOperation)
			if err != nil {
				t.Fatal(err)
			}
			buf, _ := h.pool.Acquire()
			buf = buf.Window(0, 64)
			if err = w.Dispatch(a, node.Action{Kind: node.Send, Op: op, Report: true, Expires: 10, Packet: node.Packet{Buffer: buf, Remote: addressB}}); err != nil {
				t.Fatal(err)
			}
			run(t, w, 20)
			events := w.Engine(a).(*probe).events
			if len(events) != 1 || events[0].kind != node.SendDone {
				t.Fatal("missing completion")
			}
			if delay < 10 {
				if events[0].err != nil || len(w.Engine(b).(*probe).events) != 1 {
					t.Fatal("live write dropped")
				}
			} else if events[0].err != node.ErrExpired || events[0].at != 0 || len(w.Engine(b).(*probe).events) != 0 {
				t.Fatal("expired write was delivered")
			}
			if w.PoolInUse(a) != 0 {
				t.Fatal("expired write leaked lease")
			}
		})
	}
}

func TestE2EUsesIPv6UDPAndSurvivesTransportPathChange(t *testing.T) {
	ipv6 := [2]netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:7777"), netip.MustParseAddrPort("[2001:db8::2]:7777")}
	s := newSessionWorldN(t, 280, 2, true, func(f *testnet.Network) {
		for i := range f.Source.Nodes {
			f.Source.Nodes[i].Endpoints = append(f.Source.Nodes[i].Endpoints, roster.Endpoint{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::]:7777"), Addresses: []netip.AddrPort{ipv6[i]}})
		}
	})
	for i, h := range s.hosts {
		if err := s.world.Bind(h, ipv6[i]); err != nil {
			t.Fatal(err)
		}
		if err := s.world.SetPath(sessionAddress(i), sessionAddress(1-i), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, 2*node.Second)
	if err := s.world.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlPing, Peer: 2, Size: 1280}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 3*node.Second)
	responses := s.world.Responses(s.hosts[0])
	if len(responses) != 1 || responses[0].Err != nil {
		t.Fatal("full echo over UDP/IPv6 failed", responses)
	}
	indices := [2]uint32{s.nodes[0].E2E(2).Index, s.nodes[1].E2E(1).Index}
	for i := range 2 {
		if err := s.world.SetPath(sessionAddress(i), sessionAddress(1-i), Path{}); err != nil {
			t.Fatal(err)
		}
		if err := s.world.SetPath(ipv6[i], ipv6[1-i], Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
		if err := s.world.hosts[i].loop.PushControl(node.Event{Kind: node.NetworkChanged}); err != nil {
			t.Fatal(err)
		}
	}
	for tick := 1; tick <= 30; tick++ {
		for i := range 2 {
			packet := meshPacket(t, s.policies[i].Service, uint8(i+1), uint8(2-i), 1280, true)
			if err := s.world.InjectTun(s.hosts[i], packet); err != nil {
				t.Fatal(err)
			}
		}
		runSession(t, s, 3*node.Second+node.Time(tick)*node.Second/10)
	}

	for i := range 2 {
		if !s.nodes[i].Link(uint8(2-i), false).Usable || s.nodes[i].E2E(uint8(2-i)).Index != indices[i] || len(s.world.Tun(s.hosts[i])) == 0 {
			t.Fatal("path change reset E2E or lost DATA", s.nodes[i].Status())
		}
	}
}
