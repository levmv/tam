package sim

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func transitEndpoints(f *testnet.Network) {
	first, last := 0, len(f.Source.Nodes)-1
	f.Source.Groups[1].Members = []roster.NodeRef{f.Source.Nodes[first].Identity.Ref(), f.Source.Nodes[last].Identity.Ref()}
	for i := range f.Source.Nodes {
		src := &f.Source.Nodes[i]
		src.Functions.Relay = i > first && i < last
		src.ConnectRelays = roster.RelaySelection{}
		if !src.Functions.Relay {
			src.Endpoints[0].Addresses = nil // Clients dial their relays and have no direct catalog path.
		}
	}
}

func TestIdleDirectLinksCloseOnlyWithRelayRoute(t *testing.T) {
	for _, tc := range []struct {
		name  string
		relay bool
	}{
		{"with-relay", true},
		{"without-relay", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
				f.Source.Nodes[0].Functions.Relay = false
				f.Source.Nodes[1].Functions.Relay = tc.relay
				f.Source.Nodes[2].Functions.Relay = false
			})
			a := s.w.Engine(s.hosts[0]).(*node.Node)
			relay := s.w.Engine(s.hosts[1]).(*node.Node)
			b := s.w.Engine(s.hosts[2]).(*node.Node)
			packet := meshPacket(t, s.f.Service, 1, 3, wire.MaxPacket, false)
			if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
				t.Fatal(err)
			}
			s.run(t, 170*node.Second)
			if len(s.w.Tun(s.hosts[2])) != 1 || !a.Link(3, false).Usable || !b.Link(1, false).Usable {
				t.Fatal("direct path did not remain usable before the idle deadline")
			}
			s.run(t, 330*node.Second)
			if a.Link(3, false).Confirmed == tc.relay || b.Link(1, false).Confirmed == tc.relay {
				t.Fatal("unexpected direct path after idle", a.Link(3, false), b.Link(1, false))
			}
			if tc.relay && (!relay.Link(1, false).Usable || !relay.Link(3, false).Usable ||
				lsaRoutes(s.w, s.hosts[0], 1)[3].NodeID != 2 || lsaRoutes(s.w, s.hosts[2], 3)[1].NodeID != 2) {
				t.Fatal("idle closure lost the alternative path or the relay's incoming links")
			}
			if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
				t.Fatal(err)
			}
			s.run(t, 333*node.Second)
			if len(s.w.Tun(s.hosts[2])) != 2 || !a.Link(3, false).Usable || !b.Link(1, false).Usable {
				t.Fatal("traffic did not resume and reopen the direct path")
			}
		})
	}
}

func TestIdleDirectLinkWaitsForDemandOrRelayLoss(t *testing.T) {
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[2].Functions.Relay = false
	})
	a := s.w.Engine(s.hosts[0]).(*node.Node)
	b := s.w.Engine(s.hosts[2]).(*node.Node)
	packet := meshPacket(t, s.f.Service, 1, 3, wire.MaxPacket, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 170*node.Second)
	if !a.Link(3, false).Usable || !b.Link(1, false).Usable {
		t.Fatal("direct setup failed")
	}
	// A local connection request keeps A's end open without extending B's
	// idle deadline. A's next rekey reaches B after B has closed its end.
	if err := s.w.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlConnect, Peer: 3}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 200*node.Second)
	if !a.Link(3, false).Usable || b.Link(1, false).Confirmed {
		t.Fatal("expected only B to close its direct link")
	}
	s.run(t, 300*node.Second)
	if b.Link(1, false).Confirmed {
		t.Fatal("a background INIT reopened B's direct link")
	}
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 305*node.Second)
	if len(s.w.Tun(s.hosts[2])) != 2 || !a.Link(3, false).Usable || !b.Link(1, false).Usable {
		t.Fatal("traffic through the relay did not reopen the direct link")
	}

	s.run(t, 500*node.Second)
	if a.Link(3, false).Confirmed || b.Link(1, false).Confirmed {
		t.Fatal("the direct link did not return to idle")
	}
	for _, endpoints := range [][2]int{{1, 2}, {2, 1}} {
		if err := s.w.SetPath(sessionAddress(endpoints[0]), sessionAddress(endpoints[1]), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 585*node.Second)
	if err := s.w.Control(s.hosts[0], node.Control{ID: 2, Kind: node.ControlConnect, Peer: 3}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 590*node.Second)
	if !a.Link(3, false).Usable || !b.Link(1, false).Usable {
		t.Fatal("B refused a direct INIT after losing the relay path")
	}
}

func TestIdleDirectLinkRosterRefreshAndPeerAccepted(t *testing.T) {
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[2].Functions.Relay = false
	})
	a := s.w.Engine(s.hosts[0]).(*node.Node)
	b := s.w.Engine(s.hosts[2]).(*node.Node)
	packet := meshPacket(t, s.f.Service, 1, 3, wire.MaxPacket, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 330*node.Second)
	if a.Link(3, false).Confirmed || b.Link(1, false).Confirmed {
		t.Fatal("direct link did not close for idle")
	}

	response := func(id uint64) Response {
		t.Helper()
		for _, r := range s.w.Responses(s.hosts[0]) {
			if r.ID == id {
				return r
			}
		}
		t.Fatalf("missing control response %d", id)
		return Response{}
	}

	// RefreshRoster must settle from the active relay probe without waiting
	// for the 2-second dial window on an idle-closed non-relay peer.
	since := s.w.Now()
	if err := s.w.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlRefreshRoster, Since: since}); err != nil {
		t.Fatal(err)
	}
	s.run(t, since+node.Second/2)
	if err := s.w.Control(s.hosts[0], node.Control{ID: 2, Kind: node.ControlRefreshRoster, Since: since}); err != nil {
		t.Fatal(err)
	}
	s.run(t, since+6*node.Second/10)
	if got := response(2); got.Err != nil {
		t.Fatalf("roster refresh stalled on the idle-closed peer: %+v", got)
	}
	if a.Link(3, false).Pending || a.Link(3, false).Confirmed || b.Link(1, false).Confirmed {
		t.Fatal("roster refresh tried to dial an idle-closed peer over a relay")
	}

	// A revision propagated through the relay is confirmed by the peer's signed
	// LSA without forcing a direct link between non-relay nodes.
	s.f.Source.Nodes[2].Name = "renamed"
	raw, rev := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+5*node.Second)
	if s.status(2).Accepted != rev {
		t.Fatalf("peer B did not accept revision via relay: %+v", s.status(2))
	}
	if err := s.w.Control(s.hosts[0], node.Control{ID: 3, Kind: node.ControlPeerRoster, Peer: 3,
		PeerKey: roster.Key(s.f.Nodes[2].DHPublic()), Revision: rev}); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+node.Second/10)
	if got := response(3); got.Err != nil {
		t.Fatalf("peerAccepted did not recognize revision via relay LSA: %+v", got)
	}
	if a.Link(3, false).Pending || a.Link(3, false).Confirmed || b.Link(1, false).Confirmed {
		t.Fatal("peerAccepted dialed an idle-closed peer")
	}

	// Once peer B goes offline and the relay withdraws its edge, peer B's
	// unexpired LSA alone must not keep confirming it as a bootstrap peer.
	if err := s.w.Crash(s.hosts[2]); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+85*node.Second)
	if err := s.w.Control(s.hosts[0], node.Control{ID: 4, Kind: node.ControlPeerRoster, Peer: 3,
		PeerKey: roster.Key(s.f.Nodes[2].DHPublic()), Revision: rev}); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+node.Second/10)
	if got := response(4); got.Err != node.ErrBusy {
		t.Fatalf("peerAccepted trusted a stale LSA after the relay dropped peer B: %+v", got)
	}
}

func TestIdleDirectLinkRestartAllowsRetryAfterLostResponse(t *testing.T) {
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[2].Functions.Relay = false
	})
	b := s.w.Engine(s.hosts[2]).(*node.Node)
	packet := meshPacket(t, s.f.Service, 1, 3, wire.MaxPacket, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 330*node.Second)
	if b.Link(1, false).Confirmed {
		t.Fatal("direct link did not close for idle")
	}

	if err := s.w.Crash(s.hosts[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Restart(s.hosts[0]); err != nil {
		t.Fatal(err)
	}
	a := s.w.Engine(s.hosts[0]).(*node.Node)
	s.run(t, 335*node.Second)
	if lsaRoutes(s.w, s.hosts[2], 3)[1].NodeID != 2 {
		t.Fatal("restarted peer did not re-establish its relay route")
	}
	// Drop B's RESP so the first post-restart handshake advances B's stored
	// epoch without reaching activation; a fresh retry must still be accepted.
	if err := s.w.SetPath(sessionAddress(2), sessionAddress(0), Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlConnect, Peer: 3}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 336*node.Second)
	if b.Link(1, false).PeerEpoch != 2 || b.Link(1, false).Confirmed {
		t.Fatalf("first post-restart INIT did not advance epoch before failing: %+v", b.Link(1, false))
	}
	s.run(t, 347*node.Second)
	if err := s.w.SetPath(sessionAddress(2), sessionAddress(0), Path{}); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Control(s.hosts[0], node.Control{ID: 2, Kind: node.ControlConnect, Peer: 3}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 350*node.Second)
	if !a.Link(3, false).Usable || !b.Link(1, false).Usable {
		t.Fatalf("B refused a retry INIT after an earlier post-restart attempt failed: a=%+v b=%+v", a.Link(3, false), b.Link(1, false))
	}
}

func TestIdleDirectLinkWaitsForBootstrapWindow(t *testing.T) {
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[2].Functions.Relay = false
	})
	a := s.w.Engine(s.hosts[0]).(*node.Node)
	packet := meshPacket(t, s.f.Service, 1, 3, wire.MaxPacket, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 10*node.Second)
	if err := s.w.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlBootstrap, Peer: 3,
		PeerKey: roster.Key(s.f.Nodes[2].DHPublic()), Revision: s.initial}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 200*node.Second)
	if !a.Link(3, false).Confirmed || a.Link(3, false).Pending {
		t.Fatalf("idle closure dropped a link during an active bootstrap window: %+v", a.Link(3, false))
	}
	s.run(t, 315*node.Second)
	if a.Link(3, false).Confirmed || a.Link(3, false).Pending {
		t.Fatalf("direct link did not close after the bootstrap window ended: %+v", a.Link(3, false))
	}
}

func TestIdleDirectLinkReopensQuicklyAndBeatsRelay(t *testing.T) {
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[0].Endpoints[0].Addresses = nil // NAT client behind no advertised address.
		f.Source.Nodes[1].Functions.Relay = true
		f.Source.Nodes[2].Functions.Relay = false
	})
	setSym := func(a, b int, oneWay node.Time) {
		t.Helper()
		for _, pair := range [][2]int{{a, b}, {b, a}} {
			if err := s.w.SetPath(sessionAddress(pair[0]), sessionAddress(pair[1]), Path{MinDelay: oneWay, MaxDelay: oneWay}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Relay path: 10+10 = 20ms one-way (40ms RTT).
	// Direct path: 18ms one-way (36ms RTT) — faster than relay by only 4ms / 10%,
	// and direct INIT arrives before relayed E2E while peer 3 is idleClosed.
	setSym(0, 1, 10*node.Second/1000)
	setSym(1, 2, 10*node.Second/1000)
	setSym(0, 2, 18*node.Second/1000)

	a := s.w.Engine(s.hosts[0]).(*node.Node)
	b := s.w.Engine(s.hosts[2]).(*node.Node)
	packet := meshPacket(t, s.f.Service, 1, 3, wire.MaxPacket, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 330*node.Second)
	if a.Link(3, false).Confirmed || b.Link(1, false).Confirmed {
		t.Fatalf("direct link did not close for idle: a=%+v b=%+v", a.Link(3, false), b.Link(1, false))
	}

	nextHop := func(host HostID, peer uint8) uint8 {
		t.Helper()
		s.w.ClearCaptures(host)
		if err := s.w.Control(host, node.Control{ID: 99, Kind: node.ControlStatus}); err != nil {
			t.Fatal(err)
		}
		s.run(t, s.w.Now()+node.Second/1000)
		for _, r := range s.w.Responses(host) {
			if r.ID == 99 {
				for _, p := range r.Peers {
					if p.ID == peer {
						return p.NextHop
					}
				}
			}
		}
		t.Fatalf("peer %d missing from status", peer)
		return 0
	}
	if got := nextHop(s.hosts[0], 3); got != 2 {
		t.Fatalf("idle route = %d, want relay 2", got)
	}

	wakeAt := s.w.Now()
	if err := s.w.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlPing, Peer: 3}); err != nil {
		t.Fatal(err)
	}
	// Early INIT retry upon receiving the relayed E2E reply must reopen the
	// direct link and switch both ends to Direct well before the 1s INIT timer.
	s.run(t, wakeAt+300*node.Second/1000)
	if !a.Link(3, false).Usable || !b.Link(1, false).Usable {
		t.Fatalf("direct link did not reopen within 300ms: a=%+v b=%+v", a.Link(3, false), b.Link(1, false))
	}
	if forward, reverse := nextHop(s.hosts[0], 3), nextHop(s.hosts[2], 1); forward != 3 || reverse != 1 {
		t.Fatalf("routes stayed relayed after direct wakeup: forward=%d reverse=%d", forward, reverse)
	}
}

func TestTransitAcrossMesh(t *testing.T) {
	for _, hops := range []int{2, 3, wire.MaxTTL, wire.MaxTTL + 1} {
		t.Run(fmt.Sprintf("%d-hops", hops), func(t *testing.T) {
			s := newRosterWorldWith(t, hops+1, func(f *testnet.Network) {
				transitEndpoints(f)
				for i := range f.Source.Nodes {
					for _, j := range []int{i - 1, i + 1} {
						if j > 0 && j < hops {
							ref := f.Source.Nodes[j].Identity.Ref()
							selection := &f.Source.Nodes[i].ConnectRelays
							selection.Mode = roster.RelayList
							selection.Nodes = append(selection.Nodes, ref)
						}
					}
				}
			})
			s.run(t, 5*node.Second)
			dst := uint8(hops + 1)
			if route := lsaRoutes(s.w, s.hosts[0], 1)[dst]; route.NodeID != 2 {
				t.Fatalf("chain did not converge: %+v", route)
			}
			if err := s.w.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: dst}); err != nil {
				t.Fatal(err)
			}
			frames := [2][]byte{
				meshPacket(t, s.f.Service, 1, dst, 1280, false),
				meshPacket(t, s.f.Service, dst, 1, 64, false),
			}
			if err := s.w.InjectTun(s.hosts[0], frames[0]); err != nil {
				t.Fatal(err)
			}
			s.run(t, 6*node.Second)
			if hops > wire.MaxTTL {
				if len(s.w.Tun(s.hosts[hops])) != 0 || s.status(hops-1).Counters.NoRoute == 0 {
					t.Fatal("ninth hop delivered or failed before the last relay")
				}
				return
			}
			if err := s.w.InjectTun(s.hosts[hops], frames[1]); err != nil {
				t.Fatal(err)
			}
			s.run(t, 7*node.Second)
			for i, dstHost := range [2]HostID{s.hosts[hops], s.hosts[0]} {
				got := s.w.Tun(dstHost)
				if len(got) != 1 || !bytes.Equal(got[0].Data[:got[0].Size], frames[i]) {
					t.Fatalf("direction %d: got %d packets", i, len(got))
				}
			}
			reply := s.w.Responses(s.hosts[0])
			if len(reply) != 1 || reply[0].Err != nil || reply[0].Echo.FirstHop != 2 || reply[0].Echo.ReturnFirstHop != uint8(hops) {
				t.Fatalf("end-to-end control did not report the actual first hops: %+v", reply)
			}
			for i := 1; i < hops; i++ {
				relay := s.w.Engine(s.hosts[i]).(*node.Node)
				if relay.E2E(1).Index != 0 || relay.E2E(dst).Index != 0 || len(s.w.Tun(s.hosts[i])) != 0 {
					t.Fatalf("relay %d terminated the end-to-end exchange", i+1)
				}
			}
		})
	}
}

func TestTransitRateIsSharedAcrossEgressLinks(t *testing.T) {
	const relay, tcpEgress = 1, 2
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		for i := range f.Source.Nodes {
			n := &f.Source.Nodes[i]
			n.Functions.Relay = i == relay
			n.ConnectRelays = roster.RelaySelection{}
			if i != relay {
				n.ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[relay].Identity.Ref()}}
				n.Endpoints[0].Addresses = nil
			}
		}
		f.Source.Nodes[tcpEgress].Endpoints = nil
		r := &f.Source.Nodes[relay]
		r.Endpoints = append([]roster.Endpoint{{Name: "tcp4", Profile: roster.TCP,
			Listen: netip.MustParseAddrPort("0.0.0.0:7778"), Addresses: []netip.AddrPort{netip.AddrPortFrom(sessionAddress(relay).Addr(), 7778)},
			Envelope: envelope.KeySet{Current: envelope.Secret{21}}}}, r.Endpoints...)
	}, nil, func(env node.Env, loaded node.LoadedState) node.Engine {
		env.TransitMaxMbps = 1
		return node.New(env, loaded)
	})
	w := s.w
	const delay = node.Second / 1000
	for _, pair := range [][2]int{{relay, tcpEgress}, {tcpEgress, relay}} {
		if err := w.SetStreamPath(s.hosts[pair[0]], s.hosts[pair[1]], roster.TCP, StreamPath{Delay: delay}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetPath(sessionAddress(relay), sessionAddress(3), Path{MinDelay: delay, MaxDelay: delay}); err != nil {
		t.Fatal(err)
	}
	data := [2][]byte{
		meshPacket(t, s.f.Service, 1, 3, 1280, false),
		meshPacket(t, s.f.Service, 1, 4, 64, false),
	}
	local := meshPacket(t, s.f.Service, 2, 3, 512, false)
	push := func(from int, packet []byte) {
		t.Helper()
		if err := w.InjectTun(s.hosts[from], packet); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 4*node.Second)
	for _, packet := range data {
		push(0, packet)
	}
	push(relay, local)
	const start = 5 * node.Second
	s.run(t, start)
	if len(w.Tun(s.hosts[2])) != 2 || len(w.Tun(s.hosts[3])) != 1 {
		t.Fatal("relay fixture did not establish both transit paths and the local path")
	}
	for _, h := range s.hosts[2:] {
		w.ClearCaptures(h)
	}
	const step = 2 * node.Second / 1000
	const rounds = 750
	var forwarded [2]int
	var localCount int
	var maxLocalDelay node.Time
	for i := range rounds {
		for _, packet := range data {
			push(0, packet)
		}
		if i%5 == 0 {
			binary.BigEndian.PutUint32(local[28:], uint32(i))
			push(relay, local)
		}
		if i == rounds/2 {
			if err := w.Control(s.hosts[relay], node.Control{Kind: node.ControlPing, ID: 327, Peer: 3}); err != nil {
				t.Fatal(err)
			}
		}
		s.run(t, start+node.Time(i+1)*step)
		for j, h := range s.hosts[2:] {
			for _, p := range w.Tun(h) {
				switch p.Size {
				case len(data[j]):
					forwarded[j]++
				case len(local):
					at := start + node.Time(binary.BigEndian.Uint32(p.Data[28:]))*step
					maxLocalDelay = max(maxLocalDelay, p.At-at)
					localCount++
				default:
					t.Fatalf("unexpected IP packet size %d at egress %d", p.Size, j)
				}
			}
			w.ClearCaptures(h)
		}
	}
	const overhead = wire.MaxLinkMessage - wire.MaxPacket
	bytes := forwarded[0]*(len(data[0])+overhead) + forwarded[1]*(len(data[1])+overhead)
	const expected = 125_000 * rounds * int64(step) / int64(node.Second)
	const burst = 4 * wire.MaxLinkMessage
	if int64(bytes) > expected+burst || int64(bytes) < expected*9/10 || forwarded[0] < 50 || forwarded[1] < 50 {
		t.Fatalf("shared cap: forwarded %v, %d bytes vs %d bytes at the configured rate", forwarded, bytes, expected)
	}
	if localCount != rounds/5 || maxLocalDelay > 20*node.Second/1000 {
		t.Fatalf("transit cap delayed local traffic: delivered %d of %d, max delay %v", localCount, rounds/5, maxLocalDelay)
	}
	if responses := w.Responses(s.hosts[relay]); len(responses) != 1 || responses[0].ID != 327 || responses[0].Err != nil {
		t.Fatalf("transit cap blocked local control: %+v", responses)
	}
	t.Logf("forwarded %v packets, %d link-message bytes in 1.5 s, local %d packets, max local delay %.3f ms", forwarded, bytes, localCount, float64(maxLocalDelay)/(float64(node.Second)/1000))
}

func TestTransitFailoverKeepsE2EGeneration(t *testing.T) {
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		transitEndpoints(f)
		relays := []roster.NodeRef{f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[2].Identity.Ref()}
		for _, i := range []int{0, 3} {
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: relays}
		}
	})
	s.run(t, 5*node.Second)
	s.w.ClearTrace()
	// Standby links retain their MTU result without full-sized idle probes.
	s.run(t, 60*node.Second)
	for _, event := range s.w.Trace() {
		if event.Kind == TraceAction && event.Code == uint8(node.Send) && event.Size == wire.MaxLinkMessage {
			t.Fatal("standby link sent a full-size probe in idle", event)
		}
	}
	src := s.w.Engine(s.hosts[0]).(*node.Node)
	if !src.Link(2, false).Usable || !src.Link(3, false).Usable {
		t.Fatal("standby link lost MTU proof in idle")
	}
	packet := meshPacket(t, s.f.Service, 1, 4, 1280, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 4}); err != nil {
		t.Fatal(err)
	}
	const atCut = 61 * node.Second
	s.run(t, atCut)
	index := src.E2E(4).Index
	if index == 0 || len(s.w.Tun(s.hosts[3])) != 1 {
		t.Fatal("initial route did not carry DATA")
	}
	replies := s.w.Responses(s.hosts[0])
	if len(replies) != 1 || replies[0].Err != nil {
		t.Fatalf("initial route did not answer ECHO: %+v", replies)
	}
	first := replies[0].Echo.FirstHop
	if first != 2 && first != 3 {
		t.Fatalf("invalid starting hop %d", first)
	}
	a, b := sessionAddress(0), sessionAddress(int(first)-1)
	if err := s.w.SetPath(a, b, Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := s.w.SetPath(b, a, Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	s.w.ClearCaptures(s.hosts[3])
	for at := atCut; at < atCut+node.Second; at += node.Second / 20 {
		if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
			t.Fatal(err)
		}
		s.run(t, at+node.Second/20)
		if len(s.w.Tun(s.hosts[3])) > 0 {
			t.Logf("DATA resumed %d ms after the cut", (s.w.Now()-atCut)/(node.Second/1000))
			s.run(t, atCut+node.Second)
			if src.E2E(4).Index != index || src.Link(first, false).Usable {
				t.Fatalf("E2E generation %d -> %d, failed hop %+v", index, src.E2E(4).Index, src.Link(first, false))
			}
			return
		}
	}
	t.Fatalf("standby route did not take over: links %+v / %+v", src.Link(2, false), src.Link(3, false))
}

func TestTransitPathChangeReplayDepth(t *testing.T) {
	for _, newer := range []int{4096, session.E2EWindow + 64} {
		t.Run(fmt.Sprint(newer), func(t *testing.T) {
			s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
				transitEndpoints(f)
				relays := []roster.NodeRef{f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[2].Identity.Ref()}
				for _, i := range []int{0, 3} {
					f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: relays}
				}
			})
			w, src, dst := s.w, s.hosts[0], s.hosts[3]
			packet := meshPacket(t, s.f.Service, 1, 4, 64, false)
			s.run(t, 5*node.Second)
			inject := func(seq uint32) {
				t.Helper()
				binary.BigEndian.PutUint32(packet[28:], seq)
				if err := w.InjectTun(src, packet); err != nil {
					t.Fatal(err)
				}
			}
			inject(0)
			const cutAt = 6 * node.Second
			s.run(t, cutAt)
			first := lsaRoutes(w, src, 1)[4].NodeID
			if len(w.Tun(dst)) != 1 || first != 2 && first != 3 {
				t.Fatal("initial relay route did not carry DATA")
			}
			w.ClearCaptures(dst)
			index := w.Engine(src).(*node.Node).E2E(4).Index
			from, old, to := sessionAddress(0), sessionAddress(int(first)-1), sessionAddress(3)
			setPath := func(a, b netip.AddrPort, path Path) {
				t.Helper()
				if err := w.SetPath(a, b, path); err != nil {
					t.Fatal(err)
				}
			}
			const delay = 2 * node.Second
			const oldPacket = ^uint32(0)
			setPath(old, to, Path{MinDelay: delay, MaxDelay: delay})
			inject(oldPacket)
			s.run(t, cutAt+node.Second/1000)
			setPath(old, to, Path{})
			setPath(from, old, Path{LossPermille: 1000})
			setPath(old, from, Path{LossPermille: 1000})
			s.run(t, cutAt+node.Second)
			if hop := lsaRoutes(w, src, 1)[4].NodeID; hop != 5-first || len(w.Tun(dst)) != 0 {
				t.Fatalf("backup route did not converge while the older packet was in flight: hop=%d", hop)
			}
			before := s.status(3).Counters.Replay
			got := 0
			capture := func() {
				for _, p := range w.Tun(dst) {
					seq := binary.BigEndian.Uint32(p.Data[28:])
					if seq != uint32(got+1) {
						t.Fatalf("expected newer packet %d, got %d", got+1, seq)
					}
					got++
				}
				w.ClearCaptures(dst)
			}
			for i := range newer {
				inject(uint32(i + 1))
				s.run(t, w.Now()+node.Second/100_000)
				if i%64 == 63 {
					capture()
				}
			}
			capture()
			if got != newer || w.Engine(src).(*node.Node).E2E(4).Index != index {
				t.Fatalf("backup delivered %d/%d before the older packet or changed E2E keys", got, newer)
			}
			s.run(t, cutAt+delay+node.Second/10)
			late := w.Tun(dst)
			replayed := s.status(3).Counters.Replay - before
			if newer < session.E2EWindow {
				if len(late) != 1 || binary.BigEndian.Uint32(late[0].Data[28:]) != oldPacket || replayed != 0 {
					t.Fatal("an authenticated late packet inside the E2E window was lost")
				}
			} else if len(late) != 0 || replayed != 1 {
				t.Fatalf("outside the E2E window: late arrivals=%d, replay drops=%d", len(late), replayed)
			}
			t.Logf("late packet by old relay after %d newer packets: delivered=%d, replay drops=%d", got, len(late), replayed)
		})
	}
}

func TestMeshKeepsPreferredHopAfterRosterRename(t *testing.T) {
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		transitEndpoints(f)
		for _, i := range []int{0, 3} {
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[2].Identity.Ref()}}
		}
	})
	setDelay := func(delay node.Time) {
		t.Helper()
		for _, pair := range [][2]int{{0, 1}, {1, 0}} {
			if err := s.w.SetPath(sessionAddress(pair[0]), sessionAddress(pair[1]), Path{MinDelay: delay, MaxDelay: delay}); err != nil {
				t.Fatal(err)
			}
		}
	}
	firstHop := func() uint8 {
		t.Helper()
		s.w.ClearCaptures(s.hosts[0])
		if err := s.w.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 4}); err != nil {
			t.Fatal(err)
		}
		s.run(t, s.w.Now()+2*node.Second)
		replies := s.w.Responses(s.hosts[0])
		if len(replies) != 1 || replies[0].Err != nil {
			t.Fatalf("expected ECHO reply, got %+v", replies)
		}
		return replies[0].Echo.FirstHop
	}
	packet := meshPacket(t, s.f.Service, 1, 4, 64, false)
	keepActive := func(until node.Time) {
		t.Helper()
		for s.w.Now() < until {
			if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
				t.Fatal(err)
			}
			s.run(t, s.w.Now()+node.Second/4)
			s.w.ClearCaptures(s.hosts[3])
		}
	}
	setDelay(node.Second / 100)
	keepActive(10 * node.Second)
	if got := firstHop(); got != 3 {
		t.Fatalf("expected the faster hop 3, got %d", got)
	}
	// Give the smoothed cost and its periodic announcement time to settle.
	setDelay(1)
	keepActive(135 * node.Second)
	if want := lsaRoutes(s.w, s.hosts[0], 1)[4]; want.NodeID != 2 || firstHop() != 3 {
		t.Fatalf("expected hop 3 to be retained over the shortest path via %+v", want)
	}

	s.f.Source.Nodes[0].Name = "renamed"
	raw, rev := s.publish(t, 2, s.initial)
	advanceRoster(t, s, raw)
	if s.status(0).Accepted != rev {
		t.Fatal("source did not accept the rename")
	}
	if got := firstHop(); got != 3 {
		t.Fatalf("rename changed the selected hop from 3 to %d", got)
	}
}
