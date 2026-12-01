package sim

import (
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestSixNodeMesh(t *testing.T) {
	t.Parallel()
	s := newRosterWorldWith(t, 6, func(f *testnet.Network) {
		transitEndpoints(f)
		for i, neighbors := range [][]int{{1, 2}, {4}, {3}, {2}, {1}, {3, 4}} {
			src := &f.Source.Nodes[i]
			src.ConnectRelays.Mode = roster.RelayList
			for _, j := range neighbors {
				src.ConnectRelays.Nodes = append(src.ConnectRelays.Nodes, f.Source.Nodes[j].Identity.Ref())
			}
		}
		first, last := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[5].Identity.Ref()
		f.Source.Rules = []roster.Rule{
			{Source: roster.Selector{Kind: "node", Node: &first}, Destination: roster.Selector{Kind: "node", Node: &last},
				Rights: roster.Rights{TCP: []roster.Interval{{1, 65535}}}},
			{Source: roster.Selector{Kind: "node", Node: &last}, Destination: roster.Selector{Kind: "node", Node: &first},
				Rights: roster.Rights{TCP: []roster.Interval{{1, 65535}}}},
		}
	})
	send := func() {
		t.Helper()
		for _, pair := range [][2]int{{0, 5}, {5, 0}} {
			b := meshPacket(t, s.f.Service, uint8(pair[0]+1), uint8(pair[1]+1), 64, false)
			if err := s.w.InjectTun(s.hosts[pair[0]], b); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(control uint64, when node.Time, out, back uint8) {
		t.Helper()
		if err := s.w.Control(s.hosts[0], node.Control{ID: control, Kind: node.ControlPing, Peer: 6}); err != nil {
			t.Fatal(err)
		}
		send()
		s.run(t, when)
		for _, h := range []HostID{s.hosts[0], s.hosts[5]} {
			if len(s.w.Tun(h)) == 0 {
				t.Fatalf("host %d got no DATA, forward=%+v return=%+v, status=%+v", h,
					lsaRoutes(s.w, s.hosts[0], 1)[6], lsaRoutes(s.w, s.hosts[5], 6)[1], s.w.Engine(h).(*node.Node).Status())
			}
		}
		for _, r := range s.w.Responses(s.hosts[0]) {
			if r.ID != control {
				continue
			}
			if r.Err != nil || r.Echo.FirstHop != out || r.Echo.ReturnFirstHop != back {
				t.Fatalf("ECHO %d: expected %d/%d, got %+v", control, out, back, r)
			}
			s.w.ClearCaptures(s.hosts[0])
			s.w.ClearCaptures(s.hosts[5])
			return
		}
		t.Fatal("missing ECHO")
	}
	s.run(t, 4*node.Second)
	check(1, 5*node.Second, 2, 4)

	for i := range 2 {
		if err := s.w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	send()
	s.run(t, 6*node.Second)
	check(2, 7*node.Second, 3, 4)
	for i := range 2 {
		if err := s.w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{}); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 10*node.Second)
	s.f.Source.Nodes[2].Functions.Relay = false
	s.f.Source.Nodes[0].ConnectRelays.Nodes = s.f.Source.Nodes[0].ConnectRelays.Nodes[:1]
	s.f.Source.Nodes[2].ConnectRelays = roster.RelaySelection{}
	s.f.Source.Nodes[3].ConnectRelays = roster.RelaySelection{}
	raw, rev := s.publish(t, 2, s.initial)
	advanceRoster(t, s, raw)
	s.run(t, 15*node.Second)
	client := s.w.Engine(s.hosts[0]).(*node.Node)
	if client.Status().Accepted != rev || lsaRoutes(s.w, s.hosts[0], 1)[3].NodeID != 0 {
		t.Fatal("relay removal did not hide the previous author")
	}
	check(3, 16*node.Second, 2, 5)
}
