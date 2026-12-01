package sim

import (
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestRouteReportsFromRelayAndDestination(t *testing.T) {
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		transitEndpoints(f)
		relay := f.Source.Nodes[1].Identity.Ref()
		for _, i := range []int{0, 2} {
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{relay}}
		}
	})
	s.run(t, 4*node.Second)
	request := func(id uint64, reporter, target uint8, until node.Time) wire.RouteReport {
		t.Helper()
		if err := s.w.Control(s.hosts[0], node.Control{Kind: node.ControlRoute, ID: id, Peer: reporter, RouteTarget: target}); err != nil {
			t.Fatal(err)
		}
		s.run(t, until)
		for _, r := range s.w.Responses(s.hosts[0]) {
			if r.ID == id && r.Err == nil {
				return r.Route
			}
		}
		t.Fatalf("missing route reply %d from %d", id, reporter)
		return wire.RouteReport{}
	}
	forward := request(1, 2, 3, 5*node.Second)
	if !forward.Relay || forward.NextHop != 3 || forward.MTU != wire.RouteMTUConfirmed || forward.CostMS == 0 {
		t.Fatalf("bad relay report: %+v", forward)
	}
	back := request(2, 3, 1, 5*node.Second+node.Second/10)
	if back.Relay || back.NextHop != 2 || back.RosterHash != s.initial.Hash || back.Target != 1 {
		t.Fatalf("bad destination report: %+v", back)
	}
	for i := range 2 {
		if err := s.w.SetPath(sessionAddress(i+1), sessionAddress(2-i), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 8*node.Second)
	noRoute := request(3, 2, 3, 9*node.Second)
	if !noRoute.Relay || noRoute.NextHop != 0 || noRoute.Target != 3 {
		t.Fatalf("allowed unreachable target received an unexpected report: %+v", noRoute)
	}
}
