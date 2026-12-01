package sim

import (
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/routing"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func lsaRoutes(w *World, host HostID, self uint8) routing.Table {
	n := w.Engine(host).(*node.Node)
	var reachable [256]bool
	for id := 1; id <= 254; id++ {
		reachable[id] = n.Link(uint8(id), false).Usable || n.Link(uint8(id), true).Usable
	}
	return n.LinkStateGraph().Routes(self, reachable, nil)
}

func TestLSAExchangeThroughRelay(t *testing.T) {
	direct := func(src, dst roster.Identity) roster.Rule {
		from, to := src.Ref(), dst.Ref()
		return roster.Rule{Source: roster.Selector{Kind: "node", Node: &from},
			Destination: roster.Selector{Kind: "node", Node: &to}, Rights: roster.Rights{TCP: []roster.Interval{{443, 443}}}}
	}
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		for i := range f.Source.Nodes {
			f.Source.Nodes[i].Functions.Relay = i == 1
		}
		f.Source.Rules = []roster.Rule{direct(f.Source.Nodes[0].Identity, f.Source.Nodes[2].Identity)}
	})
	s.run(t, 5*node.Second)
	relay := lsaRoutes(s.w, s.hosts[1], 2)
	client := lsaRoutes(s.w, s.hosts[0], 1)
	if relay[4].NodeID != 4 || client[3].NodeID != 2 || client[4].NodeID != 0 {
		t.Fatalf("unexpected routes: relay to 4 = %+v, client to 3/4 = %+v / %+v", relay[4], client[3], client[4])
	}
	if n := s.w.Engine(s.hosts[0]).(*node.Node); n.Link(3, false).Confirmed {
		t.Fatal("the route was learned alongside a direct link")
	}

	s.f.Source.Rules = append(s.f.Source.Rules, direct(s.f.Source.Nodes[0].Identity, s.f.Source.Nodes[3].Identity))
	raw, revision := s.publish(t, 2, s.initial)
	advanceRoster(t, s, raw)
	s.run(t, 20*node.Second)
	client = lsaRoutes(s.w, s.hosts[0], 1)
	if s.status(0).Accepted != revision || client[4].NodeID != 2 {
		t.Fatalf("newly visible LSA did not synchronize: revision = %v, route = %+v", s.status(0).Accepted, client[4])
	}

	s.f.Source.Rules = s.f.Source.Rules[:1]
	raw, revision = s.publish(t, 3, revision)
	advanceRoster(t, s, raw)
	s.run(t, 21*node.Second)
	client = lsaRoutes(s.w, s.hosts[0], 1)
	if s.status(0).Accepted != revision || client[3].NodeID != 2 || client[4].NodeID != 0 {
		t.Fatalf("updated visibility did not remove the route: revision = %v, routes = %+v / %+v", s.status(0).Accepted, client[3], client[4])
	}
}

func TestLSARecoversFromStartupLoss(t *testing.T) {
	// Stop right after initial links confirm, before the 100 ms neighbor-change
	// coalescing window publishes the first non-empty topology LSA.
	s := startRosterWorldWith(t, 3, node.Second/20, func(f *testnet.Network) {
		transitEndpoints(f)
		relay := f.Source.Nodes[1].Identity.Ref()
		for _, i := range []int{0, 2} {
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{relay}}
		}
	})
	// Lose the first topology announcement from the destination to its relay.
	target, relay := sessionAddress(2), sessionAddress(1)
	if err := s.w.SetPath(target, relay, Path{LossPermille: 1000, LossKind: wire.KindData}); err != nil {
		t.Fatal(err)
	}
	s.run(t, node.Second/5)
	if route := lsaRoutes(s.w, s.hosts[0], 1)[3]; route.NodeID != 0 {
		t.Fatalf("the route was learned during the loss window: %+v", route)
	}
	if err := s.w.SetPath(target, relay, Path{}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 2*node.Second)
	if route := lsaRoutes(s.w, s.hosts[0], 1)[3]; route.NodeID != 2 {
		t.Fatalf("the relay route did not recover after startup loss: %+v", route)
	}
}
