package sim

import (
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestNATRekeyWithOneWayInitiation(t *testing.T) {
	s := newSessionWorldN(t, 72, 2, false, func(f *testnet.Network) {
		for i := range f.Source.Nodes {
			f.Source.Nodes[i].Functions.Relay = false
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{}
		}
		f.Source.Nodes[1].Endpoints[0].Addresses = nil
		src, dst := f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[0].Identity.Ref()
		f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &src}, Destination: roster.Selector{Kind: "node", Node: &dst},
			Rights: roster.Rights{UDP: []roster.Interval{{1, 65535}}}}}
	})
	public := netip.MustParseAddrPort("203.0.113.25:40000")
	if err := s.world.SetNAT(s.hosts[1], sessionAddress(1), public); err != nil {
		t.Fatal(err)
	}
	path := Path{MinDelay: 40 * node.Second / 1000, MaxDelay: 40 * node.Second / 1000}
	if err := s.world.SetPath(public, sessionAddress(0), path); err != nil {
		t.Fatal(err)
	}
	path.LossKind, path.LossPermille = wire.KindInit, 1000
	if err := s.world.SetPath(sessionAddress(0), public, path); err != nil {
		t.Fatal(err)
	}
	request := meshPacket(t, s.policies[1].Service, 2, 1, 64, false)
	reply := meshPacket(t, s.policies[0].Service, 1, 2, 64, false)
	var original uint32
	for tick := 1; tick <= 1800; tick++ {
		at := node.Time(tick) * node.Second / 10
		runSession(t, s, at)
		if len(s.world.Tun(s.hosts[0])) != 0 {
			if err := s.world.InjectTun(s.hosts[0], reply); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.world.InjectTun(s.hosts[1], request); err != nil {
			t.Fatal(err)
		}
		for i, h := range s.hosts {
			s.world.ClearCaptures(h)
			s.sent[i] = nil
		}
		if tick == 10 {
			original = s.link(1).Index
			if original == 0 || !s.link(1).Usable {
				t.Fatal("initial link unavailable")
			}
		}
		if original != 0 {
			link := s.link(1)
			if !link.Usable {
				t.Fatalf("link stopped carrying DATA during rekey at %v: %+v", at, link)
			}
			if link.Index != original {
				t.Logf("laptop rekey completed at %v", at)
				return
			}
		}
	}
	t.Fatalf("laptop did not rekey before its send lifetime ended: home=%+v laptop=%+v", s.link(0), s.link(1))
}
