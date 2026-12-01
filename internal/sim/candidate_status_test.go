package sim

import (
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/testnet"
)

func TestCandidateStatusRetainsOldMTUProofPerAddress(t *testing.T) {
	first, unused := sessionAddress(1), netip.MustParseAddrPort("203.0.113.2:7777")
	s := newRosterWorldWith(t, 2, func(f *testnet.Network) {
		f.Source.Nodes[1].Endpoints[0].Addresses = []netip.AddrPort{first, unused}
	})
	w := s.w
	snapshot := func() []node.CandidateStatus {
		t.Helper()
		w.ClearCaptures(s.hosts[0])
		if err := w.Control(s.hosts[0], node.Control{Kind: node.ControlRoutePlan, ID: 1, Name: "2"}); err != nil {
			t.Fatal(err)
		}
		s.run(t, w.Now())
		replies := w.Responses(s.hosts[0])
		if len(replies) != 1 || replies[0].Err != nil || replies[0].RoutePlan == nil || len(replies[0].RoutePlan.Candidates) != 2 {
			t.Fatalf("missing route plan for two UDP candidates: %+v", replies)
		}
		return replies[0].RoutePlan.Candidates
	}
	before := snapshot()
	if c := before[0]; c.Address != first || !c.Ready || c.NoiseAgeMS == nil || c.FullAgeMS == nil {
		t.Fatalf("initial UDP proof: %+v", c)
	}
	if c := before[1]; c.Address != unused || c.Ready || c.Latest != nil {
		t.Fatalf("an untried address inherited another address's result: %+v", c)
	}
	for i := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{MaxDatagram: 300}); err != nil {
			t.Fatal(err)
		}
	}
	for step := range 28 {
		s.sendData(t, 0)
		s.run(t, w.Now()+node.Second/10)
		if step%10 == 0 {
			w.ClearCaptures(s.hosts[1])
		}
	}
	after := snapshot()
	c := after[0]
	if c.LastFailure == nil || c.LastFailure.Stage != node.ProbeUDPMTU || c.LastFailure.Result != node.ProbeTimeout ||
		c.FullAgeMS == nil || *c.FullAgeMS <= *before[0].FullAgeMS || c.LastFailure.AgeMS >= *c.FullAgeMS {
		t.Fatalf("UDP MTU failure should keep its earlier proof age: %+v", c)
	}
	if c := after[1]; c.Address != unused || c.Latest != nil {
		t.Fatalf("UDP MTU failure was reported for the wrong address: %+v", c)
	}
}
