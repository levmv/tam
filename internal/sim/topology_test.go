package sim

import (
	"slices"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestTopologySnapshotTracksIsolatedPeerAndDisconnect(t *testing.T) {
	// Node 1 = laptop (non-relay), Node 2 = relay-a, Node 3 = relay-b, Node 4 = exit (non-relay).
	// All four advertise UDP endpoints and peer with all relays.
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[1].Functions.Relay = true
		f.Source.Nodes[2].Functions.Relay = true
		f.Source.Nodes[3].Functions.Relay = false
		f.Source.Nodes[3].Functions.Exit = true
		for i := range f.Source.Nodes {
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayAll}
		}
	})
	w := s.w
	sendToExit := func() {
		t.Helper()
		if err := w.InjectTun(s.hosts[0], meshPacket(t, s.f.Service, 1, 4, 64, false)); err != nil {
			t.Fatal(err)
		}
	}
	// Open a direct link between laptop (1) and sina (4) in addition to relay links.
	s.run(t, 4*node.Second)
	sendToExit()
	s.run(t, w.Now()+4*node.Second)

	nextID := uint64(1)
	query := func(c node.Control) Response {
		t.Helper()
		c.ID = nextID
		nextID++
		w.ClearCaptures(s.hosts[0])
		if err := w.Control(s.hosts[0], c); err != nil {
			t.Fatal(err)
		}
		s.run(t, w.Now())
		for _, reply := range w.Responses(s.hosts[0]) {
			if reply.ID == c.ID {
				return reply
			}
		}
		t.Fatalf("missing response to control %d", c.ID)
		return Response{}
	}
	findNode := func(snap *node.TopologySnapshot, id uint8) *node.TopologyNode {
		for i := range snap.Nodes {
			if snap.Nodes[i].NodeID == id {
				return &snap.Nodes[i]
			}
		}
		return nil
	}
	findRoute := func(snap *node.TopologySnapshot, id uint8) *node.TopologyRoute {
		for i := range snap.Routes {
			if snap.Routes[i].Peer == id {
				return &snap.Routes[i]
			}
		}
		return nil
	}
	hasLink := func(tn *node.TopologyNode, peer uint8) bool {
		return tn != nil && slices.ContainsFunc(tn.Links, func(l node.TopologyLink) bool { return l.Peer == peer })
	}

	status := query(node.Control{Kind: node.ControlStatus, Name: "4"})
	if len(status.Peers) != 1 || status.Peers[0].NextHop != 4 {
		t.Fatalf("expected direct route to exit, got %+v", status.Peers)
	}
	before := query(node.Control{Kind: node.ControlTopology, Name: "4"})
	if before.Err != nil || before.Topology == nil {
		t.Fatalf("topology request failed: %+v", before)
	}
	if r := findRoute(before.Topology, 4); r == nil || r.NextHop != 4 || r.Transport != wire.TransportUDP || r.UsableLinks != 1 || !r.Admitted {
		t.Fatalf("expected direct UDP route to exit in TopologySnapshot, got %+v", r)
	}
	if len(before.Topology.Candidates) == 0 || !before.Topology.Candidates[0].Ready {
		t.Fatalf("targeted topology omitted ready local candidate: %+v", before.Topology.Candidates)
	}
	exitBefore := findNode(before.Topology, 4)
	if exitBefore == nil || !exitBefore.HasLSA || !hasLink(exitBefore, 2) || !hasLink(exitBefore, 3) {
		t.Fatalf("exit should have live LSA and mutual links to both relays initially: %+v", exitBefore)
	}

	// Block exit (4) from both relays (2 and 3) while keeping direct laptop (1) <-> exit (4) alive.
	for _, relayIdx := range []int{1, 2} {
		if err := w.SetPath(sessionAddress(3), sessionAddress(relayIdx), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
		if err := w.SetPath(sessionAddress(relayIdx), sessionAddress(3), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	// Keep the direct VPN-like session active past idleReceiveTimeout (75 s) so
	// both relays drop exit from their LSAs while laptop <-> exit stays direct.
	for i := range 90 {
		sendToExit()
		s.run(t, w.Now()+node.Second)
		if i%15 == 0 {
			w.ClearCaptures(s.hosts[3])
		}
	}

	statusAfter := query(node.Control{Kind: node.ControlStatus, Name: "4"})
	if len(statusAfter.Peers) != 1 || statusAfter.Peers[0].NextHop != 4 {
		t.Fatalf("expected exit to stay Direct while isolated from relays, got %+v", statusAfter.Peers)
	}
	after := query(node.Control{Kind: node.ControlTopology})
	if after.Err != nil || after.Topology == nil {
		t.Fatalf("topology request after isolation failed: %+v", after)
	}
	if r := findRoute(after.Topology, 4); r == nil || r.NextHop != 4 || r.Transport != wire.TransportUDP || r.UsableLinks != 1 {
		t.Fatalf("expected direct UDP route after isolation, got %+v", r)
	}
	exitAfter := findNode(after.Topology, 4)
	if exitAfter == nil || !exitAfter.HasLSA || !hasLink(exitAfter, 1) || hasLink(exitAfter, 2) || hasLink(exitAfter, 3) {
		t.Fatalf("isolated exit should only link to laptop in LSA topology: %+v", exitAfter)
	}
	if !hasLink(findNode(after.Topology, 2), 3) || !hasLink(findNode(after.Topology, 1), 2) || !hasLink(findNode(after.Topology, 1), 3) {
		t.Fatalf("relays should remain mutually connected to each other and laptop: %+v", after.Topology.Nodes)
	}

	// Now drop all paths out of laptop (1). Even before the 180 s LSA lifetime
	// expires, ControlTopology must not report stale cached edges touching Self.
	for peerIdx := 1; peerIdx < 4; peerIdx++ {
		if err := w.SetPath(sessionAddress(0), sessionAddress(peerIdx), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
		if err := w.SetPath(sessionAddress(peerIdx), sessionAddress(0), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, w.Now()+85*node.Second)
	disconnected := query(node.Control{Kind: node.ControlTopology})
	if disconnected.Err != nil || disconnected.Topology == nil {
		t.Fatalf("topology request after self disconnect failed: %+v", disconnected)
	}
	if selfNode := findNode(disconnected.Topology, 1); selfNode == nil || len(selfNode.Links) != 0 {
		t.Fatalf("disconnected self still reported stale cached links: %+v", selfNode)
	}
	for _, tn := range disconnected.Topology.Nodes {
		if hasLink(&tn, 1) {
			t.Fatalf("peer %d still reported a stale edge to disconnected self: %+v", tn.NodeID, tn)
		}
	}

	// Importing a newer roster while isolated must keep Self's TopologyNode.Revision
	// at its actually signed LSA revision (rev 1), while TopologySnapshot.Revision
	// reflects the newly accepted roster (rev 2).
	s.f.Source.Nodes[0].Name = "laptop-renamed"
	raw, rev2 := s.publish(t, 2, s.initial)
	if _, err := w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, w.Now()+2*node.Second)
	afterImport := query(node.Control{Kind: node.ControlTopology})
	if afterImport.Err != nil || afterImport.Topology == nil {
		t.Fatalf("topology request after isolated roster import failed: %+v", afterImport)
	}
	if afterImport.Topology.Revision != rev2 {
		t.Fatalf("snapshot revision = %+v, want %+v", afterImport.Topology.Revision, rev2)
	}
	selfAfterImport := findNode(afterImport.Topology, 1)
	if selfAfterImport == nil || !selfAfterImport.HasLSA || selfAfterImport.Revision != s.initial {
		t.Fatalf("isolated self LSA revision should stay at signed revision %+v, got %+v", s.initial, selfAfterImport)
	}
}

func TestTopologySnapshotTransitRelayAndUnpublishedSelf(t *testing.T) {
	// Chain: 1 (laptop, non-relay) <-> 2 (relay-a) <-> 3 (relay-b) <-> 4 (leaf, non-relay).
	// Restrict grants to 1 <-> 4 so laptop (1) has no session admission to
	// transit relay 3 (3 is absent from Status.Peers) yet reaches 3 and 4 via 2.
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[1].Functions.Relay = true
		f.Source.Nodes[2].Functions.Relay = true
		f.Source.Nodes[3].Functions.Relay = false
		f.Source.Nodes[0].Endpoints[0].Addresses = nil
		f.Source.Nodes[3].Endpoints[0].Addresses = nil
		f.Source.Nodes[0].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[1].Identity.Ref()}}
		f.Source.Nodes[1].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[2].Identity.Ref()}}
		f.Source.Nodes[2].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[1].Identity.Ref()}}
		f.Source.Nodes[3].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[2].Identity.Ref()}}
		f.Source.Groups[1].Members = nil
		n1 := f.Source.Nodes[0].Identity.Ref()
		n4 := f.Source.Nodes[3].Identity.Ref()
		f.Source.Rules = []roster.Rule{{
			Source:      roster.Selector{Kind: "node", Node: &n1},
			Destination: roster.Selector{Kind: "node", Node: &n4},
			Rights:      roster.Rights{Echo: true},
		}}
	})
	s.run(t, 6*node.Second)
	if err := s.w.Control(s.hosts[0], node.Control{Kind: node.ControlStatus, ID: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Control(s.hosts[0], node.Control{Kind: node.ControlTopology, ID: 2}); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now())
	var statusResp, topoResp Response
	for _, reply := range s.w.Responses(s.hosts[0]) {
		switch reply.ID {
		case 1:
			statusResp = reply
		case 2:
			topoResp = reply
		}
	}
	if slices.ContainsFunc(statusResp.Peers, func(p node.PeerStatus) bool { return p.ID == 3 }) {
		t.Fatalf("expected transit relay 3 to be absent from Status.Peers: %+v", statusResp.Peers)
	}
	if topoResp.Err != nil || topoResp.Topology == nil {
		t.Fatalf("unexpected topology response: %+v", topoResp)
	}
	topo := topoResp.Topology
	wantRoutes := []node.TopologyRoute{
		{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
		{Peer: 3, NextHop: 2, UsableLinks: 0, Admitted: false},
		{Peer: 4, NextHop: 2, UsableLinks: 0, Admitted: true},
	}
	if !slices.Equal(topo.Routes, wantRoutes) {
		t.Fatalf("routes = %+v, want %+v", topo.Routes, wantRoutes)
	}
	hasEdge := func(from, to uint8) bool {
		for _, tn := range topo.Nodes {
			if tn.NodeID == from && tn.HasLSA {
				return slices.ContainsFunc(tn.Links, func(l node.TopologyLink) bool { return l.Peer == to })
			}
		}
		return false
	}
	for _, edge := range [][2]uint8{{1, 2}, {2, 1}, {2, 3}, {3, 2}, {3, 4}, {4, 3}} {
		if !hasEdge(edge[0], edge[1]) {
			t.Fatalf("missing mutual edge %d -> %d in topology snapshot: %+v", edge[0], edge[1], topo.Nodes)
		}
	}

	// An isolated node that has never established any link must expose Self
	// with HasLSA=false and an empty Revision rather than claiming a published LSA.
	isolated := newRosterWorldWith(t, 2, func(f *testnet.Network) {
		f.Source.Nodes[0].Functions.Relay = false
		f.Source.Nodes[1].Functions.Relay = true
		f.Source.Nodes[0].ConnectRelays = roster.RelaySelection{Mode: roster.RelayNone}
		f.Source.Nodes[1].ConnectRelays = roster.RelaySelection{Mode: roster.RelayNone}
	})
	isolated.run(t, 2*node.Second)
	if err := isolated.w.Control(isolated.hosts[0], node.Control{Kind: node.ControlTopology, ID: 1}); err != nil {
		t.Fatal(err)
	}
	isolated.run(t, isolated.w.Now())
	isoReplies := isolated.w.Responses(isolated.hosts[0])
	if len(isoReplies) != 1 || isoReplies[0].Err != nil || isoReplies[0].Topology == nil {
		t.Fatalf("isolated topology failed: %+v", isoReplies)
	}
	if len(isoReplies[0].Topology.Nodes) != 1 || isoReplies[0].Topology.Nodes[0].NodeID != 1 ||
		isoReplies[0].Topology.Nodes[0].HasLSA || isoReplies[0].Topology.Nodes[0].Revision.Version != 0 {
		t.Fatalf("isolated self should have HasLSA=false and empty revision: %+v", isoReplies[0].Topology.Nodes)
	}
}
