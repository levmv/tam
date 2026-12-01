package node

import (
	"bytes"
	"slices"
	"testing"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/routing"
	"tam/internal/wire"
)

func signedLSA(t *testing.T, n *Node, key *keys.Node, origin uint8, rev roster.Revision, epoch, seq uint64, neighbors ...wire.LSANeighbor) []byte {
	t.Helper()
	var raw [wire.MaxLSASize]byte
	lsa := wire.LSA{Origin: origin, RosterVersion: rev.Version, RosterHash: rev.Hash, BootEpoch: epoch, Sequence: seq, Neighbors: neighbors}
	size, err := routing.SignLSA(raw[:], lsa, n.sessions.pins.NetID, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw[:size]
}

func TestLSAFreshnessAndAdmission(t *testing.T) {
	env, fixture := nodePolicy(t, 3, 0)
	n := bootRosterNode(t, env)
	x := n.sessions.lsa
	rev := env.Policy.Revision
	p2, p3 := n.sessions.peers[2], n.sessions.peers[3]
	p3.lsa = &lsaPeer{ready: true}

	want := signedLSA(t, n, fixture.Nodes[1], 2, rev, 5, 100)
	forged := signedLSA(t, n, fixture.Nodes[2], 2, rev, 5, 100)
	x.receive(p2, forged)
	if x.slots[2] != nil || n.status.Counters.Authentication != 1 {
		t.Fatal("accepted an LSA signed with another author's key")
	}
	x.receive(p2, want)
	if !bytes.Equal(x.slots[2].record.raw, want) || !p3.lsa.pending.has(2) || !p3.lsa.repeats.has(2) {
		t.Fatal("first body was not queued for two sends at the relay")
	}
	p3.lsa.pending.remove(2)
	p3.lsa.repeats.remove(2)
	graph := n.LinkStateGraph()
	n.now = Second
	x.receive(p2, want)
	if x.slots[2].record.expires != lsaLifetime || p3.lsa.pending.has(2) || p3.lsa.repeats.has(2) || n.LinkStateGraph() != graph {
		t.Fatal("duplicate changed freshness, graph or flood")
	}
	x.receive(p2, signedLSA(t, n, fixture.Nodes[1], 2, rev, 5, 101))
	if x.slots[2].record.expires != lsaLifetime+Second || n.LinkStateGraph() != graph ||
		!p3.lsa.pending.has(2) || p3.lsa.repeats.has(2) {
		t.Fatal("unchanged refresh did not leave the graph intact and queue a single send")
	}
	n.now = lsaLifetime + Second
	var out []Action
	x.drive(&out)
	x.receive(p2, signedLSA(t, n, fixture.Nodes[1], 2, rev, 5, 101))
	if x.slots[2].record.raw != nil || !x.slots[2].seen {
		t.Fatal("late duplicate revived an expired LSA")
	}
	x.receive(p2, signedLSA(t, n, fixture.Nodes[1], 2, rev, 6, 1, wire.LSANeighbor{NodeID: 19, CostMS: 1}))
	if x.slots[2].epoch != 5 || n.status.Counters.InvalidPacket != 1 {
		t.Fatal("accepted a nonexistent neighbor in the installed revision")
	}
	x.receive(p2, signedLSA(t, n, fixture.Nodes[1], 2, rev, 6, 1))
	if x.slots[2].epoch != 6 || x.slots[2].seq != 1 {
		t.Fatal("greater boot epoch did not start a new sequence")
	}

	policy := *env.Policy
	policy.View.Peers = slices.Clone(policy.View.Peers)
	for i := range policy.View.Peers {
		if policy.View.Peers[i].Identity.NodeID == 2 {
			policy.View.Peers[i].Relay = false
		}
	}
	x.install(&policy)
	x.receive(p2, signedLSA(t, n, fixture.Nodes[2], 3, rev, 3, 1))
	if x.slots[3] != nil || n.status.Counters.Denied != 1 {
		t.Fatal("accepted another author's LSA from an ordinary peer")
	}
	replacement := keys.DeriveNode([32]byte{40})
	defer replacement.Close()
	for i := range policy.View.Peers {
		if policy.View.Peers[i].Identity.NodeID == 2 {
			policy.View.Peers[i].Identity.SignPublic = replacement.SignPublic()
		}
	}
	x.install(&policy)
	x.receive(p2, signedLSA(t, n, fixture.Nodes[1], 2, rev, 7, 1))
	if x.slots[2] != nil || n.status.Counters.Authentication != 2 {
		t.Fatal("rotating the author key retained the old body or admitted the old key")
	}
	x.receive(p2, signedLSA(t, n, replacement, 2, rev, 1, 1))
	if !x.slots[2].seen || x.slots[2].epoch != 1 {
		t.Fatal("a replacement key inherited the old author's watermark")
	}
	policy.View.LSAAuthors = []uint8{3}
	x.install(&policy)
	if x.slots[2] != nil || x.live.has(2) || x.toPeer(p2, 2) {
		t.Fatal("author removal left stale routing state")
	}
}

func TestLSARosterLookupCoalescesPendingAuthors(t *testing.T) {
	env, fixture := nodePolicy(t, 4, 0)
	n := bootRosterNode(t, env)
	x, peer := n.sessions.lsa, n.sessions.peers[2]
	known := roster.Revision{Version: 2, Hash: roster.Key{11}}
	falseVersion := roster.Revision{Version: 3, Hash: known.Hash}
	unknown := roster.Revision{Version: 3, Hash: roster.Key{12}}
	x.receive(peer, signedLSA(t, n, fixture.Nodes[1], 2, known, 1, 1))
	x.receive(peer, signedLSA(t, n, fixture.Nodes[2], 3, falseVersion, 1, 1))
	x.receive(peer, signedLSA(t, n, fixture.Nodes[3], 4, unknown, 1, 1, wire.LSANeighbor{NodeID: 19, CostMS: 1}))
	if x.live != (lsaSet{}) {
		t.Fatal("installed a body before checking its roster hash")
	}
	var out []Action
	x.driveLookup(&out)
	x.driveLookup(&out)
	if len(out) != 1 || out[0].Roster.Kind != rostersync.LookupRevision || out[0].Roster.Revision != known {
		t.Fatalf("expected one lookup for both authors, got %+v", out)
	}
	n.Handle(0, Event{Kind: RosterDone, Op: out[0].Op, Roster: &rostersync.Result{Version: known.Version}}, &out)
	if !x.live.has(2) || x.slots[3].seen || peer.lsaRosterHint != (roster.Revision{}) {
		t.Fatal("known hash did not require the matching version")
	}
	n.now = Second
	out = nil
	x.driveLookup(&out)
	if len(out) != 1 || out[0].Roster.Revision != unknown {
		t.Fatalf("expected lookup of the other revision, got %+v", out)
	}
	out = out[:1]
	n.Handle(n.now, Event{Kind: RosterDone, Op: out[0].Op}, &out)
	if !x.live.has(4) || peer.lsaRosterHint != unknown || peer.rosterHint != (roster.Revision{}) || x.lookingUp != 0 {
		t.Fatal("unknown hash did not retain its LSA and ask the delivering relay for the roster")
	}
	n.Handle(n.now+1, Event{Kind: Tick}, &out)
	found := false
	for _, v := range n.roster.receivers {
		found = found || v != nil && v.revision == unknown && v.peer == peer
	}
	if !found {
		t.Fatal("LSA hint did not start a roster receive")
	}
	for _, a := range out {
		if a.Kind == Send {
			a.Packet.Buffer.Release()
		}
	}
}

func TestLSAPublishBurstsNeighborChangesAndCoolsCostJitter(t *testing.T) {
	env, _ := nodePolicy(t, 4, 0)
	n := bootRosterNode(t, env)
	e := n.sessions
	x := e.lsa
	rev := env.Policy.Revision
	makeUsable := func(id uint8, rtt Time) *linkGeneration {
		p := e.peers[id]
		l := p.links[0]
		g := &linkGeneration{
			index:          uint32(id),
			born:           n.now,
			removeAt:       Never,
			addressOK:      true,
			mtuOK:          true,
			rtt:            rtt,
			remoteRevision: rev,
		}
		l.current = g
		l.down = false
		return g
	}

	g2 := makeUsable(2, 10*Second/1000)
	x.publish(rev)
	if got := x.slots[1].record; got.Sequence != 1 || len(got.Neighbors) != 1 || got.Neighbors[0].NodeID != 2 {
		t.Fatalf("first neighbor publish = %+v", got)
	}

	// Adding another live neighbor coalesces briefly (100 ms) instead of
	// stalling a full second.
	n.now += 10 * Second / 1000
	makeUsable(3, 20*Second/1000)
	x.publish(rev)
	if got := x.slots[1].record; got.Sequence != 1 {
		t.Fatalf("second neighbor publish bypassed coalescing window: seq=%d", got.Sequence)
	}
	n.now = After(x.published, lsaNeighborCooldown)
	x.publish(rev)
	if got := x.slots[1].record; got.Sequence != 2 || len(got.Neighbors) != 2 || got.Neighbors[1].NodeID != 3 {
		t.Fatalf("second neighbor publish stalled past 100ms: %+v", got)
	}

	// Cost-only changes still honor the 1-second cooldown to dampen jitter.
	n.now += lsaNeighborCooldown
	g2.rtt = 50 * Second / 1000
	x.publish(rev)
	if got := x.slots[1].record; got.Sequence != 2 {
		t.Fatalf("cost-only update bypassed 1s cooldown: seq=%d", got.Sequence)
	}
	n.now = After(x.published, Second)
	x.publish(rev)
	if got := x.slots[1].record; got.Sequence != 3 || got.Neighbors[0].CostMS != 50 {
		t.Fatalf("cost-only update did not publish after cooldown: %+v", got)
	}
}
