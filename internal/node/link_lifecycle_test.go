package node

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/session/noise"
	"tam/internal/wire"
)

func unitPathCandidate(t testing.TB) (*Node, *noise.Keys, *linkState, *pathCheck) {
	t.Helper()
	n, keys, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, keys, l)
	body := make([]byte, wire.ProbeHeaderSize)
	_, err := wire.EncodeProbe(body, wire.Probe{ID: 123, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash)}, false)
	if err != nil {
		t.Fatal(err)
	}
	var out []Action
	remote := netip.MustParseAddrPort("203.0.113.51:9999")
	injectLink(n, 0, unitAddress(0), remote, remoteLinkFrame(t, keys, l.current.index, wire.TypeProbe, body), &out)
	releaseActions(out)
	if l.paths[0] == nil {
		t.Fatal("missing path candidate")
	}
	return n, keys, l, l.paths[0]
}

func TestLinkPathRandomFailureDoesNotLeaveDueTimer(t *testing.T) {
	n, keys, l, c := unitPathCandidate(t)
	n.env.Rand = bytes.NewReader(nil)
	var out []Action
	injectLink(n, 0, unitAddress(0), c.remote, remoteLinkFrame(t, keys, l.current.index, wire.TypePathResponse, c.token[:]), &out)
	defer releaseActions(out)
	if n.NextDeadline() <= n.now || n.sessions.pathCount != 0 {
		t.Fatal("failed probe allocation left a path check or a due timer", n.NextDeadline(), n.sessions.pathCount)
	}
}

func TestLinkReceiveOnlyKeysDoNotSchedulePathChecks(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	n.sessions.initStopped = true
	body := make([]byte, wire.ProbeHeaderSize)
	_, _ = wire.EncodeProbe(body, wire.Probe{ID: 123, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash)}, false)
	var out []Action
	remote := netip.MustParseAddrPort("203.0.113.52:9999")
	injectLink(n, sendLifetime, unitAddress(0), remote, remoteLinkFrame(t, keys, l.current.index, wire.TypeProbe, body), &out)
	releaseActions(out)
	out = nil
	n.Handle(After(sendLifetime, localRetry), Event{Kind: Tick}, &out)
	defer releaseActions(out)
	if n.sessions.pathCount != 0 || n.NextDeadline() <= n.now {
		t.Fatal("receive-only keys left an unsendable path check", n.sessions.pathCount, n.NextDeadline(), n.now)
	}
}

func TestLinkCandidateWriteFailurePreservesWorkingPath(t *testing.T) {
	n, keys, l, c := unitPathCandidate(t)
	var out []Action
	injectLink(n, 0, unitAddress(0), c.remote, remoteLinkFrame(t, keys, l.current.index, wire.TypePathResponse, c.token[:]), &out)
	var op OpID
	for _, a := range out {
		if a.Kind == Send && a.Packet.Remote == c.remote && a.Packet.Buffer.Len() == wire.MaxLinkMessage {
			op = a.Op
		}
	}
	releaseActions(out)
	out = nil
	if op.Seq == 0 {
		t.Fatal("missing candidate MTU write")
	}
	n.Handle(0, Event{Kind: SendDone, Op: op, Err: io.ErrClosedPipe}, &out)
	defer releaseActions(out)
	if !n.sessions.usable(l) || l.current.endpoint != unitAddress(1) || l.pending != nil || n.sessions.pathCount != 0 {
		t.Fatal("candidate failure disturbed the working path", l.down, l.pending != nil, n.sessions.pathCount)
	}
}

func TestLinkListenerChangeResetsRecoveryBackoff(t *testing.T) {
	env, _ := nodePolicy(t, 2, 0)
	n, out := bootNode(t, env)
	releaseActions(out)
	out = nil
	l := n.sessions.peers[2].links[0]
	n.sessions.cancel(l, false)
	l.retryAt, l.slowStep = 3600*Second, 7
	policy := *env.Policy
	policy.Revision.Version++
	policy.View.Self.Endpoints = append([]roster.Endpoint(nil), policy.View.Self.Endpoints...)
	policy.View.Self.Endpoints[0].Listen = netip.MustParseAddrPort("0.0.0.0:8888")
	n.Handle(Second, Event{Kind: PolicyChanged, Policy: &policy}, &out)
	defer releaseActions(out)
	if n.Status().SessionErr != nil || l.pending == nil || l.slowStep != 0 {
		t.Fatal("listener change retained an obsolete backoff", n.Status().SessionErr, l.pending != nil, l.retryAt)
	}
}

func TestDirectRetryWhileUsingRelay(t *testing.T) {
	const longRetry = 3600 * Second
	e := sessionEngine{node: &Node{}, self: 1, policy: &Policy{}, routes: &meshRoutes{}}
	e.outgoing = newBucket(linkInitBurst, linkInitRate, 0)
	ready := func(p *peerState) *linkState {
		return &linkState{peer: p, current: &linkGeneration{
			addressOK: true, mtuOK: true, remoteRevision: Revision{Version: 1},
			nextMTU: Never, nextProbe: Never,
		}}
	}
	e.routes.links[2] = ready(&peerState{identity: roster.Identity{NodeID: 2}})
	e.routes.table[3].NodeID = 2
	p := e.newPeer(roster.Identity{NodeID: 3})
	e.peers[3] = p
	p.e2e = &e2eSession{current: &e2eGeneration{}}
	l := &linkState{peer: p, addresses: []netip.AddrPort{unitAddress(2)}, retryAt: longRetry}
	p.links[0] = l

	var out []Action
	e.demand(3)
	e.drive(&out)
	if e.linkInitAt(l) != longRetry {
		t.Fatal("background link demand shortened the retry")
	}
	e.demandE2E(p)
	e.drive(&out)
	e.node.now = Second
	e.demandE2E(p)
	e.drive(&out)
	if at := e.linkInitAt(l); at != 60*Second {
		t.Fatalf("active traffic via relay: retry at %d seconds", at/Second)
	}
	// A second transport can already work before the route catches up.
	p.links[1] = ready(p)
	l.retryAt = longRetry
	e.drive(&out)
	if e.linkInitAt(l) != longRetry {
		t.Fatal("working direct transport did not preserve the slow retry")
	}
}

func TestLinkRejectedAcceptedPolicyDisablesSessions(t *testing.T) {
	for _, invalid := range []string{"service", "network", "view"} {
		t.Run(invalid, func(t *testing.T) {
			n, _, _ := confirmedUnitLink(t)
			accepted := n.sessions.policy
			policy := *accepted
			switch invalid {
			case "service":
				policy.Service.NetPublic = roster.Key{}
			case "network":
				policy.Service.IPv4 = netip.MustParsePrefix("192.0.2.0/24")
				if err := roster.ValidateService(policy.Service); err != nil {
					t.Fatal(err)
				}
			case "view":
				policy.View.Self.Name = ""
			}
			var out []Action
			n.Handle(0, Event{Kind: PolicyChanged, Policy: &policy}, &out)
			defer func() { releaseActions(out) }()
			if n.Status().SessionErr == nil || n.sessions.policy != nil || len(n.sessions.linkIndices) != 0 || n.Status().Links != 0 || len(out) != 0 {
				t.Fatal("invalid accepted policy retained session state", n.Status())
			}
			n.Handle(0, Event{Kind: PolicyChanged, Policy: accepted}, &out)
			if len(out) != 0 || n.Status().Phase != Starting {
				t.Fatal("reenabled identity bypassed the boot-epoch barrier")
			}
			n.Handle(0, Event{Kind: Tick}, &out)
			if len(out) != 1 || out[0].Kind != Persist || out[0].Records.BootEpoch != 2 {
				t.Fatal("reenabling did not persist the next boot epoch first")
			}
			op := out[0].Op
			out = nil
			n.Handle(0, Event{Kind: StorageDone, Op: op}, &out)
			if n.Status().BootEpoch != 2 || len(out) != 1 || out[0].Kind != Send {
				t.Fatal("durably reenabled identity did not restart its sessions")
			}
		})
	}
}

func confirmUnitMTU(t testing.TB, n *Node, keys *noise.Keys, l *linkState) {
	t.Helper()
	p := l.current.mtu[0]
	body := make([]byte, wire.ProbeHeaderSize+wire.MTUProbePadding)
	_, err := wire.EncodeProbe(body, wire.Probe{ID: p.id, Stamp: p.stamp, Flags: wire.ProbeFlagMTU, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash), Observed: unitAddress(0), Padding: make([]byte, wire.MTUProbePadding)}, true)
	if err != nil {
		t.Fatal(err)
	}
	var out []Action
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, keys, l.current.index, wire.TypeProbeReply, body), &out)
	releaseActions(out)
	if !n.sessions.usable(l) {
		t.Fatal("unit link did not pass its full MTU check")
	}
}

func TestUDPProbeRetriesAfterLocalQueueDrop(t *testing.T) {
	const retry = 25 * Second / 1000
	for _, tc := range []struct {
		name    string
		flags   uint8
		purpose sendPurpose
	}{
		{"ordinary", 0, sendOrdinary},
		{"full MTU", wire.ProbeFlagMTU, sendMTU},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, keys, l := confirmedUnitLink(t)
			confirmUnitMTU(t, n, keys, l)
			e, g := n.sessions, l.current
			g.nextProbe, g.nextMTU = Never, Never
			p := &g.ordinary
			if tc.purpose == sendMTU {
				p = &g.mtu[1]
			}
			*p = e.newProbe(tc.flags, g.endpoint, g.local)
			id := p.id
			var out []Action
			e.sendProbe(l, g, p, tc.purpose, 0, &out)
			if len(out) != 1 || !p.inFlight {
				releaseActions(out)
				t.Fatal("missing UDP probe write")
			}
			op := out[0].Op
			releaseActions(out)
			out = nil
			n.Handle(0, Event{Kind: SendDone, Op: op, Err: ErrBusy}, &out)
			releaseActions(out)
			out = nil
			if !e.usable(l) || l.current != g {
				t.Fatal("local UDP queue drop took the working link down")
			}
			if p.id != id || p.inFlight || p.sent || p.deadline != Never || n.NextDeadline() != retry {
				t.Fatal("queue drop did not leave an unsent probe with a retry deadline", *p, n.NextDeadline())
			}
			n.Handle(retry, Event{Kind: Tick}, &out)
			defer releaseActions(out)
			if !p.inFlight || p.id != id || len(out) != 1 || out[0].Op == op {
				t.Fatal("UDP probe was not retried with a fresh operation")
			}
		})
	}
}

func TestUDPFullProbeSizeFailurePreservesConfirmedPath(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, keys, l)
	e, g := n.sessions, l.current
	g.nextProbe, g.nextMTU = Never, Never
	g.mtu[1] = e.newProbe(wire.ProbeFlagMTU, g.endpoint, g.local)
	var out []Action
	e.sendProbe(l, g, &g.mtu[1], sendMTU, 0, &out)
	if len(out) != 1 {
		releaseActions(out)
		t.Fatal("missing full MTU probe")
	}
	op := out[0].Op
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: op, Err: ErrDatagramTooLarge}, &out)
	defer func() { releaseActions(out) }()
	if !e.pathConfirmed(l) || e.usable(l) {
		t.Fatal("size failure should preserve the confirmed path and withdraw DATA eligibility")
	}
	if probes := probesFromActions(t, keys, out); len(probes) != 1 || probes[0].Flags != 0 {
		t.Fatal("expected a short probe after the size failure", probes)
	}
	if failure := l.candidate(g.endpoint).failure; failure.stage != ProbeUDPMTU || failure.result != ProbeTooLarge {
		t.Fatal("missing MTU diagnostic", failure)
	}
	if g.mtuBackoff != 1 || g.nextMTU < 9*Second/10 || g.nextMTU > Second {
		t.Fatal("local MTU rejection did not schedule a delayed retry", g.mtuBackoff, g.nextMTU)
	}
	releaseActions(out)
	out = nil
	n.Handle(n.now, Event{Kind: NetworkChanged}, &out)
	if probes := probesFromActions(t, keys, out); g.mtuBackoff != 0 || len(probes) != 1 || probes[0].Flags != wire.ProbeFlagMTU {
		t.Fatal("network change should start a fresh full MTU check immediately", probes)
	}
}

func TestLinkLivenessDeadlineIsInclusive(t *testing.T) {
	for _, active := range []bool{false, true} {
		n, keys, l := confirmedUnitLink(t)
		confirmUnitMTU(t, n, keys, l)
		n.sessions.initStopped = true
		var out []Action
		if active {
			n.Handle(0, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
			releaseActions(out)
			out = nil
		}
		deadline := n.sessions.livenessDeadline(l, l.current)
		wantDeadline := 75 * Second
		if active {
			wantDeadline = 700 * Second / 1000
		}
		if deadline != wantDeadline {
			t.Fatalf("UDP liveness deadline %v, want %v (active=%v)", deadline, wantDeadline, active)
		}
		before := l.current.packetsReceived
		body := make([]byte, wire.ProbeHeaderSize)
		_, _ = wire.EncodeProbe(body, wire.Probe{ID: 321, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash)}, false)
		injectLink(n, deadline, unitAddress(0), unitAddress(1), remoteLinkFrame(t, keys, l.current.index, wire.TypeProbe, body), &out)
		releaseActions(out)
		if !l.down || l.current == nil || l.current.packetsReceived != before+1 || l.lastReceive != deadline {
			t.Fatal("liveness expiry did not preserve receive keys and authenticate the boundary packet")
		}
	}
}

func TestColdCandidateSharesINITBudgetWithRekeys(t *testing.T) {
	n, keys, udp := confirmedUnitLink(t)
	confirmUnitMTU(t, n, keys, udp)
	p := udp.peer
	p.linkOutgoing, p.initCursor, p.nextCold = newBucket(1, 1, 0), 0, 0
	udp.current.rekeyAt, udp.current.nextProbe, udp.current.nextMTU = 0, Never, Never

	local := netip.MustParseAddrPort("[2001:db8::1]:7777")
	remote := netip.MustParseAddrPort("[2001:db8::2]:7777")
	udp6 := &linkState{peer: p, slot: 1, family: 1, local: local, addresses: []netip.AddrPort{remote},
		current: &linkGeneration{endpoint: remote, local: local, addressOK: true, mtuOK: true,
			remoteRevision: udp.current.remoteRevision, nextProbe: Never, nextMTU: Never}}
	tcp := &linkState{peer: p, slot: tcpSlot, dial: roster.DialEndpoint{Profile: roster.TCP}, addresses: []netip.AddrPort{unitAddress(1)}}
	p.links[1], p.links[tcpSlot] = udp6, tcp

	for i, want := range []*linkState{udp, udp6, tcp} {
		at := Time(i) * Second
		var out []Action
		n.Handle(at, Event{Kind: Tick}, &out)
		var init OpID
		for _, a := range out {
			if s := n.sessions.linkSends[a.Op]; s.purpose == sendInit {
				if init.Seq != 0 || s.link != want {
					releaseActions(out)
					t.Fatalf("unexpected INIT at %ds for slot %d", i, s.link.slot)
				}
				init = a.Op
			}
		}
		releaseActions(out)
		if init.Seq == 0 {
			t.Fatalf("slot %d did not get its INIT budget at %ds", want.slot, i)
		}
		out = nil
		n.Handle(at, Event{Kind: SendDone, Op: init, At: at}, &out)
		releaseActions(out)
	}
}

func TestLinkCancelledResponseStillAccountsActualWritePacing(t *testing.T) {
	env, f := nodePolicy(t, 2, 1)
	n, out := bootNode(t, env)
	releaseActions(out)
	out = nil
	first := forgedInit(t, f, 0, 1, 1, 1, 700, 71)
	injectLink(n, 0, unitAddress(1), unitAddress(0), first, &out)
	oldOp := out[0].Op
	releaseActions(out)
	out = nil
	second := forgedInit(t, f, 0, 1, 1, 2, 701, 72)
	injectLink(n, Second/2, unitAddress(1), unitAddress(0), second, &out)
	newOp := out[0].Op
	response := bytes.Clone(out[0].Packet.Buffer.Bytes())
	releaseActions(out)
	out = nil
	n.Handle(Second/2, Event{Kind: SendDone, Op: newOp, At: Second / 2}, &out)
	p := n.sessions.peers[1]
	a := p.links[0].pending
	deadline := a.deadline
	injectLink(n, 2*Second, unitAddress(1), unitAddress(0), second, &out)
	if len(out) != 0 || p.responsePending != 1 {
		t.Fatal("cached response ignored an older write still queued in the adapter")
	}
	n.Handle(2*Second, Event{Kind: SendDone, Op: oldOp, At: 2 * Second}, &out)
	injectLink(n, Second*5/2, unitAddress(1), unitAddress(0), second, &out)
	if len(out) != 0 || p.responsePending != 0 || a.deadline != deadline {
		t.Fatal("late old completion changed the new attempt or its pacing")
	}
	injectLink(n, 3*Second, unitAddress(1), unitAddress(0), second, &out)
	defer releaseActions(out)
	if len(out) != 1 || !bytes.Equal(out[0].Packet.Buffer.Bytes(), response) || p.links[0].pending != a || a.deadline != deadline {
		t.Fatal("cached response did not resume at the actual-write boundary")
	}
}

func TestTCPCompletionIsScopedToItsConnection(t *testing.T) {
	old := NewAcceptedTCP(unitAddress(0))
	old.Close()
	current := NewAcceptedTCP(unitAddress(0))
	a := &linkAttempt{id: 2}
	p := &peerState{responsePending: 1}
	l := &linkState{peer: p, slot: tcpSlot, stream: current, pending: a}
	op := OpID{Instance: 1, Seq: 1}
	e := sessionEngine{node: &Node{now: Second}, linkSends: map[OpID]linkSend{
		op: {link: l, stream: old, attempt: 1, purpose: sendResponse},
	}}
	e.sent(Event{Kind: SendDone, Op: op, At: Second})
	if p.responsePending != 0 || p.lastResponse != 0 || a.sent {
		t.Fatal("closed stream affected the current connection after releasing its send slot")
	}
	e.linkSends[op] = linkSend{link: l, stream: current, attempt: a.id, purpose: sendInit}
	e.sent(Event{Kind: SendDone, Op: op, At: Second})
	if !a.sent || a.deadline != After(Second, stageTimeout) || a.repeatAt != Never {
		t.Fatal("a TCP INIT must have a reply deadline and no retransmission")
	}
}

func TestLinkBucketDeadlineLookupDoesNotRefillState(t *testing.T) {
	bucket := newBucket(1, 1, 0)
	if !bucket.take(0) {
		t.Fatal("missing initial token")
	}
	before := bucket
	if ready := bucket.when(Second / 2); ready != Second || bucket != before {
		t.Fatal("deadline lookup changed the bucket", ready, bucket, before)
	}
	if bucket.take(Second/2) || !bucket.take(Second) || bucket.credit != 0 {
		t.Fatal("token consumption lost fractional refill")
	}
}

func TestLinkProbeResourceWaitDoesNotStartNetworkDeadline(t *testing.T) {
	for _, limit := range []string{"pool", "operations"} {
		t.Run(limit, func(t *testing.T) {
			n, keys, l := confirmedUnitLink(t)
			confirmUnitMTU(t, n, keys, l)
			var out []Action
			for op := range n.sessions.linkSends {
				n.Handle(0, Event{Kind: SendDone, Op: op}, &out)
			}
			releaseActions(out)
			out = nil
			n.sessions.initStopped = true
			g := l.current
			g.ordinary, g.nextProbe, g.nextMTU = probeExchange{}, Never, Never
			clear(g.mtu[:])
			g.mtu[0] = n.sessions.newProbe(wire.ProbeFlagMTU, g.endpoint, g.local)
			var held []buffer.Buffer
			var operations []OpID
			defer func() {
				releaseActions(out)
				for _, b := range held {
					b.Release()
				}
			}()
			if limit == "pool" {
				for {
					b, ok := n.env.Pool.Acquire()
					if !ok {
						break
					}
					held = append(held, b)
				}
			} else {
				for range MaxSendOperations {
					op, err := n.ops.Start(SendOperation)
					if err != nil {
						t.Fatal(err)
					}
					operations = append(operations, op)
				}
			}
			n.Handle(0, Event{Kind: Tick}, &out)
			if len(out) != 0 || g.mtu[0].sent || g.mtu[0].deadline != Never || n.NextDeadline() <= 0 {
				t.Fatal("local resource wait started a network timer or lost its wake")
			}
			for _, b := range held {
				b.Release()
			}
			held = nil
			for _, op := range operations {
				n.Handle(20*Second, Event{Kind: SendDone, Op: op, At: 20 * Second}, &out)
			}
			n.Handle(20*Second, Event{Kind: Tick}, &out)
			if len(out) != 1 || out[0].Packet.Buffer.Len() != wire.MaxLinkMessage {
				t.Fatal("probe did not resume after resources were returned", len(out))
			}
			op := out[0].Op
			releaseActions(out)
			out = nil
			n.Handle(20*Second, Event{Kind: SendDone, Op: op, At: 20 * Second}, &out)
			if !g.mtu[0].sent || g.mtu[0].deadline != After(20*Second, n.sessions.probeTimeout(g)) ||
				l.quality == nil || l.quality.deadline != 20*Second+Second/2 || n.NextDeadline() != l.quality.deadline {
				t.Fatal("resumed probe did not use its actual write time", g.mtu[0].deadline, n.NextDeadline())
			}
		})
	}
}
