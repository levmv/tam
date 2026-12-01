package node

import (
	"net/netip"
	"testing"

	"tam/internal/session/noise"
	"tam/internal/wire"
)

func probesFromActions(t testing.TB, keys *noise.Keys, out []Action) []wire.Probe {
	t.Helper()
	var probes []wire.Probe
	for _, action := range out {
		if action.Kind != Send {
			continue
		}
		raw := action.Packet.Buffer.Bytes()
		message, err := wire.DecodeLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		if message.Kind != wire.KindData {
			continue
		}
		plain, err := keys.Receive.Open(make([]byte, 0, len(message.Payload)), message.Counter, raw[:wire.LinkHeaderSize], message.Payload)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := wire.DecodeFrame(plain)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Type != wire.TypeProbe {
			continue
		}
		probe, err := wire.DecodeProbe(frame.Body, false)
		if err != nil {
			t.Fatal(err)
		}
		probe.Padding = nil
		probes = append(probes, probe)
	}
	return probes
}

func unitMTUReply(t testing.TB, keys *noise.Keys, l *linkState, probe wire.Probe) []byte {
	t.Helper()
	body := make([]byte, wire.ProbeHeaderSize+wire.MTUProbePadding)
	probe.Observed = unitAddress(0)
	probe.Padding = body[wire.ProbeHeaderSize:]
	if _, err := wire.EncodeProbe(body, probe, true); err != nil {
		t.Fatal(err)
	}
	return remoteLinkFrame(t, keys, l.current.index, wire.TypeProbeReply, body)
}

func replyToUnitMTU(t testing.TB, n *Node, keys *noise.Keys, l *linkState, probe wire.Probe, out *[]Action) {
	t.Helper()
	injectLink(n, n.now, unitAddress(0), unitAddress(1), unitMTUReply(t, keys, l, probe), out)
}

func TestNetworkChangeRequiresNewMTUProof(t *testing.T) {
	n, keys, _, l, _ := unitE2E(t)
	var out []Action
	n.Handle(Second*13/10, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
	old := probesFromActions(t, keys, out)
	releaseActions(out)
	out = nil
	if len(old) != 1 || old[0].Flags != wire.ProbeFlagMTU {
		t.Fatal("setup did not dispatch a full MTU probe", old)
	}
	n.Handle(n.now, Event{Kind: NetworkChanged}, &out)
	fresh := probesFromActions(t, keys, out)
	releaseActions(out)
	out = nil
	if len(fresh) != 1 || fresh[0].Flags != wire.ProbeFlagMTU || fresh[0].ID == old[0].ID || n.sessions.usable(l) {
		t.Fatal("network change reused an old MTU proof or probe", fresh, n.Link(2, false))
	}
	replyToUnitMTU(t, n, keys, l, old[0], &out)
	releaseActions(out)
	out = nil
	if n.sessions.usable(l) {
		t.Fatal("a reply from the previous network restored MTU eligibility")
	}
	body := unitOutboundIP(t, n)
	b, ok := n.env.Pool.Acquire()
	if !ok {
		t.Fatal("missing packet buffer")
	}
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	releaseActions(out)
	out = nil
	if n.Status().Counters.DataSent != 0 || n.Status().QueuedPackets != 1 {
		t.Fatal("DATA bypassed the new network's MTU check", n.Status())
	}
	replyToUnitMTU(t, n, keys, l, fresh[0], &out)
	defer releaseActions(out)
	if !n.sessions.usable(l) || n.Status().Counters.DataSent != 1 || n.Status().QueuedPackets != 0 {
		t.Fatal("new MTU proof did not release queued DATA", n.Status(), n.Link(2, false))
	}
}

func TestVPNResumeRequiresNewExitProof(t *testing.T) {
	n, _, _, link, peer := unitE2E(t)
	exit := peer.identity.Ref()
	n.env.VPN = VPNSettings{On: true, Exit: exit}
	n.sessions.exitGrants[exit.NodeID].outbound = true
	if status := n.vpnStatus(); status.ExitState != "reachable" {
		t.Fatalf("VPN test needs a confirmed exit: %+v", status)
	}
	var out []Action
	n.Handle(n.now, Event{Kind: NetworkResumed}, &out)
	defer releaseActions(out)
	if status := n.vpnStatus(); !status.On || status.ExitState != "connecting" {
		t.Fatalf("VPN reused the exit proof across sleep: %+v", status)
	}
	if n.sessions.usable(link) || peer.e2e.current != nil || peer.e2e.wantedUntil <= n.now {
		t.Fatal("VPN wake did not schedule verification of the link and exit")
	}
}

func TestFullMTUProbeReplacesUndispatchedShortProbe(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, keys, l)
	n.sessions.service.credit, l.peer.service.credit = 0, 0
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	if p := l.current.ordinary; p.id == 0 || p.sent || p.inFlight {
		t.Fatal("setup did not leave a short probe waiting for local resources")
	}
	n.Handle(Second*13/10, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
	defer releaseActions(out)
	probes := probesFromActions(t, keys, out)
	if len(probes) != 1 || probes[0].Flags != wire.ProbeFlagMTU {
		t.Fatal("full MTU probe did not replace the waiting short probe", probes)
	}
	if n.NextDeadline() <= n.now {
		t.Fatal("discarded short probe left an immediate retry")
	}
}

func TestNetworkChangeDiscardsPendingPathProof(t *testing.T) {
	n, keys, l, candidate := unitPathCandidate(t)
	endpoint := l.current.endpoint
	var out []Action
	n.Handle(n.now, Event{Kind: NetworkChanged}, &out)
	releaseActions(out)
	out = nil
	injectLink(n, n.now, unitAddress(0), candidate.remote, remoteLinkFrame(t, keys, l.current.index, wire.TypePathResponse, candidate.token[:]), &out)
	defer releaseActions(out)
	if n.sessions.pathCount != 0 || l.current.endpoint != endpoint {
		t.Fatal("old network path proof survived the network change")
	}
}

func TestLivenessLossRequiresNewMTUProof(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, keys, l)
	n.sessions.markDown(l)
	if l.current.mtuOK || n.sessions.usable(l) {
		t.Fatal("a down link retained its MTU proof", n.Link(2, false))
	}
	var out []Action
	n.Handle(n.now, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	for _, p := range probesFromActions(t, keys, out) {
		if p.Flags == wire.ProbeFlagMTU {
			return
		}
	}
	t.Fatal("recovery did not start a full MTU check")
}

func TestLinkMTUProofSurvivesOnlySamePathRekey(t *testing.T) {
	for _, tc := range []struct {
		name             string
		age              Time
		remote, local    netip.AddrPort
		retained, usable bool
	}{
		{"fresh", 20 * Second, unitAddress(1), unitAddress(0), true, true},
		{"idle", 60 * Second, unitAddress(1), unitAddress(0), true, true},
		{"other-remote", 20 * Second, netip.MustParseAddrPort("203.0.113.7:7777"), unitAddress(0), false, false},
		{"other-local", 20 * Second, unitAddress(1), netip.MustParseAddrPort("203.0.113.8:7777"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, keys, l := confirmedUnitLink(t)
			confirmUnitMTU(t, n, keys, l)
			old := l.current
			quality := &udpQuality{deadline: Never}
			l.quality = quality
			n.now = tc.age
			g := n.sessions.newGeneration(l, 12345, 54321, nil, tc.remote, tc.local)
			g.addressOK, g.remoteRevision = true, old.remoteRevision
			n.sessions.activate(l, g)
			if g.mtuOK != tc.retained || tc.retained && g.lastMTU != old.lastMTU || n.sessions.usable(l) != tc.usable {
				t.Fatal("rekey changed the path or age of the MTU proof", g.mtuOK, g.lastMTU, n.sessions.usable(l))
			}
			if (l.quality == quality) != tc.retained {
				t.Fatal("rekey retained the wrong path's probe samples")
			}
		})
	}
}

func TestQueuedMTUReplyPreservesProofArrivalTime(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	probe := l.current.mtu[0]
	body := make([]byte, wire.ProbeHeaderSize+wire.MTUProbePadding)
	reply := wire.Probe{ID: probe.id, Stamp: probe.stamp, Flags: wire.ProbeFlagMTU, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash), Observed: unitAddress(0), Padding: body[wire.ProbeHeaderSize:]}
	if _, err := wire.EncodeProbe(body, reply, true); err != nil {
		t.Fatal(err)
	}
	raw := remoteLinkFrame(t, keys, l.current.index, wire.TypeProbeReply, body)
	var out []Action
	injectLinkAt(n, 31*Second, Second, unitAddress(0), unitAddress(1), raw, &out)
	defer releaseActions(out)
	if !n.sessions.usable(l) || l.current.lastMTU != Second {
		t.Fatal("local event queueing changed the proof's arrival time", l.current.lastMTU, n.Link(2, false))
	}
}

func TestReorderedMTURepliesKeepNewestProof(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, keys, l)
	var requests []wire.Probe
	var out []Action
	for _, at := range []Time{Second * 13 / 10, Second * 26 / 10} {
		l.lastReceive = at
		n.Handle(at, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
		for _, probe := range probesFromActions(t, keys, out) {
			if probe.Flags == wire.ProbeFlagMTU {
				requests = append(requests, probe)
			}
		}
		releaseActions(out)
		out = nil
	}
	if len(requests) != 2 {
		t.Fatal("setup did not retain two pending full probes", len(requests))
	}
	injectLinkAt(n, 3*Second, Second*27/10, unitAddress(0), unitAddress(1), unitMTUReply(t, keys, l, requests[1]), &out)
	releaseActions(out)
	out = nil
	injectLinkAt(n, 3*Second, Second*14/10, unitAddress(0), unitAddress(1), unitMTUReply(t, keys, l, requests[0]), &out)
	releaseActions(out)
	out = nil
	if l.current.lastMTU != Second*27/10 {
		t.Fatal("an older queued reply replaced the newer MTU proof", l.current.lastMTU)
	}
}
