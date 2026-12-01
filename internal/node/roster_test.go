package node

import (
	"errors"
	"net/netip"
	"testing"

	"tam/internal/join"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/wire"
)

func readyRosterNode(t *testing.T) *Node {
	t.Helper()
	env, _ := nodePolicy(t, 1, 0)
	return bootRosterNode(t, env)
}

func bootRosterNode(t *testing.T, env Env) *Node {
	t.Helper()
	env.Roster = &RosterConfig{Pins: env.Policy.Service, Limits: roster.DefaultLimits()}
	local := &rostersync.Local{Revision: env.Policy.Revision, Service: env.Policy.Service, Policy: env.Policy}
	n := New(env, LoadedState{Target: local.Revision, Local: local})
	t.Cleanup(n.Close)
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	op := out[0].Op
	out = nil
	n.Handle(0, Event{Kind: StorageDone, Op: op}, &out)
	if len(out) == 0 || out[0].Kind != ApplyPolicy || out[0].ResetConnections {
		t.Fatal("clean startup must restore filters without resetting connections", out)
	}
	op, revision := out[0].Op, out[0].Revision
	releaseSends(t, out[1:])
	out = nil
	n.Handle(0, Event{Kind: PolicyDone, Op: op, Revision: revision}, &out)
	if !n.Status().DataReady || n.roster.transition != nil {
		t.Fatal("startup policy was not accepted", n.Status(), out)
	}
	releaseSends(t, out)
	return n
}

func releaseSends(t *testing.T, out []Action) {
	t.Helper()
	for _, a := range out {
		if a.Kind != Send {
			t.Fatalf("unexpected action %d", a.Kind)
		}
		a.Packet.Buffer.Release()
	}
}

func TestReverseBootstrapRequiresUDPEndpoint(t *testing.T) {
	env, f := nodePolicy(t, 2, 0)
	view := &env.Policy.View
	view.Self.Endpoints = nil
	view.Background = nil
	dial := &view.Dial[0].Endpoints[0]
	dial.Profile = roster.TCP
	dial.Envelope.Current[0] = 1
	n := bootRosterNode(t, env)
	if link := n.sessions.peers[2].links[tcpSlot]; link == nil || len(link.addresses) == 0 {
		t.Fatal("expected a TCP dial target")
	}

	request := Control{Kind: ControlBootstrap, Peer: 2, PeerKey: f.Source.Nodes[1].Identity.DHPublic, Revision: env.Policy.Revision}
	if err := n.connectBootstrap(request); !errors.Is(err, ErrPolicy) {
		t.Fatalf("wanted a policy error for the missing UDP target, got %v", err)
	}
}

func TestBootstrapRechecksAnnouncementBeforeSaving(t *testing.T) {
	env, f := nodePolicy(t, 2, 1)
	local := &rostersync.Local{Revision: env.Policy.Revision, Service: env.Policy.Service, Policy: env.Policy}
	i := join.Invite{RequestHash: roster.Key{1}, NetPublic: f.Service.NetPublic, NodeID: 2, Anchor: local.Revision,
		Bootstrap: join.Bootstrap{PeerID: 1, PeerKey: roster.Key(f.Nodes[0].DHPublic()), ListenAt: unitAddress(1)}}
	env.Roster = &RosterConfig{Limits: roster.DefaultLimits(), Invite: &i, JoinBinds: [2]netip.AddrPort{unitAddress(1)}}
	n, out := bootNode(t, env)
	out = out[:0]
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlRosterImport, Revision: local.Revision, Wait: true}}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Open {
		t.Fatal("expected local import to open", out)
	}
	open := out[0]
	out = out[:0]
	n.Handle(0, Event{Kind: RosterDone, Op: open.Op}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Check {
		t.Fatal("expected local import to check", out)
	}
	check := out[0]
	out = out[:0]
	n.Handle(0, Event{Kind: RosterDone, Op: check.Op, Roster: &rostersync.Result{Local: local}}, &out)
	if len(out) != 0 || n.roster.transition == nil {
		t.Fatal("expected verification to queue the first write", out)
	}
	n.roster.observe(n.sessions.peers[1], roster.Revision{Version: local.Revision.Version + 1, Hash: roster.Key{2}})
	n.Handle(0, Event{Kind: Tick}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Discard || n.Status().Target.Version != 0 {
		t.Fatal("superseded roster reached storage", out)
	}
	discard := out[0]
	out = out[:0]
	n.Handle(0, Event{Kind: RosterDone, Op: discard.Op}, &out)
	if len(out) != 1 || out[0].Kind != ReplyControl || out[0].ControlID != 1 || !errors.Is(out[0].Err, ErrBaseChanged) {
		t.Fatal("superseded import did not return a failure", out)
	}
}

func TestRosterEditLosesBaseWhileWorkerRuns(t *testing.T) {
	n := readyRosterNode(t)
	base := n.Status().Accepted
	rev := roster.Revision{Version: base.Version + 1, Hash: roster.Key{42}}
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{
		ID: 1, Kind: ControlRosterImport, Revision: rev, Base: base, Wait: true,
	}}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Open {
		t.Fatal("missing staged edit", out)
	}
	open := out[0]
	out = nil
	n.Handle(0, Event{Kind: RosterDone, Op: open.Op}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Check || out[0].Roster.Anchor != base {
		t.Fatal("missing edit check against its base", out)
	}
	check := out[0]
	other := *n.roster.accepted
	other.Revision = roster.Revision{Version: rev.Version, Hash: roster.Key{43}}
	n.roster.startPolicy(&other, 0)
	out = nil
	n.Handle(0, Event{Kind: Tick}, &out)
	if len(out) != 1 || out[0].Kind != Persist || out[0].Records.Target != other.Revision {
		t.Fatal("missing write for competing revision", out)
	}
	save := out[0]
	out = nil
	n.Handle(0, Event{Kind: StorageDone, Op: save.Op}, &out)
	if n.Status().Accepted != other.Revision || len(out) != 0 {
		t.Fatal("competing revision was not accepted", n.Status(), out)
	}
	n.Handle(0, Event{Kind: RosterDone, Op: check.Op, Err: roster.ErrHistory}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Discard {
		t.Fatal("stale edit was not discarded", out)
	}
	discard := out[0]
	out = nil
	n.Handle(0, Event{Kind: RosterDone, Op: discard.Op}, &out)
	if len(out) != 1 || out[0].Kind != ReplyControl || out[0].ControlID != 1 || !errors.Is(out[0].Err, ErrBaseChanged) {
		t.Fatal("missing changed-base failure", out)
	}
	if n.Status().RosterErr != nil {
		t.Fatal("stale edit changed the daemon status", n.Status().RosterErr)
	}
}

func TestRosterEditDeadline(t *testing.T) {
	const deadline = Second
	for _, tc := range []struct {
		name       string
		submitAt   Time
		verifiedAt Time
	}{
		{name: "request arrives at deadline", submitAt: deadline},
		{name: "verification finishes at deadline", verifiedAt: deadline},
		{name: "policy finishes after deadline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := readyRosterNode(t)
			base := n.Status().Accepted
			rev := roster.Revision{Version: base.Version + 1, Hash: roster.Key{44}}
			var out []Action
			step := func(at Time, event Event, kind ActionKind) Action {
				t.Helper()
				out = out[:0]
				n.Handle(at, event, &out)
				if len(out) != 1 || out[0].Kind != kind {
					t.Fatalf("wanted action %v, got %v", kind, out)
				}
				return out[0]
			}
			request := Event{Kind: ControlRequest, Control: Control{
				ID: 1, Kind: ControlRosterImport, Revision: rev, Base: base, Deadline: deadline, Wait: true,
			}}
			if tc.submitAt == deadline {
				if a := step(tc.submitAt, request, ReplyControl); !errors.Is(a.Err, ErrTimeout) {
					t.Fatalf("missing timeout: %v", a)
				}
				return
			}
			open := step(tc.submitAt, request, RosterWork)
			check := step(0, Event{Kind: RosterDone, Op: open.Op}, RosterWork)
			local := *n.roster.accepted
			policy := *local.Policy
			local.Revision, policy.Revision, local.Policy = rev, rev, &policy
			done := Event{Kind: RosterDone, Op: check.Op, Roster: &rostersync.Result{Local: &local}}
			if tc.verifiedAt == deadline {
				discard := step(tc.verifiedAt, done, RosterWork)
				if discard.Roster.Kind != rostersync.Discard {
					t.Fatalf("late verification did not discard the edit: %v", discard)
				}
				reply := step(tc.verifiedAt, Event{Kind: RosterDone, Op: discard.Op}, ReplyControl)
				if !errors.Is(reply.Err, ErrTimeout) || n.Status().Accepted != base || n.Status().RosterErr != nil {
					t.Fatalf("expired edit changed state: %v, %v", reply, n.Status())
				}
				return
			}
			out = out[:0]
			n.Handle(tc.verifiedAt, done, &out)
			save := step(tc.verifiedAt, Event{Kind: Tick}, Persist)
			out = out[:0]
			n.Handle(deadline+1, Event{Kind: StorageDone, Op: save.Op}, &out)
			if n.Status().Accepted != rev || len(out) != 2 || out[0].Kind != ReplyControl || out[0].Err != nil {
				t.Fatalf("policy that already started failed to finish: %v, %v", n.Status(), out)
			}
		})
	}
}

func TestRosterPolicyLateCompletionCannotReleaseAnotherRevision(t *testing.T) {
	n := readyRosterNode(t)
	policy := *n.roster.accepted.Policy
	policy.Revision = roster.Revision{Version: 2, Hash: roster.Key{2}}
	policy.View.Self.Functions.Exit = true
	local := &rostersync.Local{Revision: policy.Revision, Service: policy.Service, Policy: &policy}
	n.roster.startPolicy(local, 0)
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	if len(out) != 1 || out[0].Kind != Persist || !out[0].Records.PolicyPending {
		t.Fatal("missing target+marker write", out)
	}
	op := out[0].Op
	out = nil
	n.Handle(0, Event{Kind: StorageDone, Op: op}, &out)
	if len(out) != 1 || out[0].Kind != ApplyPolicy || n.Status().DataReady {
		t.Fatal("missing blocking policy operation", out)
	}
	apply := out[0]
	out = nil
	n.Handle(Second, Event{Kind: PolicyDone, Op: apply.Op, Revision: Revision{Version: 3, Hash: [32]byte{3}}}, &out)
	if n.ops.counts[PolicyOperation] != 1 || n.roster.transition.op != apply.Op || len(out) != 0 {
		t.Fatal("wrong revision released the policy slot")
	}
	n.Handle(31*Second, Event{Kind: Tick}, &out)
	if n.Status().PolicyErr != ErrTimeout || len(out) != 0 || n.ops.counts[PolicyOperation] != 1 {
		t.Fatal("timeout started an overlapping policy operation", n.Status(), out)
	}
	n.Handle(32*Second, Event{Kind: PolicyDone, Op: apply.Op, Revision: apply.Revision}, &out)
	if len(out) != 1 || out[0].Kind != Persist || out[0].Records.PolicyPending || out[0].Records.Target != policy.Revision {
		t.Fatal("matching late completion did not clear its own marker", out)
	}
	clear := out[0]
	out = nil
	n.Handle(33*Second, Event{Kind: PolicyDone, Op: apply.Op, Revision: apply.Revision}, &out)
	if n.ops.counts[StorageOperation] != 1 || n.Status().DataReady || len(out) != 0 {
		t.Fatal("duplicate policy completion accepted before durable clear")
	}
	n.Handle(34*Second, Event{Kind: StorageDone, Op: clear.Op}, &out)
	if !n.Status().DataReady || n.Status().Accepted != policy.Revision || n.Status().PolicyPending {
		t.Fatal("matching durable clear failed", n.Status())
	}
}

func TestRosterCanceledWorkerResultReleasesBeforeReuse(t *testing.T) {
	n := readyRosterNode(t)
	rev := roster.Revision{Version: 2, Hash: roster.Key{2}}
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlRosterImport, Revision: rev, Wait: true}}, &out)
	var open Action
	for _, action := range out {
		if action.Kind == RosterWork {
			open = action
		}
	}
	if open.Roster.Kind != rostersync.Open {
		t.Fatal("missing candidate open")
	}
	out = nil
	n.Handle(31*Second, Event{Kind: Tick}, &out)
	if len(out) != 0 || n.ops.counts[RosterOperation] != 1 {
		t.Fatal("timeout released a worker slot before its completion")
	}
	n.Handle(32*Second, Event{Kind: RosterDone, Op: open.Op, Roster: &rostersync.Result{Local: n.roster.accepted}}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.Discard || out[0].Roster.Handle != open.Roster.Handle {
		t.Fatal("late result revived work instead of releasing its file", out)
	}
	discard := out[0]
	out = nil
	n.Handle(32*Second, Event{Kind: RosterDone, Op: discard.Op}, &out)
	if n.roster.receivers[0] != nil || n.roster.transition != nil || n.ops.counts[RosterOperation] != 0 {
		t.Fatal("canceled candidate retained state")
	}
	if len(out) != 1 || out[0].Kind != ReplyControl || out[0].ControlID != 1 || !errors.Is(out[0].Err, ErrTimeout) {
		t.Fatal("missing import result after discard", out)
	}
	out = nil
	n.Handle(33*Second, Event{Kind: ControlRequest, Control: Control{Kind: ControlRosterImport, Revision: rev}}, &out)
	for _, a := range out {
		if a.Kind == RosterWork && a.Roster.Handle == open.Roster.Handle {
			t.Fatal("canceled file handle was reused")
		}
	}
}

func TestRosterVerificationCompletionAtDeadlineDoesNotReviveCandidate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		at      Time
		expired bool
	}{
		{"before", 30*Second - 1, false},
		{"at", 30 * Second, true},
		{"after", 31 * Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := readyRosterNode(t)
			rev := roster.Revision{Version: 2, Hash: roster.Key{2}}
			var out []Action
			n.Handle(0, Event{Kind: ControlRequest, Control: Control{Kind: ControlRosterImport, Revision: rev}}, &out)
			var open Action
			for _, a := range out {
				if a.Kind == RosterWork {
					open = a
				}
			}
			out = nil
			n.Handle(0, Event{Kind: RosterDone, Op: open.Op}, &out)
			if len(out) != 1 || out[0].Roster.Kind != rostersync.Check {
				t.Fatal("missing history verification", out)
			}
			check := out[0]
			policy := *n.roster.accepted.Policy
			policy.Revision = rev
			local := &rostersync.Local{Revision: rev, Service: policy.Service, Policy: &policy}
			out = nil
			// Complete before any Tick, matching Loop's completion priority.
			n.Handle(tc.at, Event{Kind: RosterDone, Op: check.Op, Roster: &rostersync.Result{Local: local}}, &out)
			if !tc.expired {
				if n.roster.transition == nil || n.roster.transition.local != local {
					t.Fatal("unexpired verification was rejected")
				}
				return
			}
			if n.roster.transition != nil || n.status.RosterErr != ErrTimeout || len(out) != 1 || out[0].Roster.Kind != rostersync.Discard || out[0].Roster.Handle != open.Roster.Handle {
				t.Fatal("late verification revived its candidate", n.Status(), out)
			}
		})
	}
}

func TestRosterFirstFragmentAtDeadlineCannotStartAssembly(t *testing.T) {
	for _, at := range []Time{30 * Second, 31 * Second} {
		n, remote, _, link, peer := unitE2E(t)
		policy := n.sessions.policy
		n.roster = &rosterEngine{node: n, config: RosterConfig{Pins: policy.Service, Limits: roster.DefaultLimits()}, accepted: &rostersync.Local{Revision: policy.Revision, Policy: policy}, records: Records{Target: policy.Revision}, deadline: Never, sendBudget: newBucket(32, 1024, n.now)}
		rev := roster.Revision{Version: 2, Hash: roster.Key{2}}
		if err := n.roster.newReceive(rev, peer, fetchDocument); err != nil {
			t.Fatal(err)
		}
		v := n.roster.receivers[0]
		var out []Action
		n.Handle(0, Event{Kind: Tick}, &out)
		releaseActions(out)
		out = nil
		body := make([]byte, wire.RosterPrefixSize+wire.RosterChunkBytes)
		if _, err := wire.EncodeRoster(body, wire.Roster{Kind: wire.RosterPart, Object: wire.RosterDocument, Version: rev.Version, Hash: [32]byte(rev.Hash), Total: wire.RosterChunkBytes, Data: make([]byte, wire.RosterChunkBytes)}); err != nil {
			t.Fatal(err)
		}
		injectLink(n, at, unitAddress(0), unitAddress(1), remoteLinkFrame(t, remote, link.current.index, wire.TypeRoster, body), &out)
		releaseActions(out)
		if v.started || v.total != 0 || v.step != discardDocument || n.status.RosterErr != ErrTimeout {
			t.Fatal("late first fragment renewed the assembly deadline", at, v)
		}
		for _, a := range out {
			if a.Kind == RosterWork && a.Roster.Kind == rostersync.WriteChunk {
				t.Fatal("late first fragment was written")
			}
		}
	}
}

func TestRosterFragmentWindowAndAbsoluteDeadline(t *testing.T) {
	n := readyRosterNode(t)
	rev := roster.Revision{Version: 2, Hash: roster.Key{2}}
	if err := n.roster.newReceive(rev, nil, fetchDocument); err != nil {
		t.Fatal(err)
	}
	v := n.roster.receivers[0]
	data := make([]byte, wire.RosterChunkBytes)
	n.roster.part(v, wire.Roster{Total: 64 << 20, Data: data})
	deadline := v.expires
	data[0] = 7
	if v.chunks[0][0] != 0 {
		t.Fatal("fragment borrowed the released datagram")
	}
	n.now = Second
	n.roster.part(v, wire.Roster{Total: 64 << 20, Offset: wire.RosterChunkBytes, Data: data})
	if v.expires != deadline {
		t.Fatal("fragment extended the assembly lifetime")
	}
	n.roster.part(v, wire.Roster{Total: 64 << 20, Offset: wire.RosterWindow * wire.RosterChunkBytes, Data: data})
	if v.received != 3 {
		t.Fatal("out-of-window fragment retained")
	}
	n.roster.part(v, wire.Roster{Total: 64 << 20, Data: data})
	if v.chunks[0][0] != 0 {
		t.Fatal("duplicate overwrote an accepted chunk")
	}
	n.roster.part(v, wire.Roster{Total: 64<<20 + 1, Offset: 2 * wire.RosterChunkBytes, Data: data})
	if v.step != discardDocument || n.status.RosterErr == nil {
		t.Fatal("mixed object lengths accepted")
	}
}

func TestRosterRequestsOnlyMissingPartsWithoutDataMTUReadiness(t *testing.T) {
	n, remote, _, link, peer := unitE2E(t)
	policy := n.sessions.policy
	n.roster = &rosterEngine{node: n, accepted: &rostersync.Local{Revision: policy.Revision, Policy: policy}, records: Records{Target: policy.Revision}, deadline: Never, sendBudget: newBucket(32, 1024, n.now)}
	link.current.mtuOK = false
	if n.sessions.usable(link) || n.roster.link(peer) != link {
		t.Fatal("ROSTER depends on DATA MTU readiness")
	}
	rev := roster.Revision{Version: 2, Hash: roster.Key{2}}
	body := make([]byte, wire.RosterPrefixSize)
	if _, err := wire.EncodeRoster(body, wire.Roster{Kind: wire.RosterAnnounce, Object: wire.RosterDocument, Version: rev.Version, Hash: [32]byte(rev.Hash)}); err != nil {
		t.Fatal(err)
	}
	var out []Action
	injectLink(n, n.now, unitAddress(0), unitAddress(1), remoteLinkFrame(t, remote, link.current.index, wire.TypeRoster, body), &out)
	releaseActions(out)
	if peer.rosterHint != rev {
		t.Fatal("announcement was rejected without a DATA MTU proof")
	}
	v := n.roster.receivers[0]
	v.total = wire.RosterWindow * wire.RosterChunkBytes
	v.received = ^uint64(0) &^ (uint64(3) << 1) &^ (uint64(1) << 12)
	out = nil
	if !n.roster.requestParts(v, wire.RosterDocument, rev, &out) || len(out) != 2 {
		t.Fatal("missing ranges were not requested", len(out))
	}
	defer releaseActions(out)
	for i, a := range out {
		raw := a.Packet.Buffer.Bytes()
		message, err := wire.DecodeLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := remote.Receive.Open(make([]byte, 0, len(message.Payload)-wire.TagSize), message.Counter, raw[:wire.LinkHeaderSize], message.Payload)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := wire.DecodeFrame(plain)
		if err != nil {
			t.Fatal(err)
		}
		request, err := wire.DecodeRoster(frame.Body)
		if err != nil {
			t.Fatal(err)
		}
		wantOffset, wantCount := uint32(wire.RosterChunkBytes), uint8(2)
		if i == 1 {
			wantOffset, wantCount = 12*wire.RosterChunkBytes, 1
		}
		if request.Offset != wantOffset || request.Count != wantCount {
			t.Fatalf("request %d includes received bytes: %+v", i, request)
		}
	}
}

func TestRosterRefreshNeedsReplyForTheCurrentReport(t *testing.T) {
	n, _, _, link, peer := unitE2E(t)
	policy := n.sessions.policy
	r := &rosterEngine{node: n, accepted: &rostersync.Local{Revision: policy.Revision, Policy: policy}, records: Records{Target: policy.Revision}}
	n.roster = r
	n.now = Second
	peer.rosterHint = policy.Revision
	link.current.noteRoster(policy.Revision, n.now)
	c := Control{Kind: ControlRefreshRoster, Since: n.now}
	if a := n.refreshRoster(c); a.Err != nil || !a.Target.(RosterRefresh).Online {
		t.Fatalf("fresh reply did not settle the check: %+v", a)
	}
	// A report for another revision may arrive through a probe request or
	// announcement. It cannot borrow the stamp of the previous reply.
	peer.rosterHint = Revision{Version: policy.Revision.Version + 1, Hash: roster.Key{42}}
	r.records.Target = peer.rosterHint
	link.current.noteRoster(peer.rosterHint, 0)
	if a := n.refreshRoster(c); a.Err != ErrBusy || a.Target.(RosterRefresh).Online {
		t.Fatalf("an announcement reused a reply for a different revision: %+v", a)
	}
}

func TestRosterRetriesOverLimitHintAfterConflictChanges(t *testing.T) {
	n := readyRosterNode(t)
	r := n.roster
	limit := &roster.Branches{Overflow: Revision{Version: 2, Hash: roster.Key{2}}}
	r.records.Branches = limit
	newTip := Revision{Version: 3, Hash: roster.Key{3}}
	p := &peerState{rosterHint: newTip}
	v := &rosterReceive{handle: 1, peer: p, revision: newTip, step: checkHistory, busy: true}
	r.receivers[0] = v
	op := OpID{Instance: 1, Seq: 1}
	r.jobs[0] = rosterJob{op: op, request: rostersync.Request{Kind: rostersync.Check, Branches: limit}, receive: v}
	var out []Action
	r.completed(Event{Kind: RosterDone, Op: op, Err: roster.ErrBranchLimit}, &out)
	if r.wantRoster(p) || v.step != discardDocument {
		t.Fatal("a rejected hint kept requesting work with the same overflow proof")
	}
	r.records.Branches = nil
	if !r.wantRoster(p) {
		t.Fatal("the hint was lost after resolving the conflict")
	}
}

func TestRosterWaitsForWorkerCapacityWithoutBusyTimer(t *testing.T) {
	n := readyRosterNode(t)
	r := n.roster
	rev := roster.Revision{Version: 2, Hash: roster.Key{2}}
	if err := r.newReceive(rev, nil, fetchDocument); err != nil {
		t.Fatal(err)
	}
	v := r.receivers[0]
	r.part(v, wire.Roster{Total: wire.RosterChunkBytes, Data: make([]byte, wire.RosterChunkBytes)})
	for i := range r.jobs {
		op, err := n.ops.Start(RosterOperation)
		if err != nil {
			t.Fatal(err)
		}
		r.jobs[i] = rosterJob{op: op, serve: &rosterServe{busy: true}}
	}
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	if len(out) != 0 || n.NextDeadline() <= 0 {
		t.Fatal("full worker queue produced a busy timer", n.NextDeadline(), out)
	}
	n.Handle(Second, Event{Kind: RosterDone, Op: r.jobs[0].op, Err: ErrTimeout}, &out)
	if len(out) != 1 || out[0].Kind != RosterWork || out[0].Roster.Kind != rostersync.WriteChunk || out[0].Roster.Handle != v.handle {
		t.Fatal("worker completion did not wake the waiting write", out)
	}
}
