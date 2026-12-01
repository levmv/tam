package node

import (
	"bytes"
	"testing"

	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/session/noise"
	"tam/internal/wire"
)

func TestEchoReportsAcceptedRevisionWhilePolicyIsPending(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		n, link, remote, path, peer := unitE2E(t)
		previous := n.sessions.policy
		pending := *previous
		pending.Revision = roster.Revision{Version: 2, Hash: roster.Key{2}}
		n.changePolicy(&pending)
		n.roster = &rosterEngine{node: n, deadline: Never, paused: true}
		if accepted {
			n.roster.accepted = &rostersync.Local{Revision: previous.Revision, Policy: previous}
		}
		body := make([]byte, 64)
		if _, err := wire.EncodeControl(body, wire.Control{Op: wire.ControlEchoRequest, RequestID: [16]byte{9}, Padding: body[20:]}); err != nil {
			t.Fatal(err)
		}
		var out []Action
		injectE2E(t, n, link, path, remoteE2EFrame(t, remote, peer.e2e.current.index, wire.TypeControl, body), &out)
		controls := controlsFromActions(t, link, remote, out)
		releaseActions(out)
		if !accepted {
			if len(controls) != 0 {
				t.Fatal("bootstrap advertised an unaccepted revision", controls)
			}
			continue
		}
		if len(controls) != 1 || controls[0].Op != wire.ControlEchoReply || controls[0].RosterVersion != previous.Revision.Version || controls[0].RosterHash != previous.Revision.Hash {
			t.Fatal("diagnostic advertised the pending target", controls)
		}
	}
}

func echoBody(t testing.TB, r diagnosticRequest, size int, wrongID bool) []byte {
	t.Helper()
	body := make([]byte, size)
	id := r.requestID
	if wrongID {
		id[0] ^= 1
	}
	_, err := wire.EncodeControl(body, wire.Control{Op: wire.ControlEchoReply, RequestID: id, RosterVersion: 3, RosterHash: [32]byte{9}, FirstHop: 1, Transport: wire.TransportUDP, Padding: body[64:]})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestEchoMatchSurvivesKeyChange(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlPing, Peer: 2, Size: 1280}}, &out)
	r := n.sessions.diagnostic[0]
	if r.phase != diagnosticSent || r.readyAt != 0 {
		t.Fatal("diagnostic not dispatched")
	}
	controls := controlsFromActions(t, link, remote, out)
	if len(controls) != 1 || controls[0].Op != wire.ControlEchoRequest || controls[0].RequestID != r.requestID || len(controls[0].Padding) != 1260 {
		t.Fatal("incorrect encrypted diagnostic request", controls)
	}
	releaseActions(out)
	out = nil
	for _, body := range [][]byte{echoBody(t, r, 64, false), echoBody(t, r, 1280, true), {0, 0, 0, 0}} {
		injectE2E(t, n, link, l, remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeControl, body), &out)
		releaseActions(out)
		out = nil
		if n.sessions.diagnostic[0].phase == diagnosticUnused {
			t.Fatal("mismatched reply completed diagnostic")
		}
	}
	n.sessions.ensureE2E(p).recoveryNeeded = true
	n.Handle(0, Event{Kind: Tick}, &out)
	releaseActions(out)
	out = nil
	response, newRemote := unitE2EResponse(t, n, p.e2e.pending, 1, 90, nil)
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, response), &out)
	releaseActions(out)
	out = nil
	injectE2E(t, n, link, l, remoteE2EFrame(t, newRemote, p.e2e.pending.index, wire.TypeE2EConfirm, []byte{1, 0, 0, 0}), &out)
	releaseActions(out)
	out = nil
	n.now = Second / 10
	injectE2E(t, n, link, l, remoteE2EFrame(t, newRemote, p.e2e.current.index, wire.TypeControl, echoBody(t, r, 1280, false)), &out)
	defer releaseActions(out)
	matches := 0
	for _, action := range out {
		if action.Kind == ReplyControl && action.ControlID == 1 {
			matches++
			if action.Err != nil || action.Echo.RTT != Second/10 || action.Echo.FirstHop != 2 || action.Echo.ReturnFirstHop != 1 || action.Echo.Revision.Version != 3 {
				t.Fatal("incorrect diagnostic result", action.Echo, action.Err)
			}
		}
	}
	if matches != 1 || n.sessions.diagnostic[0].phase != diagnosticUnused {
		t.Fatal("matching reply not completed exactly once", matches)
	}
}

func TestEchoQuotasCancellationAndControlProgress(t *testing.T) {
	n, _, _, _, _ := unitE2E(t)
	var out []Action
	for i := range MaxPendingDiagnostics {
		n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: uint64(i + 1), Kind: ControlPing, Peer: 2}}, &out)
		releaseActions(out)
		out = nil
	}
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 65, Kind: ControlPing, Peer: 2}}, &out)
	if len(out) != 1 || out[0].Err != ErrBusy {
		t.Fatal("pending diagnostics exceeded bound")
	}
	out = nil
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 66, Kind: ControlStatus}}, &out)
	if len(out) != 1 || out[0].Err != nil {
		t.Fatal("diagnostics blocked status")
	}
	out = nil
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 2, Kind: ControlCancel}}, &out)
	if n.sessions.diagnostic[1].phase != diagnosticUnused {
		t.Fatal("queued diagnostic was not cancelled")
	}
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlCancel}}, &out)
	if n.sessions.diagnostic[0].phase != diagnosticUnused {
		t.Fatal("sent diagnostic was not cancelled")
	}
	used := 0
	for _, r := range n.sessions.diagnostic {
		if r.phase != diagnosticUnused {
			used++
			if r.phase >= diagnosticWaitingSession {
				t.Fatal("per-recipient rate was exceeded")
			}
		}
	}
	if used != 62 {
		t.Fatal("cancel affected other diagnostics", used)
	}
	n.Handle(Second, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	granted := 0
	for _, r := range n.sessions.diagnostic {
		if r.phase != diagnosticUnused && r.phase >= diagnosticWaitingSession {
			granted++
		}
	}
	if granted != 1 {
		t.Fatal("quota did not refill", granted)
	}
}

func TestEchoInboundBudgetAndFreshReplyPadding(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	var out []Action
	replies := 0
	for i := range 5 {
		body := bytes.Repeat([]byte{99}, 1280)
		clear(body[:4])
		_, err := wire.EncodeControl(body, wire.Control{Op: wire.ControlEchoRequest, RequestID: [16]byte{byte(i + 1)}, Padding: body[20:]})
		if err != nil {
			t.Fatal(err)
		}
		injectE2E(t, n, link, l, remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeControl, body), &out)
		for _, control := range controlsFromActions(t, link, remote, out) {
			if control.Op != wire.ControlEchoReply || control.FirstHop != 2 || control.RosterVersion != n.sessions.policy.Revision.Version || len(control.Padding) != 1216 || bytes.Equal(control.Padding, body[64:]) {
				t.Fatal("incorrect reply metadata or reused padding")
			}
			replies++
		}

		releaseActions(out)
		out = nil
	}
	if replies != 4 || n.Status().Counters.Budget == 0 {
		t.Fatal("inbound diagnostic rate wrong", replies, n.Status())
	}
}

func TestEchoDeadlineAndSessionWait(t *testing.T) {
	n, link, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, link, l)
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlPing, Peer: 2, Deadline: 2 * Second}}, &out)
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 2, Kind: ControlPing, Peer: 2, Deadline: Second / 2}}, &out)
	releaseActions(out)
	out = nil
	n.Handle(Second/2, Event{Kind: Tick}, &out)
	if len(out) != 1 || out[0].ControlID != 2 || out[0].Err != ErrTimeout || out[0].Echo.BudgetWait != Second/2 || out[0].Echo.RTT != 0 {
		t.Fatal("quota wait was not separated", out)
	}
	out = nil
	n.Handle(2*Second, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	found := false
	for _, a := range out {
		if a.Kind == ReplyControl && a.ControlID == 1 {
			found = true
			if a.Err != ErrTimeout || a.Echo.SessionWait != 2*Second || a.Echo.RTT != 0 {
				t.Fatal("session wait was counted as RTT", a.Echo, a.Err)
			}
		}
	}
	if !found {
		t.Fatal("unreachable diagnostic did not finish")
	}
}

func TestEchoRevocationAndUnknownPeer(t *testing.T) {
	n, _, _, _, _ := unitE2E(t)
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlPing, Peer: 3}}, &out)
	if len(out) != 1 || out[0].Err != ErrPolicy {
		t.Fatal("unknown peer admitted")
	}
	out = nil
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 2, Kind: ControlPing, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: PolicyChanged}, &out)
	defer releaseActions(out)
	if len(out) != 1 || out[0].ControlID != 2 || out[0].Err != ErrPolicy {
		t.Fatal("revocation did not finish diagnostic", out)
	}
	if n.sessions.e2ePending != 0 || len(n.sessions.e2eIndices) != 0 || n.sessions.queuedPackets != 0 {
		t.Fatal("revocation retained E2E state")
	}
}

func TestEchoReadyBufferWaitDoesNotBecomeSessionWait(t *testing.T) {
	n, _, _, _, _ := unitE2E(t)
	var held []Action
	for {
		b, ok := n.env.Pool.Acquire()
		if !ok {
			break
		}
		held = append(held, Action{Packet: Packet{Buffer: b}})
	}
	defer releaseActions(held)
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlPing, Peer: 2}}, &out)
	if n.sessions.diagnostic[0].phase < diagnosticReady || n.sessions.diagnostic[0].phase >= diagnosticQueued || n.sessions.diagnostic[0].deadline != 3*Second {
		t.Fatal("ready diagnostic did not start its reply deadline")
	}
	releaseActions(out)
	out = nil
	n.Handle(3*Second, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	found := false
	for _, a := range out {
		if a.Kind == ReplyControl {
			found = true
			if a.Err != ErrTimeout || a.Echo.SessionWait != 0 {
				t.Fatal("local buffer wait reported as session establishment", a.Echo, a.Err)
			}
		}
	}
	if !found {
		t.Fatal("ready diagnostic hung")
	}
}

func TestEchoQueueRejectionWakesControlReply(t *testing.T) {
	n, _, _, _, p := unitE2E(t)
	n.sessions.service.credit, p.service.credit = 0, 0
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlPing, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	if p.e2e.queue.count != 1 {
		t.Fatal("diagnostic was not queued")
	}
	// Queue migration may reject a packet after this event's control pass.
	dropped := n.sessions.popPacket(p)
	dropped.buffer.Release()
	n.sessions.markDiagnosticError(dropped.diagnostic, ErrBusy)
	if n.NextDeadline() != n.now {
		t.Fatal("known diagnostic failure did not wake its caller", n.NextDeadline())
	}
	n.Handle(n.now, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	if len(out) != 1 || out[0].Kind != ReplyControl || out[0].ControlID != 1 || out[0].Err != ErrBusy {
		t.Fatal("queue rejection did not finish the diagnostic", out)
	}
}

func controlsFromActions(t testing.TB, link, end *noise.Keys, out []Action) []wire.Control {
	t.Helper()
	var controls []wire.Control
	for _, a := range out {
		if a.Kind != Send {
			continue
		}
		raw := a.Packet.Buffer.Bytes()
		m, err := wire.DecodeLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		if m.Kind != wire.KindData {
			continue
		}
		frame, err := link.Receive.Open(make([]byte, 0, len(m.Payload)), m.Counter, raw[:wire.LinkHeaderSize], m.Payload)
		if err != nil {
			t.Fatal(err)
		}
		f, err := wire.DecodeFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type != wire.TypeControl {
			continue
		}
		control, err := wire.DecodeControl(openUnitE2E(t, end, frame))
		if err != nil {
			t.Fatal(err)
		}
		controls = append(controls, control)
	}
	return controls
}

func countEchoRequests(t testing.TB, link, end *noise.Keys, out []Action) int {
	t.Helper()
	count := 0
	for _, control := range controlsFromActions(t, link, end, out) {
		if control.Op == wire.ControlEchoRequest {
			count++
		}
	}
	return count
}

func TestEchoSessionWaitDoesNotAccumulateSendPermits(t *testing.T) {
	n, link, l, p, out := startUnitE2E(t)
	releaseActions(out)
	out = nil
	for i := range 3 {
		l.lastReceive = Time(i) * Second
		n.Handle(Time(i)*Second, Event{Kind: ControlRequest, Control: Control{ID: uint64(i + 1), Kind: ControlPing, Peer: 2}}, &out)
		releaseActions(out)
		out = nil
	}
	n.now = Second * 5 / 2
	response, remote := unitE2EResponse(t, n, p.e2e.pending, 1, 95, nil)
	injectLink(n, n.now, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, response), &out)
	releaseActions(out)
	out = nil
	injectE2E(t, n, link, l, remoteE2EFrame(t, remote, p.e2e.pending.index, wire.TypeE2EConfirm, []byte{1, 0, 0, 0}), &out)
	first := countEchoRequests(t, link, remote, out)
	releaseActions(out)
	out = nil
	if first != 1 {
		t.Fatal("session establishment released a diagnostic burst to one peer", first)
	}
	for _, at := range []Time{3 * Second, Second * 7 / 2} {
		n.Handle(at, Event{Kind: Tick}, &out)
		got := countEchoRequests(t, link, remote, out)
		releaseActions(out)
		out = nil
		want := 0
		if at == Second*7/2 {
			want = 1
		}
		if got != want {
			t.Fatal("diagnostic rate is not paced from actual dispatch", at, got, want)
		}
	}
}

func TestEchoGlobalReservationsRemainBoundedWhileWaiting(t *testing.T) {
	env, _ := nodePolicy(t, 21, 0)
	n, out := bootNode(t, env)
	releaseActions(out)
	out = nil
	for peer := uint8(2); peer <= 21; peer++ {
		n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: uint64(peer), Kind: ControlPing, Peer: peer}}, &out)
		releaseActions(out)
		out = nil
	}
	n.Handle(Second, Event{Kind: Tick}, &out)
	releaseActions(out)
	out = nil
	granted := func() int {
		count := 0
		for _, r := range n.sessions.diagnostic {
			if r.phase != diagnosticUnused && r.phase >= diagnosticWaitingSession && r.phase != diagnosticSent {
				count++
			}
		}
		return count
	}
	if got := granted(); got != 16 {
		t.Fatal("waiting diagnostics accumulated global burst permits", got)
	}
	n.Handle(Second, Event{Kind: ControlRequest, Control: Control{ID: 2, Kind: ControlCancel}}, &out)
	defer releaseActions(out)
	if got := granted(); got != 16 {
		t.Fatal("cancellation did not release its reservation for another peer", got)
	}
}

func TestEchoReusedSlotDoesNotOvertakeWaitingRequest(t *testing.T) {
	n, link, remote, l, _ := unitE2E(t)
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlPing, Peer: 2}}, &out)
	_ = controlsFromActions(t, link, remote, out)
	releaseActions(out)
	out = nil
	first := n.sessions.diagnostic[0]
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 2, Kind: ControlPing, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	waitingID := n.sessions.diagnostic[1].requestID
	n.now = Second / 10
	injectE2E(t, n, link, l, remoteE2EFrame(t, remote, n.E2E(2).Index, wire.TypeControl, echoBody(t, first, 64, false)), &out)
	releaseActions(out)
	out = nil
	n.Handle(n.now, Event{Kind: ControlRequest, Control: Control{ID: 3, Kind: ControlPing, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	// The physical transport stays available while the coordinator waits.
	l.lastReceive = Second
	n.Handle(Second, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	controls := controlsFromActions(t, link, remote, out)
	if len(controls) != 1 || controls[0].Op != wire.ControlEchoRequest || controls[0].RequestID != waitingID {
		t.Fatal("a reused slot overtook a waiting diagnostic", controls)
	}
}
