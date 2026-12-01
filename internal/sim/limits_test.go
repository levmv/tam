package sim

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"tam/internal/node"
)

func TestLossyNetworkCannotUseReliableCompletionCapacity(t *testing.T) {
	w := testWorld(t, 1, Options{MaxEvents: 1})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	if err := w.SetPath(addressA, addressB, Path{DuplicatePermille: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := w.PlanSend(a, SendPlan{CompletionDelay: 5}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 42, true)
	run(t, w, 5)
	if events := w.Engine(a).(*probe).events; len(events) != 1 || events[0].kind != node.SendDone || events[0].err != nil {
		t.Fatal("network congestion lost an I/O completion")
	}
	if len(w.Engine(b).(*probe).events) != 0 || w.NetworkInUse() != 0 {
		t.Fatal("full network queue leaked packet buffers")
	}
	drops := 0
	for _, e := range w.Trace() {
		if e.Kind == TraceDrop && e.Code == DropNetworkQueue {
			drops++
		}
	}
	if drops != 2 {
		t.Fatal("network queue drops were not diagnosed")
	}
}

func TestReceiverAndNetworkPoolBudgets(t *testing.T) {
	w := testWorld(t, 1, Options{HostBuffers: 1, NetworkBuffers: 2})
	_, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	held, ok := w.live(b).pool.Acquire()
	if !ok {
		t.Fatal("unexpected pool exhaustion")
	}
	w.datagram(addressA, addressB, []byte{1}, 10)
	w.datagram(addressA, addressB, []byte{2}, 10)
	w.datagram(addressA, addressB, []byte{3}, 10)
	if w.NetworkInUse() != 2 {
		t.Fatal("network grew beyond its packet budget")
	}
	run(t, w, 10)
	if len(w.Engine(b).(*probe).events) != 0 || w.NetworkInUse() != 0 {
		t.Fatal("receiver pool drops leaked network buffers")
	}
	held.Release()
}

func TestTunIngressCopiesPacketsAndReportsOverflow(t *testing.T) {
	w := testWorld(t, 1, Options{})
	id := addProbe(t, w, addressA, false)
	packet := []byte{42}
	for range node.PacketCapacity {
		if err := w.InjectTun(id, packet); err != nil {
			t.Fatal(err)
		}
	}
	packet[0] = 99
	if err := w.InjectTun(id, packet); err != node.ErrBusy {
		t.Fatalf("full TUN ingress did not report a drop: %v", err)
	}
	if w.PoolInUse(id) != node.PacketCapacity {
		t.Fatal("rejected TUN packet retained a lease")
	}
	drops := 0
	for _, entry := range w.Trace() {
		if entry.Kind == TraceDrop && entry.Host == id && entry.Code == DropIngressQueue {
			drops++
		}
	}
	if drops != 1 {
		t.Fatal("TUN ingress overflow was absent from the journal")
	}
	run(t, w, 0)
	events := w.Engine(id).(*probe).events
	if len(events) != node.PacketCapacity || w.PoolInUse(id) != 0 {
		t.Fatal("TUN ingress lost admitted packets or retained their leases")
	}
	for _, event := range events {
		if event.kind != node.ReceiveTun || event.value != 42 {
			t.Fatal("TUN ingress retained the caller's mutable packet")
		}
	}
}

// failingBurst transfers three leases, with an invalid action between two
// writes. The loop must return the unconsumed tail when dispatch fails.
type failingBurst struct {
	env     node.Env
	pending bool
}

func (e *failingBurst) NextDeadline() node.Time {
	if e.pending {
		return 0
	}
	return node.Never
}
func (e *failingBurst) Close() {}
func (e *failingBurst) Handle(_ node.Time, _ node.Event, out *[]node.Action) {
	e.pending = false
	for _, kind := range []node.ActionKind{node.Send, 255, node.Send} {
		b, ok := e.env.Pool.Acquire()
		if !ok {
			panic("test: burst exhausted the host pool")
		}
		*out = append(*out, node.Action{Kind: kind, Packet: node.Packet{Buffer: b.Window(0, 1), Remote: addressB}})
	}
}

func TestDispatchFailureAndCloseReturnAllLeases(t *testing.T) {
	w := testWorld(t, 1, Options{})
	id := add(t, w, addressA, node.LoadedState{}, func(env node.Env, _ node.LoadedState) node.Engine {
		return &failingBurst{env: env, pending: true}
	})
	w.datagram(addressB, addressA, []byte{42}, 100)
	if err := w.RunUntil(0); err != ErrAction {
		t.Fatalf("invalid action was not rejected: %v", err)
	}
	if w.PoolInUse(id) != 1 || w.NetworkInUse() != 1 {
		t.Fatal("dispatch failure did not return exactly the unconsumed actions")
	}
	w.Close()
	w.Close()
	if w.PoolInUse(id) != 0 || w.NetworkInUse() != 0 {
		t.Fatal("shutdown after a failed batch leaked pending writes/datagrams")
	}
}

func TestTraceAndStepLimitsAreExplicitErrors(t *testing.T) {
	t.Run("trace", func(t *testing.T) {
		w := testWorld(t, 1, Options{MaxTrace: 1, MaxSteps: 1})
		id := addProbe(t, w, addressA, false)
		if err := w.Control(id, node.Control{Kind: node.ControlStatus}); err != nil {
			t.Fatal(err)
		}
		if err := w.RunUntil(0); err != ErrTraceFull {
			t.Fatalf("trace overflow was silent: %v", err)
		}
	})
	t.Run("steps", func(t *testing.T) {
		w := testWorld(t, 1, Options{MaxSteps: 3})
		add(t, w, addressA, node.LoadedState{}, func(node.Env, node.LoadedState) node.Engine { return &spinning{} })
		if err := w.RunUntil(0); err != ErrSteps {
			t.Fatalf("unbounded zero-time actor did not stop: %v", err)
		}
	})
	t.Run("exactly sufficient steps", func(t *testing.T) {
		w := testWorld(t, 1, Options{MaxSteps: 1})
		a := addProbe(t, w, addressA, false)
		addProbe(t, w, addressB, false)
		if err := w.SetPath(addressA, addressB, Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
		emit(t, w, a, addressB, 1, false)
		run(t, w, 0)
	})
}

type spinning struct{}

func (*spinning) NextDeadline() node.Time                      { return 0 }
func (*spinning) Handle(node.Time, node.Event, *[]node.Action) {}
func (*spinning) Close()                                       {}

func TestCapturesAndJournalHaveDifferentOwnership(t *testing.T) {
	w := testWorld(t, 1, Options{Captures: 2})
	id := addProbe(t, w, addressA, false)
	if w.live(id).tun != nil {
		t.Fatal("empty host preallocated TUN captures")
	}
	payload := []byte("tam-invite-public-test-sentinel")
	b, _ := w.live(id).pool.Acquire()
	b = b.Window(0, len(payload))
	copy(b.Bytes(), payload)
	if err := w.Dispatch(id, node.Action{Kind: node.WriteTun, Packet: node.Packet{Buffer: b}}); err != nil {
		t.Fatal(err)
	}
	if w.PoolInUse(id) != 0 || !bytes.Equal(w.Tun(id)[0].Data[:len(payload)], payload) {
		t.Fatal("virtual TUN retained the writer's lease")
	}
	if cap(w.live(id).tun) != w.options.Captures {
		t.Fatal("first TUN write did not allocate the configured capture budget")
	}
	if err := w.PlanSend(id, SendPlan{Err: errors.New(string(payload))}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, id, addressB, 42, true)
	run(t, w, 0)
	if bytes.Contains([]byte(fmt.Sprint(w.Trace())), payload) {
		t.Fatal("journal contains packet/error contents")
	}
	w.ClearCaptures(id)
	if len(w.Tun(id)) != 0 || len(w.Responses(id)) != 0 {
		t.Fatal("capture buffers were not reset")
	}
}

func TestTunCaptureBudgetReleasesOverflowLease(t *testing.T) {
	w := testWorld(t, 1, Options{Captures: 2})
	id := addProbe(t, w, addressA, false)
	write := func(value byte) error {
		b, ok := w.live(id).pool.Acquire()
		if !ok {
			t.Fatal("test exhausted packet storage")
		}
		b = b.Window(0, 1)
		b.Bytes()[0] = value
		return w.Dispatch(id, node.Action{Kind: node.WriteTun, Packet: node.Packet{Buffer: b}})
	}
	if err := write(1); err != nil {
		t.Fatal(err)
	}
	w.ClearCaptures(id)
	for _, value := range []byte{2, 3} {
		if err := write(value); err != nil {
			t.Fatal(err)
		}
	}
	if err := write(4); err != ErrCapture {
		t.Fatalf("capture overflow returned %v, want ErrCapture", err)
	}
	if w.PoolInUse(id) != 0 || len(w.Tun(id)) != 2 || w.Tun(id)[0].Data[0] != 2 || w.Tun(id)[1].Data[0] != 3 {
		t.Fatal("capture overflow leaked a lease or changed accepted packets")
	}
}

func TestUnsupportedPolicyAdapterDoesNotReportSuccess(t *testing.T) {
	w := testWorld(t, 1, Options{})
	id := addProbe(t, w, addressA, false)
	p := w.Engine(id).(*probe)
	revision := node.Revision{Version: 7, Hash: [32]byte{1, 2, 3}}
	op, err := p.ops.Start(node.PolicyOperation)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Dispatch(id, node.Action{Kind: node.ApplyPolicy, Op: op, Revision: revision}); err != nil {
		t.Fatal(err)
	}
	run(t, w, 0)
	if len(p.events) != 1 || p.ops.Pending() != 0 {
		t.Fatal("unsupported adapter omitted its completion")
	}
	if ev := p.events[0]; ev.err != node.ErrUnsupported || ev.revision != revision {
		t.Fatal("unimplemented kernel work lost its error or revision")
	}
}

func TestUnscheduledReportedSendStopsWorldAndCloseDrainsPending(t *testing.T) {
	w := testWorld(t, 14, Options{MaxEvents: 1})
	id := addProbe(t, w, addressA, false)
	for len(w.heap) < cap(w.heap) {
		if !w.schedule(scheduled{at: 10, kind: deliverDatagram}) {
			t.Fatal("unexpected scheduling failure")
		}
	}
	h := w.live(id)
	op, err := h.engine.(*probe).ops.Start(node.SendOperation)
	if err != nil {
		t.Fatal(err)
	}
	packet, ok := h.pool.Acquire()
	if !ok {
		t.Fatal("packet pool exhausted")
	}
	packet = packet.Window(0, 1)
	if err := w.Dispatch(id, node.Action{Kind: node.Send, Report: true, Op: op, Packet: node.Packet{Buffer: packet, Remote: addressB}}); err != ErrEvents {
		t.Fatal("scheduling failure did not stop the world", err)
	}
	if err := w.RunUntil(10); err != ErrEvents {
		t.Fatal("a fatal scheduling failure allowed further events", err)
	}
	w.Close()
	if len(h.pending) != 0 || h.counts[node.SendOperation] != 0 || h.pool.InUse() != 0 || len(w.heap) != 0 {
		t.Fatal("fatal-world cleanup retained operations or buffers")
	}
}
