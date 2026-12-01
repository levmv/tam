package sim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"testing"

	"tam/internal/node"
)

var addressA = netip.MustParseAddrPort("198.51.100.1:7777")
var addressB = netip.MustParseAddrPort("198.51.100.2:7777")

func testWorld(t testing.TB, seed uint64, options Options) *World {
	t.Helper()
	w, err := New(seed, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		w.Close()
		if w.NetworkInUse() != 0 {
			t.Error("network leaked a buffer")
		}
		for _, h := range w.hosts {
			if h.pool.InUse() != 0 {
				t.Error("host leaked a buffer")
			}
		}
	})
	return w
}

func add(t testing.TB, w *World, addr netip.AddrPort, initial node.LoadedState, factory Factory) HostID {
	t.Helper()
	id, err := w.Add(addr, initial, factory)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func run(t testing.TB, w *World, until node.Time) {
	t.Helper()
	if err := w.RunUntil(until); err != nil {
		t.Fatal(err)
	}
}

func TestCrashBeforeAndAfterDurability(t *testing.T) {
	for _, cut := range []node.Time{0, 4, 5, 9, 10, 11} {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			w := testWorld(t, 1, Options{})
			id := add(t, w, addressA, node.LoadedState{BootEpoch: 7}, nil)
			old := w.Engine(id).(*node.Node)
			oldInstance := w.live(id).instance
			if err := w.PlanStorage(id, StoragePlan{Delay: 5, CompletionDelay: 5}); err != nil {
				t.Fatal(err)
			}
			run(t, w, cut)
			stored := uint64(7)
			if cut >= 5 {
				stored = 8
			}
			if w.Store(id).Load().BootEpoch != stored {
				t.Fatal("wrong durable state at crash boundary")
			}
			if cut < 10 && old.Status().Phase != node.WaitingStorage {
				t.Fatal("node became ready before acknowledgement")
			}
			if err := w.Crash(id); err != nil {
				t.Fatal(err)
			}
			if err := w.Restart(id); err != nil {
				t.Fatal(err)
			}
			run(t, w, cut+100)
			current := w.Engine(id).(*node.Node)
			if current.Status().Phase != node.BootReady || current.Status().BootEpoch != stored+1 || w.Store(id).Load().BootEpoch != stored+1 {
				t.Fatal("restart did not increment the durable epoch")
			}
			if old.Status().Phase != node.Closed || old == current || oldInstance == w.live(id).instance {
				t.Fatal("restart retained an old engine instance")
			}
			for _, e := range w.Trace() {
				if e.Kind == TraceAction && (node.ActionKind(e.Code) == node.Send || node.ActionKind(e.Code) == node.WriteTun) {
					t.Fatal("boot framework emitted protocol data")
				}
			}
		})
	}
}

func TestStorageFaultsAndStallStatus(t *testing.T) {
	for _, tc := range []struct {
		name    string
		plan    StoragePlan
		durable uint64
		partial bool
	}{
		{"not written", StoragePlan{Outcome: NotWritten, Err: ErrNoSpace}, 7, false},
		{"torn", StoragePlan{Outcome: Incomplete}, 7, true},
		{"durable write with completion error", StoragePlan{Outcome: Durable, Err: ErrWrite}, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := testWorld(t, 1, Options{})
			id := add(t, w, addressA, node.LoadedState{BootEpoch: 7}, nil)
			if err := w.PlanStorage(id, tc.plan); err != nil {
				t.Fatal(err)
			}
			run(t, w, 1)
			status := w.Engine(id).(*node.Node).Status()
			if status.Phase != node.Failed || status.Err == nil || status.BootEpoch != 7 || w.Store(id).Load().BootEpoch != tc.durable || w.Store(id).HasIncomplete() != tc.partial {
				t.Fatal("storage failure did not preserve the expected state")
			}
			if err := w.Crash(id); err != nil {
				t.Fatal(err)
			}
			if w.Store(id).HasIncomplete() {
				t.Fatal("crash retained an incomplete replacement")
			}
			if err := w.Restart(id); err != nil {
				t.Fatal(err)
			}
			run(t, w, 2)
			if w.Engine(id).(*node.Node).Status().BootEpoch != tc.durable+1 {
				t.Fatal("restart did not advance from the last durable boot epoch")
			}
		})
	}
	w := testWorld(t, 1, Options{})
	id := add(t, w, addressA, node.LoadedState{}, nil)
	if err := w.PlanStorage(id, StoragePlan{Delay: node.Never}); err != nil {
		t.Fatal(err)
	}
	run(t, w, 10*node.Second)
	if err := w.Control(id, node.Control{ID: 1, Kind: node.ControlStatus}); err != nil {
		t.Fatal(err)
	}
	run(t, w, w.Now())
	r := w.Responses(id)
	if len(r) != 1 || r[0].Status.Phase != node.WaitingStorage || r[0].Status.Pending != 1 || r[0].Status.WaitingSince != 0 || w.Store(id).Load().BootEpoch != 0 {
		t.Fatal("stalled storage was hidden or blocked control")
	}
}

func TestStorageRetryAfterIncompleteWrite(t *testing.T) {
	w := testWorld(t, 1, Options{})
	id := addProbe(t, w, addressA, false)
	p := w.Engine(id).(*probe)
	if err := w.PlanStorage(id, StoragePlan{Outcome: Incomplete}, StoragePlan{}); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		op, err := p.ops.Start(node.StorageOperation)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Dispatch(id, node.Action{Kind: node.Persist, Op: op, Records: node.Records{BootEpoch: 1}}); err != nil {
			t.Fatal(err)
		}
		run(t, w, node.Time(attempt+1))
		last := p.events[len(p.events)-1]
		if last.kind != node.StorageDone || (last.err == nil) != (attempt == 1) {
			t.Fatal("storage retry did not recover", last)
		}
	}
	if w.Store(id).Load().BootEpoch != 1 || w.Store(id).HasIncomplete() {
		t.Fatal("retry left an incomplete or stale boot record")
	}
}

type observedEvent struct {
	kind     node.EventKind
	now, at  node.Time
	source   netip.AddrPort
	local    netip.AddrPort
	value    byte
	revision node.Revision
	err      error
}

// probe exercises model adapters with opaque test bytes and records the events
// delivered to it.
type probe struct {
	env    node.Env
	ops    node.Operations
	echo   bool
	events []observedEvent
}

func (p *probe) NextDeadline() node.Time { return node.Never }
func (p *probe) Close()                  {}
func (p *probe) Handle(now node.Time, ev node.Event, out *[]node.Action) {
	entry := observedEvent{kind: ev.Kind, now: now, at: ev.At, source: ev.Packet.Remote, local: ev.Packet.Local, revision: ev.Revision, err: ev.Err}
	if ev.Kind == node.ReceiveUDP || ev.Kind == node.ReceiveTun {
		if ev.Packet.Buffer.Len() != 0 {
			entry.value = ev.Packet.Buffer.Bytes()[0]
		}
		if p.echo && ev.Kind == node.ReceiveUDP {
			*out = append(*out, node.Action{Kind: node.Send, Packet: ev.Packet})
		} else {
			ev.Packet.Buffer.Release()
		}
	}
	if kind, ok := ev.Kind.Operation(); ok {
		p.ops.Complete(kind, ev.Op)
	}
	p.events = append(p.events, entry)
}

func addProbe(t testing.TB, w *World, addr netip.AddrPort, echo bool) HostID {
	return add(t, w, addr, node.LoadedState{}, func(env node.Env, _ node.LoadedState) node.Engine {
		return &probe{env: env, ops: node.NewOperations(env.Instance), echo: echo, events: make([]observedEvent, 0, 1024)}
	})
}

func emit(t testing.TB, w *World, id HostID, destination netip.AddrPort, value byte, report bool) {
	t.Helper()
	emitFrom(t, w, id, netip.AddrPort{}, destination, value, report)
}

func emitFrom(t testing.TB, w *World, id HostID, source, destination netip.AddrPort, value byte, report bool) {
	t.Helper()
	h := w.live(id)
	b, ok := h.pool.Acquire()
	if !ok {
		t.Fatal("test exhausted host buffers")
	}
	b = b.Window(0, 64)
	for i := range b.Bytes() {
		b.Bytes()[i] = value
	}
	var op node.OpID
	if report {
		var err error
		op, err = h.engine.(*probe).ops.Start(node.SendOperation)
		if err != nil {
			b.Release()
			t.Fatal(err)
		}
	}
	if err := w.Dispatch(id, node.Action{Kind: node.Send, Op: op, Report: report, Packet: node.Packet{Local: source, Remote: destination, Buffer: b}}); err != nil {
		t.Fatal(err)
	}
}

func TestSendDoneUsesWriteTimeAndMayFollowReply(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, true)
	if err := w.PlanSend(a, SendPlan{Delay: 5, CompletionDelay: 100}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 42, true)
	run(t, w, 7)
	p := w.Engine(a).(*probe)
	if len(p.events) != 1 || p.events[0].kind != node.ReceiveUDP || p.events[0].now != 7 || p.ops.Pending() != 1 {
		t.Fatal("reply could not arrive before SendDone")
	}
	if w.PoolInUse(a) != 0 || w.PoolInUse(b) != 0 {
		t.Fatal("completed writers retained buffers")
	}
	run(t, w, 105)
	if len(p.events) != 2 || p.events[1].kind != node.SendDone || p.events[1].at != 5 || p.events[1].now != 105 || p.ops.Pending() != 0 {
		t.Fatal("send completion lost the actual kernel-write timestamp")
	}
}

func TestVirtualLossDuplicationAndReordering(t *testing.T) {
	t.Run("loss still completes send", func(t *testing.T) {
		w := testWorld(t, 1, Options{})
		a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
		if err := w.SetPath(addressA, addressB, Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
		emit(t, w, a, addressB, 1, true)
		run(t, w, 1)
		if len(w.Engine(b).(*probe).events) != 0 || len(w.Engine(a).(*probe).events) != 1 || w.Engine(a).(*probe).events[0].err != nil {
			t.Fatal("network loss was reported as local send failure")
		}
	})
	t.Run("duplicate and reorder", func(t *testing.T) {
		w := testWorld(t, 1, Options{})
		a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
		if err := w.SetPath(addressA, addressB, Path{DuplicatePermille: 1000, MinDelay: 1, MaxDelay: 1}); err != nil {
			t.Fatal(err)
		}
		if err := w.PlanSend(a, SendPlan{Delay: 20}, SendPlan{}); err != nil {
			t.Fatal(err)
		}
		emit(t, w, a, addressB, 1, false)
		emit(t, w, a, addressB, 2, false)
		run(t, w, 21)
		events := w.Engine(b).(*probe).events
		if len(events) != 4 {
			t.Fatal("duplication did not preserve both copies")
		}
		for i, want := range []byte{2, 2, 1, 1} {
			if events[i].value != want {
				t.Fatal("write/delivery delays did not reorder packets")
			}
		}
	})
}

func TestCrashCancelsJobsButNotSentDatagrams(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	if err := w.SetPath(addressA, addressB, Path{MinDelay: 10, MaxDelay: 10}); err != nil {
		t.Fatal(err)
	}
	if err := w.PlanSend(a, SendPlan{CompletionDelay: 100}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 7, true)
	run(t, w, 0)
	if err := w.Crash(a); err != nil {
		t.Fatal(err)
	}
	if err := w.Crash(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Restart(a); err != nil {
		t.Fatal(err)
	}
	if err := w.Restart(b); err != nil {
		t.Fatal(err)
	}
	run(t, w, 200)
	if len(w.Engine(a).(*probe).events) != 0 {
		t.Fatal("old adapter completion reached a new instance")
	}
	if events := w.Engine(b).(*probe).events; len(events) != 1 || events[0].value != 7 {
		t.Fatal("crash incorrectly deleted an already sent network packet")
	}
}

func TestCrashHeapCompactionReleasesOnlyStoppedHost(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	for i := 0; i < 32; i++ {
		if err := w.PlanSend(a, SendPlan{Delay: node.Time(33 - i)}); err != nil {
			t.Fatal(err)
		}
		if err := w.PlanSend(b, SendPlan{Delay: node.Time(i + 1)}); err != nil {
			t.Fatal(err)
		}
		emit(t, w, a, addressB, 1, false)
		emit(t, w, b, addressA, 2, false)
	}
	if err := w.Crash(a); err != nil {
		t.Fatal(err)
	}
	if w.PoolInUse(a) != 0 || w.PoolInUse(b) != 32 {
		t.Fatal("crash leaked or stole pending writer buffers")
	}
	if err := w.Restart(a); err != nil {
		t.Fatal(err)
	}
	run(t, w, 100)
	if len(w.Engine(a).(*probe).events) != 32 || len(w.Engine(b).(*probe).events) != 0 {
		t.Fatal("heap filtering corrupted surviving events")
	}
}

func TestSeedDeterminismAndFreshRestartRandomness(t *testing.T) {
	var hashes [2][32]byte
	var draws [2][128]byte
	for iteration := range hashes {
		w := testWorld(t, 123, Options{})
		a := addProbe(t, w, addressA, false)
		addProbe(t, w, addressB, false)
		if err := w.SetPath(addressA, addressB, Path{LossPermille: 300, DuplicatePermille: 500, MinDelay: 1, MaxDelay: 100}); err != nil {
			t.Fatal(err)
		}
		before := make([]byte, 64)
		if _, err := io.ReadFull(w.Engine(a).(*probe).env.Rand, before); err != nil {
			t.Fatal(err)
		}
		for i := range 96 {
			emit(t, w, a, addressB, byte(i), false)
		}
		run(t, w, 101)
		if err := w.Crash(a); err != nil {
			t.Fatal(err)
		}
		if err := w.Restart(a); err != nil {
			t.Fatal(err)
		}
		after := make([]byte, 64)
		if _, err := io.ReadFull(w.Engine(a).(*probe).env.Rand, after); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(before, after) {
			t.Fatal("restart rewound the random stream")
		}
		copy(draws[iteration][:64], before)
		copy(draws[iteration][64:], after)
		hashes[iteration] = w.TraceHash()
	}
	if hashes[0] != hashes[1] {
		t.Fatal("same seed and inputs produced a different action journal")
	}
	if draws[0] != draws[1] {
		t.Fatal("node randomness is not deterministic across identical simulations")
	}
}

func TestControlOverflowReturnsBusy(t *testing.T) {
	w := testWorld(t, 1, Options{})
	id := add(t, w, addressA, node.LoadedState{}, nil)
	for i := range node.ControlCapacity + 3 {
		err := w.Control(id, node.Control{ID: uint64(i + 1), Kind: node.ControlStatus})
		if (err == nil) != (i < node.ControlCapacity) {
			t.Fatal("wrong control admission result")
		}
	}
	if len(w.Responses(id)) != 3 {
		t.Fatal("busy requests waited for the engine")
	}
	run(t, w, 0)
	if len(w.Responses(id)) != node.ControlCapacity+3 {
		t.Fatal("control replies were lost")
	}
}

func TestHeapAgainstSortedOracle(t *testing.T) {
	w := &World{heap: make([]scheduled, 0, 128)}
	var want []scheduled
	for i := 0; i < 100; i++ {
		at := node.Time((i * 73) % 19)
		if !w.schedule(scheduled{at: at}) {
			t.Fatal("unexpected heap exhaustion")
		}
		want = append(want, scheduled{at: at, sequence: uint64(i + 1)})
	}
	sort.Slice(want, func(i, j int) bool { return earlier(want[i], want[j]) })
	for _, e := range want {
		if got := w.pop(); got.at != e.at || got.sequence != e.sequence {
			t.Fatal("heap differs from sorted oracle")
		}
	}
}

func FuzzHeap(f *testing.F) {
	f.Add([]byte{1, 2, 3, 4, 0, 0, 3, 2})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			return
		}
		w := &World{heap: make([]scheduled, 0, 1024)}
		var want []scheduled
		for len(data) >= 2 {
			at := node.Time(binary.LittleEndian.Uint16(data[:2]))
			data = data[2:]
			if !w.schedule(scheduled{at: at}) {
				t.Fatal("unexpected heap exhaustion")
			}
			want = append(want, scheduled{at: at, sequence: w.sequence})
		}
		sort.Slice(want, func(i, j int) bool { return earlier(want[i], want[j]) })
		for _, e := range want {
			if got := w.pop(); got.at != e.at || got.sequence != e.sequence {
				t.Fatal("heap differs from sorted oracle")
			}
		}
	})
}

func TestFailedKernelWriteCompletesAndReleases(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	if err := w.PlanSend(a, SendPlan{Delay: 5, Err: ErrWrite}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 42, true)
	run(t, w, 10)
	p := w.Engine(a).(*probe)
	if len(p.events) != 1 || !errors.Is(p.events[0].err, ErrWrite) || p.events[0].at != 0 || p.ops.Pending() != 0 || w.PoolInUse(a) != 0 || len(w.Engine(b).(*probe).events) != 0 {
		t.Fatal("failed kernel write did not complete cleanly")
	}
}
