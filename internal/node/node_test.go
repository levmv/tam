package node

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/wire"
)

func testEnv(t testing.TB) Env {
	t.Helper()
	p, err := buffer.NewPool(256, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	return Env{Instance: 1, Rand: bytes.NewReader(make([]byte, 64)), Pool: p}
}

func TestAdapterReserveBoundsDataQueueAndRejectsNegative(t *testing.T) {
	env := testEnv(t)
	env.AdapterReserve = -1
	if n := New(env, LoadedState{}); n.Status().Phase != Failed || n.Status().Err != ErrEnvironment {
		t.Fatalf("negative AdapterReserve was not rejected: %+v", n.Status())
	}
	env, _ = nodePolicy(t, 2, 0)
	env.Pool, _ = buffer.NewPool(512, wire.MaxLinkMessage)
	env.AdapterReserve = 300
	n, initial := bootNode(t, env)
	releaseActions(initial)
	// Pool 512 - AdapterReserve 300 - controlQueueLimit(512)=64 = 148.
	if got := n.sessions.dataQueueLimit(); got != 148 {
		t.Fatalf("dataQueueLimit() = %d, want 148", got)
	}
}

func TestNodeListOmitsIncomingOnlyCallers(t *testing.T) {
	env, fixture := nodePolicy(t, 3, 1)
	n, initial := bootNode(t, env)
	releaseActions(initial)
	if n.sessions.peers[1] == nil {
		t.Fatal("expected an incoming-only peer")
	}
	var out []Action
	n.Handle(0, Event{Kind: ControlRequest, Control: Control{ID: 5, Kind: ControlNodeList}}, &out)
	defer releaseActions(out)
	if len(out) != 1 || out[0].Kind != ReplyControl || out[0].ControlID != 5 || out[0].Err != nil {
		t.Fatalf("unexpected response: %+v", out)
	}
	v6, err := fixture.Service.Address(2, true, false)
	if err != nil {
		t.Fatal(err)
	}
	want := VisibleNode{NodeID: 2, Name: "host-002", IPv4: netip.MustParseAddr("10.77.0.2"), IPv6: v6, Local: true}
	if entries, ok := out[0].Target.([]VisibleNode); !ok || len(entries) != 1 || entries[0] != want {
		t.Fatalf("unexpected visible nodes: %+v", out[0].Target)
	}
}

func TestStatusOnlyShowsAdvertisedAddressesAvailableToThisNode(t *testing.T) {
	for _, tc := range []struct {
		self int
		peer string
		want netip.AddrPort
	}{
		{self: 0, peer: "host-002", want: unitAddress(1)},
		{self: 1, peer: "node-1"}, // Incoming-only caller, referenced by ID.
	} {
		env, _ := nodePolicy(t, 2, tc.self)
		n, initial := bootNode(t, env)
		releaseActions(initial)
		a := n.controlStatus(Control{Name: tc.peer})
		if a.Err != nil || len(a.Peers) != 1 {
			t.Fatalf("status for %s: %+v, %v", tc.peer, a.Peers, a.Err)
		}
		addresses := a.Peers[0].TransportAddresses
		if !tc.want.IsValid() {
			if len(addresses) != 0 {
				t.Fatalf("incoming-only peer's addresses were disclosed: %v", addresses)
			}
		} else if len(addresses) != 1 || addresses[0].Profile != roster.UDP || len(addresses[0].Addresses) != 1 || addresses[0].Addresses[0] != tc.want {
			t.Fatalf("status for %s gave %v, want UDP %s", tc.peer, addresses, tc.want)
		}
	}
}

func TestBootEpochBarrierAndCompletionIdentity(t *testing.T) {
	env := testEnv(t)
	n := New(env, LoadedState{BootEpoch: 7})
	var out []Action
	b, _ := env.Pool.Acquire()
	n.Handle(0, Event{Kind: ReceiveUDP, Packet: Packet{Buffer: b}}, &out)
	if len(out) != 0 || env.Pool.InUse() != 0 {
		t.Fatal("network work escaped the boot barrier")
	}
	n.Handle(0, Event{Kind: Tick}, &out)
	if len(out) != 1 || out[0].Kind != Persist || out[0].Records.BootEpoch != 8 {
		t.Fatal("missing boot persistence action")
	}
	op := out[0].Op
	out = out[:0]
	n.Handle(1, Event{Kind: ControlRequest, Control: Control{ID: 9, Kind: ControlStatus}}, &out)
	if len(out) != 1 || out[0].Status.Phase != WaitingStorage || out[0].Status.Pending != 1 || out[0].Status.BootEpoch != 7 {
		t.Fatal("status hid pending storage")
	}
	if n.NextDeadline() != Never {
		t.Fatal("pending storage produced a busy timer")
	}
	for _, ev := range []Event{
		{Kind: StorageDone, Op: OpID{Instance: 2, Seq: op.Seq}},
		{Kind: StorageDone, Op: OpID{Instance: 1, Seq: op.Seq + 1}},
		{Kind: SendDone, Op: op},
	} {
		n.Handle(2, ev, &out)
		if n.Status().Pending != 1 || n.Status().Phase != WaitingStorage {
			t.Fatal("foreign completion released the boot operation")
		}
	}
	n.Handle(3, Event{Kind: StorageDone, Op: op}, &out)
	if n.Status().Phase != BootReady || n.Status().Pending != 0 || n.Status().BootEpoch != 8 {
		t.Fatal("boot did not finish after durable acknowledgement")
	}
	n.Handle(4, Event{Kind: StorageDone, Op: op}, &out)
	if n.Status().Counters.IgnoredCompletion != 4 {
		t.Fatal("completion was handled more than once")
	}
	b, _ = env.Pool.Acquire()
	n.Handle(5, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	if n.Status().Counters.NotReady != 1 || n.Status().Counters.NoSession != 1 || env.Pool.InUse() != 0 {
		t.Fatal("packet drop accounting or ownership is incorrect")
	}
	n.Close()
	b, _ = env.Pool.Acquire()
	n.Handle(6, Event{Kind: ReceiveUDP, Packet: Packet{Buffer: b}}, &out)
	if n.Status().Phase != Closed || env.Pool.InUse() != 0 {
		t.Fatal("closed node leaked an input buffer")
	}
}

func TestBootFailures(t *testing.T) {
	loadErr := errors.New("test: state unavailable")
	for _, tc := range []struct {
		state  LoadedState
		mutate func(*Env)
		want   error
	}{
		{state: LoadedState{Err: loadErr}, want: loadErr},
		{state: LoadedState{BootEpoch: ^uint64(0)}, want: ErrEpoch},
		{mutate: func(e *Env) { e.Instance = 0 }, want: ErrEnvironment},
		{mutate: func(e *Env) { e.Rand = nil }, want: ErrEnvironment},
		{mutate: func(e *Env) { e.Pool = nil }, want: ErrEnvironment},
	} {
		env := testEnv(t)
		if tc.mutate != nil {
			tc.mutate(&env)
		}
		n := New(env, tc.state)
		var out []Action
		n.Handle(0, Event{Kind: Tick}, &out)
		if len(out) != 0 || n.Status().Phase != Failed || n.Status().Err != tc.want || n.NextDeadline() != Never {
			t.Fatal("invalid boot was not stopped")
		}
	}
	n := New(testEnv(t), LoadedState{})
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	n.Handle(1, Event{Kind: StorageDone, Op: out[0].Op, Err: loadErr}, &out)
	if n.Status().Phase != Failed || n.Status().BootEpoch != 0 || n.Status().Pending != 0 || n.Status().Err != loadErr {
		t.Fatal("storage failure was not reported")
	}
	before := len(out)
	n.Handle(2, Event{Kind: Tick}, &out)
	if len(out) != before {
		t.Fatal("failed startup retried an unacknowledged epoch")
	}
}

func TestOperationBudgetsAndCancellation(t *testing.T) {
	o := NewOperations(1)
	ids := make(map[OperationKind][]OpID)
	for kind := StorageOperation; kind < OperationKindCount; kind++ {
		for range operationLimit(kind) {
			id, err := o.Start(kind)
			if err != nil {
				t.Fatal(err)
			}
			ids[kind] = append(ids[kind], id)
		}
		if _, err := o.Start(kind); err != ErrBusy {
			t.Fatal("operation limit was not enforced")
		}
	}
	if o.Pending() != MaxOperations {
		t.Fatal("completion capacity is smaller than the combined operation limits")
	}
	id := ids[SendOperation][0]
	if !o.Cancel(id) || o.Pending() != MaxOperations {
		t.Fatal("cancellation released an adapter-owned slot")
	}
	if _, err := o.Start(SendOperation); err != ErrBusy {
		t.Fatal("cancelled slot was reused before completion")
	}
	if found, _ := o.Complete(StorageOperation, id); found {
		t.Fatal("wrong completion kind released a slot")
	}
	if found, active := o.Complete(SendOperation, id); !found || active {
		t.Fatal("late cancelled completion was not classified")
	}
	if found, _ := o.Complete(SendOperation, id); found {
		t.Fatal("duplicate completion was accepted")
	}
	if next, err := o.Start(SendOperation); err != nil || next == id {
		t.Fatal("operation sequence was reused")
	}
	newInstance := NewOperations(2)
	current, _ := newInstance.Start(StorageOperation)
	if current.Seq != ids[StorageOperation][0].Seq {
		t.Fatal("test does not exercise numeric sequence reuse")
	}
	if found, _ := newInstance.Complete(StorageOperation, ids[StorageOperation][0]); found || newInstance.Pending() != 1 {
		t.Fatal("old instance completion reached the new process")
	}
	o = NewOperations(1)
	o.sequence = ^uint64(0) - 1
	last, err := o.Start(StorageOperation)
	if err != nil || last.Seq != ^uint64(0) {
		t.Fatal("last operation sequence was rejected")
	}
	o.Complete(StorageOperation, last)
	if _, err := o.Start(StorageOperation); err != ErrOperation {
		t.Fatal("operation sequence wrapped")
	}
	zero := NewOperations(0)
	if _, err := zero.Start(StorageOperation); err != ErrOperation {
		t.Fatal("zero instance was accepted")
	}
}

func TestTimeSaturation(t *testing.T) {
	for _, tc := range []struct{ now, delay, want Time }{{0, 0, 0}, {1, 2, 3}, {-1, 0, Never}, {0, -1, Never}, {Never - 1, 0, Never - 1}, {Never - 1, 1, Never}, {Never, 0, Never}} {
		if got := After(tc.now, tc.delay); got != tc.want {
			t.Fatalf("After(%d, %d)=%d, want %d", tc.now, tc.delay, got, tc.want)
		}
	}
}
