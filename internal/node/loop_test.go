package node

import (
	"context"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"tam/internal/buffer"
	"tam/internal/ipcheck"
	"tam/internal/testnet"
)

type orderedEngine struct {
	deadline Time
	seen     []EventKind
	refill   func(Event)
}

func (e *orderedEngine) NextDeadline() Time { return e.deadline }
func (e *orderedEngine) Close()             {}
func (e *orderedEngine) Handle(_ Time, ev Event, _ *[]Action) {
	e.seen = append(e.seen, ev.Kind)
	if ev.Kind == Tick {
		e.deadline = Never
	}
	if ev.Kind == ReceiveUDP || ev.Kind == ReceiveTun {
		ev.Packet.Buffer.Release()
	}
	if e.refill != nil {
		e.refill(ev)
	}
}

func TestLoopFairBatchesAndOverflow(t *testing.T) {
	env := testEnv(t)
	e := &orderedEngine{deadline: 0, seen: make([]EventKind, 0, 512)}
	l := NewLoop(e)
	defer l.Close()
	for range MaxOperations {
		l.PushCompletion(Event{Kind: SendDone})
	}
	for range ControlCapacity {
		if err := l.PushControl(Event{Kind: ControlRequest}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.PushControl(Event{Kind: ControlRequest}); err != ErrBusy {
		t.Fatal("full control reader did not receive busy")
	}
	for i := range PacketCapacity + 3 {
		b, ok := env.Pool.Acquire()
		if !ok {
			t.Fatal("unexpected pool exhaustion")
		}
		accepted := l.PushPacket(Event{Kind: ReceiveUDP, Packet: Packet{Buffer: b}})
		if accepted != (i < PacketCapacity) {
			t.Fatal("packet queue limit is incorrect")
		}
	}
	var out []Action
	l.Step(func() Time { return 0 }, &out)
	want := make([]EventKind, 0, CompletionBatch+ControlBatch+1+PacketBatch)
	for range CompletionBatch {
		want = append(want, SendDone)
	}
	for range ControlBatch {
		want = append(want, ControlRequest)
	}
	want = append(want, Tick)
	for range PacketBatch {
		want = append(want, ReceiveUDP)
	}
	if len(e.seen) != len(want) {
		t.Fatal("loop did not respect batch bounds")
	}
	for i := range want {
		if e.seen[i] != want[i] {
			t.Fatal("wrong dispatch priority")
		}
	}
	if l.Stats().PacketDrops != 3 || l.Stats().BusyReplies != 1 || env.Pool.InUse() != PacketCapacity-PacketBatch {
		t.Fatal("queue drop accounting leaked ownership")
	}
	l.Close()
	if env.Pool.InUse() != 0 || l.PushCompletion(Event{Kind: StorageDone}) || l.PushControl(Event{Kind: ControlRequest}) != ErrClosed {
		t.Fatal("closed loop retained work")
	}
}

func TestReplenishedCompletionsDoNotStarveTick(t *testing.T) {
	e := &orderedEngine{deadline: 1}
	l := NewLoop(e)
	defer l.Close()
	e.refill = func(ev Event) {
		if ev.Kind == SendDone {
			l.PushCompletion(ev)
		}
	}
	for range MaxOperations {
		l.PushCompletion(Event{Kind: SendDone})
	}
	var out []Action
	l.Step(func() Time { return 1 }, &out)
	if len(e.seen) != CompletionBatch+1 || e.seen[CompletionBatch] != Tick {
		t.Fatal("timer was starved by a replenished completion queue")
	}
}

func TestLoopDefersEventsPublishedDuringClockRead(t *testing.T) {
	e := &orderedEngine{deadline: Never}
	l := NewLoop(e)
	defer l.Close()
	l.PushPacket(Event{Kind: ReceiveTun})
	var out []Action
	l.Step(func() Time {
		// The producers publish events after this step sampled time 1.
		l.PushCompletion(Event{Kind: SendDone, At: 2})
		l.PushPacket(Event{Kind: ReceiveUDP, At: 2})
		return 1
	}, &out)
	if len(e.seen) != 1 || e.seen[0] != ReceiveTun || !l.HasWork() {
		t.Fatalf("unexpected first batch: %v", e.seen)
	}
	l.Step(func() Time { return 2 }, &out)
	if len(e.seen) != 3 || e.seen[1] != SendDone || e.seen[2] != ReceiveUDP || l.HasWork() {
		t.Fatalf("concurrent events were not drained on the next step: %v", e.seen)
	}
}

func TestConcurrentIngressHasOneEngineOwner(t *testing.T) {
	env := testEnv(t)
	n := New(env, LoadedState{})
	l := NewLoop(n)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 500 {
				for {
					b, ok := env.Pool.Acquire()
					if !ok {
						runtime.Gosched()
						continue
					}
					l.PushPacket(Event{Kind: ReceiveUDP, Packet: Packet{Buffer: b}})
					break
				}
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var out []Action
	for {
		l.Step(func() Time { return 0 }, &out)
		out = out[:0] // The persistence action has no packet lease.
		select {
		case <-done:
			l.Close()
			if env.Pool.InUse() != 0 {
				t.Fatal("concurrent ingress leaked buffers")
			}
			return
		default:
			runtime.Gosched()
		}
	}
}

func TestCloseRejectsConcurrentPacketIngress(t *testing.T) {
	env := testEnv(t)
	l := NewLoop(New(env, LoadedState{}))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 4 {
		wg.Go(func() {
			<-start
			for range 500 {
				b, ok := env.Pool.Acquire()
				if ok {
					l.PushPacket(Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}})
				}
			}
		})
	}
	close(start)
	l.Close()
	wg.Wait()
	if env.Pool.InUse() != 0 || l.HasWork() {
		t.Fatal("shutdown raced with ingress and retained a packet")
	}
	b, _ := env.Pool.Acquire()
	if l.PushPacket(Event{Kind: ReceiveUDP, Packet: Packet{Buffer: b}}) || env.Pool.InUse() != 0 {
		t.Fatal("closed ingress did not return a rejected lease")
	}
}

func TestTUNFenceDropsOnlyQueuedRequestsForChangedDestinations(t *testing.T) {
	env := testEnv(t)
	e := &orderedEngine{deadline: Never}
	l := NewLoop(e)
	defer l.Close()
	self := netip.MustParseAddr("10.77.0.1")
	changed := netip.MustParseAddr("8.8.8.8")
	retained := netip.MustParseAddr("8.8.8.9")
	scope := ipcheck.IPv4Scope{Prefix: netip.MustParsePrefix("8.8.8.0/24"),
		Except: []netip.Prefix{netip.PrefixFrom(retained, 32)}}
	packet := func(destination netip.Addr) buffer.Buffer {
		t.Helper()
		b, ok := env.Pool.Acquire()
		if !ok {
			t.Fatal("packet pool exhausted")
		}
		raw := testnet.UDPPacket(self, destination, 64)
		b = b.Window(0, len(raw))
		copy(b.Bytes(), raw)
		return b
	}
	push := func(addr netip.Addr) {
		l.PushPacket(Event{Kind: ReceiveTun, Packet: Packet{Buffer: packet(addr)}})
	}
	for range PacketCapacity / 2 {
		push(changed)
		push(retained)
	}
	<-l.Wakeup()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- l.FenceTUN(ctx, scope, self, netip.Addr{}) }()
	select {
	case <-l.Wakeup():
	case <-ctx.Done():
		t.Fatal("TUN fence did not wake the owner")
	}
	var out []Action
	l.Step(func() Time { return 0 }, &out)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(e.seen) != PacketCapacity/2 {
		t.Fatal("a stale packet survived the fence or the independent packet was lost")
	}
	push(retained)
	push(changed)
	l.Step(func() Time { return 0 }, &out)
	if len(e.seen) != PacketCapacity/2+2 || l.Stats().PacketDrops != PacketCapacity/2 || env.Pool.InUse() != 0 {
		t.Fatalf("bad fence accounting: %v, %+v, %d buffers", e.seen, l.Stats(), env.Pool.InUse())
	}
}

func TestLoopPushTunBackpressureAndIsolation(t *testing.T) {
	env := testEnv(t)
	e := &orderedEngine{deadline: Never}
	l := NewLoopWithCapacity(e, 4, 2)
	defer l.Close()

	acquire := func() buffer.Buffer {
		t.Helper()
		b, ok := env.Pool.Acquire()
		if !ok {
			t.Fatal("unexpected pool exhaustion")
		}
		return b
	}

	// Fill the TUN queue to capacity.
	for range 2 {
		if !l.PushTun(t.Context(), Event{Kind: ReceiveTun, Packet: Packet{Buffer: acquire()}}) {
			t.Fatal("PushTun rejected packet before capacity")
		}
	}
	// A full TUN queue must not reject or starve incoming network packets.
	if !l.PushPacket(Event{Kind: ReceiveUDP, Packet: Packet{Buffer: acquire()}}) {
		t.Fatal("full TUN queue rejected incoming UDP packet")
	}

	// Next PushTun blocks until Step drains l.tun.
	pushed := make(chan bool, 1)
	go func() {
		pushed <- l.PushTun(t.Context(), Event{Kind: ReceiveTun, Packet: Packet{Buffer: acquire()}})
	}()
	select {
	case <-pushed:
		t.Fatal("PushTun did not block when TUN queue was full")
	case <-time.After(20 * time.Millisecond):
	}

	var out []Action
	l.Step(func() Time { return 0 }, &out)
	if len(e.seen) != 3 || e.seen[0] != ReceiveUDP || e.seen[1] != ReceiveTun || e.seen[2] != ReceiveTun {
		t.Fatalf("expected UDP before TUN in step, got %v", e.seen)
	}
	select {
	case ok := <-pushed:
		if !ok {
			t.Fatal("blocked PushTun failed after drain")
		}
	case <-time.After(time.Second):
		t.Fatal("PushTun did not wake after Step drained TUN queue")
	}
	l.Step(func() Time { return 1 }, &out)
	if len(e.seen) != 4 || l.Stats().PacketDrops != 0 || env.Pool.InUse() != 0 {
		t.Fatalf("unexpected accounting: seen=%d stats=%+v inUse=%d", len(e.seen), l.Stats(), env.Pool.InUse())
	}

	// Already-cancelled context must reject immediately even when l.tun has space.
	cancelledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	if l.PushTun(cancelledCtx, Event{Kind: ReceiveTun, Packet: Packet{Buffer: acquire()}}) {
		t.Fatal("PushTun accepted packet with already-cancelled context")
	}
	if l.HasWork() || env.Pool.InUse() != 0 || l.Stats().PacketDrops != 1 {
		t.Fatalf("cancelled PushTun retained packet or miscounted drop: hasWork=%t inUse=%d stats=%+v",
			l.HasWork(), env.Pool.InUse(), l.Stats())
	}

	// Context cancellation releases a blocked PushTun lease without leaking.
	for range 2 {
		l.PushTun(t.Context(), Event{Kind: ReceiveTun, Packet: Packet{Buffer: acquire()}})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancelDone := make(chan bool, 1)
	go func() {
		cancelDone <- l.PushTun(ctx, Event{Kind: ReceiveTun, Packet: Packet{Buffer: acquire()}})
	}()
	cancel()
	select {
	case ok := <-cancelDone:
		if ok {
			t.Fatal("cancelled PushTun unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled PushTun did not unblock")
	}

	// Close unblocks a waiting PushTun and releases all queued buffers.
	closeDone := make(chan bool, 1)
	go func() {
		closeDone <- l.PushTun(t.Context(), Event{Kind: ReceiveTun, Packet: Packet{Buffer: acquire()}})
	}()
	select {
	case <-closeDone:
		t.Fatal("PushTun returned before Close")
	case <-time.After(20 * time.Millisecond):
	}
	l.Close()
	select {
	case ok := <-closeDone:
		if ok {
			t.Fatal("PushTun succeeded after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock PushTun")
	}
	if env.Pool.InUse() != 0 {
		t.Fatalf("PushTun leaked %d buffers", env.Pool.InUse())
	}
}
