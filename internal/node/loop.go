package node

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"

	"tam/internal/ipcheck"
)

const (
	CompletionBatch = 16
	ControlBatch    = 8
	PacketBatch     = 64
	ControlCapacity = 32
	PacketCapacity  = 128
)

// Engine has one owner. Adapters may concurrently push into Loop, but Step and
// Close must run on the same owner as Handle and NextDeadline.
type Engine interface {
	Handle(Time, Event, *[]Action)
	NextDeadline() Time
	Close()
}

// Loop separates lossy network packet ingress, backpressured TUN ingress,
// bounded control requests and reliable completions. Completion capacity equals
// the total operation budget because Operations retains each slot until its
// result is consumed, even on cancel.
type Loop struct {
	engine         Engine
	ingress        sync.RWMutex
	closed         atomic.Bool
	closedCh       chan struct{}
	kernelLost     atomic.Pointer[kernelLoss]
	networkEvents  atomic.Uint32
	streamsChanged atomic.Bool
	completions    chan Event
	control        chan Event
	packets        chan Event
	tun            chan Event
	tunReady       chan struct{}
	wakeup         chan struct{}
	packetDrops    atomic.Uint64
	busyReplies    atomic.Uint64
	tunFence       atomic.Pointer[tunFence]
}

const (
	networkChange = 1 << iota
	networkResume
)

type kernelLoss struct{ err error }

type tunFence struct {
	scope ipcheck.IPv4Scope
	self4 netip.Addr
	self6 netip.Addr
	done  chan error
}

type LoopStats struct {
	PacketDrops uint64
	BusyReplies uint64
}

func NewLoop(engine Engine) *Loop {
	return NewLoopWithCapacity(engine, PacketCapacity, PacketCapacity)
}

// NewLoopWithCapacity configures independent network (UDP/stream) and TUN
// ingress queue sizes. Nonpositive capacities default to PacketCapacity.
func NewLoopWithCapacity(engine Engine, packetCapacity, tunCapacity int) *Loop {
	if packetCapacity <= 0 {
		packetCapacity = PacketCapacity
	}
	if tunCapacity <= 0 {
		tunCapacity = PacketCapacity
	}
	return &Loop{
		engine:      engine,
		closedCh:    make(chan struct{}),
		completions: make(chan Event, MaxOperations),
		control:     make(chan Event, ControlCapacity),
		packets:     make(chan Event, packetCapacity),
		tun:         make(chan Event, tunCapacity),
		tunReady:    make(chan struct{}, 1),
		wakeup:      make(chan struct{}, 1),
	}
}

// Wakeup signals that input may be ready. After Step, check HasWork and the
// engine deadline before waiting. A push that races with HasWork either shows
// up in the queues or leaves a signal on this channel.
func (l *Loop) Wakeup() <-chan struct{} { return l.wakeup }

// InvalidatePolicy cannot be lost to a full control queue. Repeated kernel
// notifications coalesce until the owner processes the loss before packets.
func (l *Loop) InvalidatePolicy(err error) { l.kernelLost.Store(&kernelLoss{err: err}); l.notify() }

func (l *Loop) NotifyNetworkChange() { l.networkEvents.Or(networkChange); l.notify() }

func (l *Loop) NotifyNetworkResume() { l.networkEvents.Or(networkResume); l.notify() }

func (l *Loop) NotifyStreamChange() { l.streamsChanged.Store(true); l.notify() }

func (l *Loop) notify() {
	select {
	case l.wakeup <- struct{}{}:
	default:
	}
}

func (l *Loop) notifyTunReady() {
	select {
	case l.tunReady <- struct{}{}:
	default:
	}
}

func (l *Loop) Stats() LoopStats {
	return LoopStats{PacketDrops: l.packetDrops.Load(), BusyReplies: l.busyReplies.Load()}
}

// PushCompletion must succeed for a live loop when adapters emit exactly one
// completion per outstanding operation. Overflow is a contract violation.
// False means the instance is closed and no longer has an event consumer.
func (l *Loop) PushCompletion(ev Event) bool {
	if _, ok := ev.Kind.Operation(); !ok {
		panic("node: non-completion event on completion queue")
	}
	l.ingress.RLock()
	defer l.ingress.RUnlock()
	if l.closed.Load() {
		return false
	}
	select {
	case l.completions <- ev:
		l.notify()
		return true
	default:
		panic("node: completion capacity invariant violated")
	}
}

// PushPacket transfers ownership even on rejection: the loop returns dropped
// buffers immediately. This keeps adapter drop paths from leaking leases.
// Network packets (ReceiveUDP/ReceiveStream) and local TUN packets (ReceiveTun)
// use separate queues so local bursts cannot evict incoming peer traffic.
func (l *Loop) PushPacket(ev Event) bool {
	if ev.Kind != ReceiveUDP && ev.Kind != ReceiveTun && ev.Kind != ReceiveStream {
		panic("node: non-packet event on packet queue")
	}
	q := l.packets
	if ev.Kind == ReceiveTun {
		q = l.tun
	}
	l.ingress.RLock()
	defer l.ingress.RUnlock()
	if !l.closed.Load() {
		select {
		case q <- ev:
			l.notify()
			return true
		default:
		}
	}
	l.packetDrops.Add(1)
	ev.Packet.Buffer.Release()
	return false
}

// PushTun enqueues a local TUN packet, waiting for queue space instead of
// dropping when the engine lags behind a local burst. This leaves excess
// packets in the kernel TUN queue where TCP pacing/qdisc can react, and yields
// immediately to the engine on single-CPU hosts. Ownership always transfers:
// on close or context cancellation the buffer is released and false is returned.
func (l *Loop) PushTun(ctx context.Context, ev Event) bool {
	if ev.Kind != ReceiveTun {
		panic("node: non-TUN event on TUN queue")
	}
	for {
		if ctx.Err() != nil {
			l.packetDrops.Add(1)
			ev.Packet.Buffer.Release()
			return false
		}
		l.ingress.RLock()
		if l.closed.Load() {
			l.ingress.RUnlock()
			l.packetDrops.Add(1)
			ev.Packet.Buffer.Release()
			return false
		}
		select {
		case l.tun <- ev:
			l.notify()
			l.ingress.RUnlock()
			return true
		default:
		}
		l.ingress.RUnlock()
		// Ensure the owner wakes if a previous wakeup raced before l.tun filled.
		l.notify()
		select {
		case <-l.tunReady:
		case <-l.closedCh:
			l.packetDrops.Add(1)
			ev.Packet.Buffer.Release()
			return false
		case <-ctx.Done():
			l.packetDrops.Add(1)
			ev.Packet.Buffer.Release()
			return false
		}
	}
}

// FenceTUN drops matching requests already queued by the device reader.
// The adapter must block admission and synchronize with the reader first.
func (l *Loop) FenceTUN(ctx context.Context, scope ipcheck.IPv4Scope, self4, self6 netip.Addr) error {
	if !scope.Active() {
		return nil
	}
	f := &tunFence{scope: scope, self4: self4, self6: self6, done: make(chan error, 1)}
	l.ingress.RLock()
	if l.closed.Load() {
		l.ingress.RUnlock()
		return ErrClosed
	}
	posted := l.tunFence.CompareAndSwap(nil, f)
	l.ingress.RUnlock()
	if !posted {
		return ErrBusy
	}
	l.notify()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-f.done:
		return err
	}
}

func (l *Loop) applyTUNFence(f *tunFence) {
	l.ingress.Lock()
	dropped := false
	for range len(l.tun) {
		ev := <-l.tun
		if f.scope.LocalRequest(ev.Packet.Buffer.Bytes(), f.self4, f.self6) {
			ev.Packet.Buffer.Release()
			l.packetDrops.Add(1)
			dropped = true
		} else {
			l.tun <- ev
		}
	}
	l.ingress.Unlock()
	if dropped {
		l.notifyTunReady()
	}
	f.done <- nil
}

// PushControl retains no request on overflow. The socket reader must return
// ErrBusy immediately rather than wait for the engine or silently discard it.
func (l *Loop) PushControl(ev Event) error {
	if ev.Kind != ControlRequest && ev.Kind != PolicyChanged && ev.Kind != NetworkChanged {
		panic("node: non-control event on control queue")
	}
	l.ingress.RLock()
	defer l.ingress.RUnlock()
	if l.closed.Load() {
		return ErrClosed
	}
	select {
	case l.control <- ev:
		l.notify()
		return nil
	default:
		l.busyReplies.Add(1)
		return ErrBusy
	}
}

func (l *Loop) HasWork() bool {
	if l.closed.Load() {
		return false
	}
	return l.kernelLost.Load() != nil || l.tunFence.Load() != nil || l.networkEvents.Load() != 0 || l.streamsChanged.Load() ||
		len(l.completions) != 0 || len(l.control) != 0 || len(l.packets) != 0 || len(l.tun) != 0
}

// Step handles completions, kernel notifications, control requests, a due Tick,
// then network packets followed by TUN packets. Snapshot the queue lengths
// before reading the clock so every selected packet or completion was
// timestamped at or before this step's time.
func (l *Loop) Step(clock func() Time, out *[]Action) {
	select {
	case <-l.wakeup:
	default:
	}
	if l.closed.Load() {
		return
	}
	if f := l.tunFence.Load(); f != nil {
		l.tunFence.Store(nil)
		l.applyTUNFence(f)
	}
	completions := min(len(l.completions), CompletionBatch)
	control := min(len(l.control), ControlBatch)
	packets := min(len(l.packets), PacketBatch)
	tunPackets := min(len(l.tun), PacketBatch)
	now := clock()
	for range completions {
		l.engine.Handle(now, <-l.completions, out)
	}
	if loss := l.kernelLost.Swap(nil); loss != nil {
		l.engine.Handle(now, Event{Kind: KernelLost, Err: loss.err}, out)
	}
	network := l.networkEvents.Swap(0)
	if network&networkResume != 0 {
		l.engine.Handle(now, Event{Kind: NetworkResumed}, out)
	} else if network&networkChange != 0 {
		l.engine.Handle(now, Event{Kind: NetworkChanged}, out)
	}
	if l.streamsChanged.Swap(false) {
		l.engine.Handle(now, Event{Kind: StreamsChanged}, out)
	}
	for range control {
		l.engine.Handle(now, <-l.control, out)
	}
	if deadline := l.engine.NextDeadline(); deadline != Never && deadline <= now {
		l.engine.Handle(now, Event{Kind: Tick}, out)
	}
	for range packets {
		l.engine.Handle(now, <-l.packets, out)
	}
	for range tunPackets {
		l.engine.Handle(now, <-l.tun, out)
	}
	if tunPackets != 0 {
		l.notifyTunReady()
	}
}

func (l *Loop) Close() {
	if !l.closed.CompareAndSwap(false, true) {
		return
	}
	close(l.closedCh)
	// Synchronize with any concurrent Push* holder and drain all queues before
	// closing the engine.
	l.ingress.Lock()
	if f := l.tunFence.Swap(nil); f != nil {
		f.done <- ErrClosed
	}
	for len(l.packets) != 0 {
		(<-l.packets).Packet.Buffer.Release()
	}
	for len(l.tun) != 0 {
		(<-l.tun).Packet.Buffer.Release()
	}
	for len(l.completions) != 0 {
		<-l.completions
	}
	for len(l.control) != 0 {
		<-l.control
	}
	l.ingress.Unlock()
	l.engine.Close()
}
