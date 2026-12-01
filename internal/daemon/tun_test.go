package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/testnet"
)

type blockedDevice struct {
	started, interrupted chan struct{}
	written              chan byte
	once                 sync.Once
	calls                atomic.Int32
}

func (f *blockedDevice) Read([]byte) (int, error)        { return 0, io.EOF }
func (f *blockedDevice) Close() error                    { return nil }
func (f *blockedDevice) SetReadDeadline(time.Time) error { return nil }
func (f *blockedDevice) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		f.once.Do(func() { close(f.interrupted) })
	}
	return nil
}
func (f *blockedDevice) Write(raw []byte) (int, error) {
	if f.calls.Add(1) == 1 {
		close(f.started)
		<-f.interrupted
		return 0, os.ErrDeadlineExceeded
	}
	f.written <- raw[0]
	return len(raw), nil
}

type completionEngine struct{ done chan node.Event }

func (e *completionEngine) Handle(_ node.Time, ev node.Event, _ *[]node.Action) { e.done <- ev }
func (e *completionEngine) NextDeadline() node.Time                             { return node.Never }
func (e *completionEngine) Close()                                              {}

func TestPolicyBarrierInterruptsAndDiscardsOldTUNWrites(t *testing.T) {
	f := &blockedDevice{started: make(chan struct{}), interrupted: make(chan struct{}), written: make(chan byte, 1)}
	engine := &completionEngine{done: make(chan node.Event, 1)}
	d := &Daemon{tun: f, loop: node.NewLoop(engine), tunJobs: make(chan tunJob, node.PacketCapacity+1)}
	defer d.loop.Close()
	pool, err := buffer.NewPool(3, 1280)
	if err != nil {
		t.Fatal(err)
	}
	var applied atomic.Bool
	d.applyPolicy = func(context.Context, node.Action) error {
		select {
		case <-f.interrupted:
		default:
			t.Error("apply ran before the old write was interrupted")
		}
		applied.Store(true)
		return nil
	}
	d.tunGeneration.Store(1)
	done := make(chan struct{})
	go func() { d.writeTUN(context.Background()); close(done) }()
	packet := func(tag byte) {
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("pool exhausted")
		}
		b = b.Window(0, 1)
		b.Bytes()[0] = tag
		d.dispatch(&node.Action{Kind: node.WriteTun, Packet: node.Packet{Buffer: b}})
	}
	packet(1)
	select {
	case <-f.started:
	case <-time.After(time.Second):
		t.Fatal("writer did not block")
	}
	packet(2)
	d.dispatch(&node.Action{Kind: node.ApplyPolicy, Op: node.OpID{Instance: 1, Seq: 1}})
	select {
	case <-d.loop.Wakeup():
	case <-time.After(time.Second):
		t.Fatal("barrier did not complete")
	}
	var out []node.Action
	d.loop.Step(func() node.Time { return 0 }, &out)
	ev := <-engine.done
	if ev.Kind != node.PolicyDone || ev.Err != nil || !applied.Load() {
		t.Fatal("invalid policy completion", ev)
	}
	packet(3)
	select {
	case tag := <-f.written:
		if tag != 3 {
			t.Fatal("old queued packet reached TUN after policy acknowledgment", tag)
		}
	case <-time.After(time.Second):
		t.Fatal("new generation did not write")
	}
	close(d.tunJobs)
	<-done
	if f.calls.Load() != 2 || pool.InUse() != 0 {
		t.Fatal("barrier retained or wrote old packets", f.calls.Load(), pool.InUse())
	}
}

func TestTUNQueueReservesPolicySlotAndDropsExcessPackets(t *testing.T) {
	f := &blockedDevice{interrupted: make(chan struct{})}
	d := &Daemon{tun: f, tunJobs: make(chan tunJob, node.PacketCapacity+1)}
	pool, err := buffer.NewPool(node.PacketCapacity+1, 1280)
	if err != nil {
		t.Fatal(err)
	}
	for range node.PacketCapacity + 1 {
		b, _ := pool.Acquire()
		d.dispatch(&node.Action{Kind: node.WriteTun, Packet: node.Packet{Buffer: b}})
	}
	if pool.InUse() != node.PacketCapacity || d.tunDrops.Load() != 1 {
		t.Fatal("TUN queue overflow leaked a buffer")
	}
	policy := node.Action{Kind: node.ApplyPolicy}
	d.dispatch(&policy)
	// The caller can clear its actions before the writer receives the job.
	policy = node.Action{}
	if len(d.tunJobs) != node.PacketCapacity+1 {
		t.Fatal("full packet queue blocked the policy barrier")
	}
	close(d.tunJobs)
	for job := range d.tunJobs {
		if job.policy != nil && job.policy.Kind != node.ApplyPolicy {
			t.Error("queue retained the caller's action")
		}
		job.packet.Release()
	}
	if pool.InUse() != 0 {
		t.Fatal("draining the queue retained packet buffers")
	}
}

func TestKernelLossBlocksActionsProducedBeforeOwnerRecovery(t *testing.T) {
	f := &blockedDevice{started: make(chan struct{}), interrupted: make(chan struct{})}
	close(f.interrupted)
	d := &Daemon{tun: f, tunJobs: make(chan tunJob, 1)}
	pool, err := buffer.NewPool(1, 1280)
	if err != nil {
		t.Fatal(err)
	}
	// The observer has detected lost filters, but the engine owner has not
	// processed its notification yet. An already-produced action can acquire
	// the new generation at dispatch; that alone must not reopen TUN ingress.
	d.tunBlocked.Store(true)
	d.tunGeneration.Add(1)
	b, _ := pool.Acquire()
	d.dispatch(&node.Action{Kind: node.WriteTun, Packet: node.Packet{Buffer: b}})
	close(d.tunJobs)
	d.writeTUN(context.Background())
	if f.calls.Load() != 0 || pool.InUse() != 0 || d.tunDrops.Load() != 1 {
		t.Fatal("kernel loss allowed a late action or retained its buffer")
	}
}

type pendingReadDevice struct {
	*os.File
	read, resume, expired chan struct{}
}

func (d *pendingReadDevice) Read(b []byte) (int, error) {
	n, err := d.File.Read(b)
	if n != 0 {
		close(d.read)
		<-d.resume
	}
	return n, err
}

func (d *pendingReadDevice) SetReadDeadline(deadline time.Time) error {
	err := d.File.SetReadDeadline(deadline)
	if !deadline.IsZero() {
		close(d.expired)
	}
	return err
}

func TestRouteFenceWaitsForReaderToPublishItsPacket(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	device := &pendingReadDevice{File: reader, read: make(chan struct{}), resume: make(chan struct{}), expired: make(chan struct{})}
	pool, err := buffer.NewPool(4, 4096)
	if err != nil {
		t.Fatal(err)
	}
	engine := &completionEngine{done: make(chan node.Event, 1)}
	d := &Daemon{tun: device, pool: pool, loop: node.NewLoop(engine)}
	defer d.loop.Close()
	var resume sync.Once
	readerDone := make(chan struct{})
	go func() { d.readTUN(); close(readerDone) }()
	defer func() {
		resume.Do(func() { close(device.resume) })
		_ = reader.Close()
		<-readerDone
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatal("reader did not reach its checkpoint")
		}
	}
	if _, err := writer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	wait(device.read)
	done := make(chan error, 1)
	go func() { done <- d.fenceTUNReader(ctx, ipcheck.IPv4Scope{}, netip.Addr{}, netip.Addr{}) }()
	wait(device.expired)
	select {
	case <-done:
		t.Fatal("read fence completed before its packet was published")
	default:
	}
	resume.Do(func() { close(device.resume) })
	if err := <-done; err != nil || !d.loop.HasWork() {
		t.Fatalf("fence did not leave the in-flight packet queued: %v", err)
	}
}

type recordingTUNEngine struct {
	mu   sync.Mutex
	dsts []netip.Addr
}

func (e *recordingTUNEngine) NextDeadline() node.Time { return node.Never }
func (e *recordingTUNEngine) Close()                  {}
func (e *recordingTUNEngine) Handle(_ node.Time, ev node.Event, _ *[]node.Action) {
	if ev.Kind == node.ReceiveTun {
		if addrs, ok := ipcheck.Check(ev.Packet.Buffer.Bytes()); ok {
			e.mu.Lock()
			e.dsts = append(e.dsts, addrs.Destination)
			e.mu.Unlock()
		}
		ev.Packet.Buffer.Release()
	}
}

type countingReadDevice struct {
	*os.File
	reads   atomic.Int32
	expired chan struct{}
	once    sync.Once
}

func (d *countingReadDevice) Read(b []byte) (int, error) {
	n, err := d.File.Read(b)
	if n > 0 {
		d.reads.Add(1)
	}
	return n, err
}

func (d *countingReadDevice) SetReadDeadline(deadline time.Time) error {
	err := d.File.SetReadDeadline(deadline)
	if !deadline.IsZero() {
		d.once.Do(func() { close(d.expired) })
	}
	return err
}

func TestRouteFenceDrainsUnreadKernelPacketsWhenQueueFull(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(fds[0]), "tun-reader")
	writer := os.NewFile(uintptr(fds[1]), "tun-writer")
	defer writer.Close()
	dev := &countingReadDevice{File: reader, expired: make(chan struct{})}

	pool, err := buffer.NewPool(32, 2048)
	if err != nil {
		t.Fatal(err)
	}
	engine := &recordingTUNEngine{}
	loop := node.NewLoopWithCapacity(engine, 4, 2)
	d := &Daemon{tun: dev, pool: pool, loop: loop}

	self := netip.MustParseAddr("10.77.0.1")
	changed := netip.MustParseAddr("8.8.8.8")
	retained := netip.MustParseAddr("8.8.8.9")
	scope := ipcheck.IPv4Scope{
		Prefix: netip.MustParsePrefix("8.8.8.0/24"),
		Except: []netip.Prefix{netip.PrefixFrom(retained, 32)},
	}
	writePkt := func(dst netip.Addr) {
		t.Helper()
		if _, err := writer.Write(testnet.UDPPacket(self, dst, 64)); err != nil {
			t.Fatal(err)
		}
	}

	// Pre-fill the Go TUN queue to capacity (2) so the very next packet read
	// from the kernel fd blocks readTUN inside PushTun, leaving additional
	// affected and unaffected packets unread in the kernel socket buffer.
	for range 2 {
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("pool exhausted")
		}
		raw := testnet.UDPPacket(self, changed, 64)
		b = b.Window(0, len(raw))
		copy(b.Bytes(), raw)
		if !loop.PushPacket(node.Event{Kind: node.ReceiveTun, Packet: node.Packet{Buffer: b}}) {
			t.Fatal("prefill PushPacket failed")
		}
	}
	writePkt(changed)  // Packet read by readTUN and held while blocked in PushTun.
	writePkt(changed)  // Stale affected packet left unread in kernel queue.
	writePkt(retained) // Unaffected packet left unread in kernel queue.

	readerDone := make(chan struct{})
	go func() { d.readTUN(); close(readerDone) }()
	defer func() {
		loop.Close()
		_ = reader.Close()
		<-readerDone
	}()

	// Wait until readTUN has actually read packet #3 and entered PushTun.
	deadline := time.Now().Add(time.Second)
	for dev.reads.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("readTUN did not read packet #3 (reads=%d)", dev.reads.Load())
		}
		time.Sleep(time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	// Start the barrier sequence and wait until SetReadDeadline is armed
	// BEFORE stepping the engine. That guarantees readTUN hits
	// ErrDeadlineExceeded on its very next Read() instead of draining packets
	// #4 and #5 on the normal path, proving drainTUNBeforeFence did the work.
	fenceDone := make(chan error, 1)
	go func() {
		if err := d.fenceTUNReader(ctx, scope, self, netip.Addr{}); err != nil {
			fenceDone <- err
			return
		}
		fenceDone <- loop.FenceTUN(ctx, scope, self, netip.Addr{})
	}()
	select {
	case <-dev.expired:
	case <-ctx.Done():
		t.Fatal("fenceTUNReader did not arm read deadline")
	}

	var out []node.Action
	for {
		select {
		case err := <-fenceDone:
			if err != nil {
				t.Fatalf("fence failed: %v", err)
			}
			goto fenced
		case <-ctx.Done():
			t.Fatal("fence timed out")
		default:
			loop.Step(func() node.Time { return 0 }, &out)
			time.Sleep(time.Millisecond)
		}
	}

fenced:
	if got := dev.reads.Load(); got != 1 {
		t.Fatalf("ordinary readTUN read %d packets, want 1 (packets #4/#5 must be drained by barrier)", got)
	}
	// Reset seen destinations after the barrier (simulating PolicyDone lifting
	// routeBlocked): no stale packet may arrive after the barrier completes.
	engine.mu.Lock()
	seenBefore := append([]netip.Addr(nil), engine.dsts...)
	engine.dsts = nil
	engine.mu.Unlock()

	for loop.HasWork() {
		loop.Step(func() node.Time { return 1 }, &out)
	}

	// Verify the kernel socket buffer itself was completely drained.
	var probe [256]byte
	if n, err := unix.Read(int(reader.Fd()), probe[:]); err != unix.EAGAIN && err != unix.EWOULDBLOCK {
		t.Fatalf("kernel fd still held unread data after fence: n=%d err=%v", n, err)
	}

	engine.mu.Lock()
	seenAfter := append([]netip.Addr(nil), engine.dsts...)
	engine.mu.Unlock()
	for _, dst := range seenAfter {
		if dst == changed {
			t.Fatalf("stale affected packet survived route fence: after=%v", seenAfter)
		}
	}
	sawRetained := false
	for _, dst := range append(seenBefore, seenAfter...) {
		if dst == retained {
			sawRetained = true
		}
	}
	if !sawRetained {
		t.Fatalf("unaffected packet was lost during fence: before=%v after=%v", seenBefore, seenAfter)
	}
	loop.Close()
	_ = reader.Close()
	<-readerDone
	if pool.InUse() != 0 {
		t.Fatalf("fence leaked %d pool buffers", pool.InUse())
	}
}

func TestDrainTUNBeforeFenceKnownFIFOAndUnknownCap(t *testing.T) {
	self := netip.MustParseAddr("10.77.0.1")
	changed := netip.MustParseAddr("8.8.8.8")
	retained := netip.MustParseAddr("8.8.8.9")
	scope := ipcheck.IPv4Scope{
		Prefix: netip.MustParsePrefix("8.8.8.0/24"),
		Except: []netip.Prefix{netip.PrefixFrom(retained, 32)},
	}

	t.Run("known FIFO completes under continuous unrelated traffic", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		reader := os.NewFile(uintptr(fds[0]), "tun-reader")
		writer := os.NewFile(uintptr(fds[1]), "tun-writer")
		defer reader.Close()
		defer writer.Close()

		pool, err := buffer.NewPool(32, 2048)
		if err != nil {
			t.Fatal(err)
		}
		engine := &recordingTUNEngine{}
		loop := node.NewLoopWithCapacity(engine, 4, 16)
		defer loop.Close()
		d := &Daemon{tun: reader, pool: pool, loop: loop}

		// Queue: 2 unaffected, 1 stale affected (resets clean count), then 6
		// unaffected. With confirmed txQueueLen=4, draining requires 5
		// consecutive unaffected packets after the stale one (8 reads total),
		// leaving 1 unaffected packet unread (never hitting EAGAIN).
		seq := []netip.Addr{retained, retained, changed, retained, retained, retained, retained, retained, retained}
		for _, dst := range seq {
			if _, err := writer.Write(testnet.UDPPacket(self, dst, 64)); err != nil {
				t.Fatal(err)
			}
		}
		fence := &tunReadFence{ctx: t.Context(), scope: scope, self4: self}
		keep, err := d.drainTUNBeforeFence(t.Context(), fence, 4)
		if !keep || err != nil {
			t.Fatalf("drainTUNBeforeFence(txq=4): keep=%t err=%v", keep, err)
		}
		if got := d.tunDrops.Load(); got != 1 {
			t.Fatalf("dropped %d stale packets, want 1", got)
		}
		// One trailing packet must still sit unread in the socket, proving the
		// drain exited via FIFO turnover without requiring EAGAIN.
		var probe [256]byte
		if n, err := unix.Read(int(reader.Fd()), probe[:]); err != nil || n == 0 {
			t.Fatalf("expected 1 unread trailing packet, got n=%d err=%v", n, err)
		}
		var out []node.Action
		for loop.HasWork() {
			loop.Step(func() node.Time { return 0 }, &out)
		}
		engine.mu.Lock()
		got := len(engine.dsts)
		engine.mu.Unlock()
		if got != 7 {
			t.Fatalf("forwarded %d unaffected packets, want 7", got)
		}
		if pool.InUse() != 0 {
			t.Fatalf("leaked %d pool buffers", pool.InUse())
		}
	})

	t.Run("exhausted pool still tracks FIFO turnover in plain and offload modes", func(t *testing.T) {
		for _, offload := range []bool{false, true} {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			reader := os.NewFile(uintptr(fds[0]), "tun-reader")
			writer := os.NewFile(uintptr(fds[1]), "tun-writer")

			pool, err := buffer.NewPool(1, 2048)
			if err != nil {
				t.Fatal(err)
			}
			held, ok := pool.Acquire() // Exhaust the entire pool.
			if !ok {
				t.Fatal("initial acquire failed")
			}
			engine := &recordingTUNEngine{}
			loop := node.NewLoopWithCapacity(engine, 4, 16)
			d := &Daemon{tun: reader, tunOffload: offload, pool: pool, loop: loop}

			writeOne := func(dst netip.Addr) {
				raw := testnet.UDPPacket(self, dst, 64)
				if offload {
					framed := make([]byte, linuxio.VirtioNetHdrSize+len(raw))
					copy(framed[linuxio.VirtioNetHdrSize:], raw)
					raw = framed
				}
				if _, err := writer.Write(raw); err != nil {
					t.Fatal(err)
				}
			}
			// 1 unaffected, 1 stale (resets clean=0), then 6 unaffected.
			// With txQueueLen=4, must succeed after 7 reads, leaving 1 unread.
			for _, dst := range []netip.Addr{retained, changed, retained, retained, retained, retained, retained, retained} {
				writeOne(dst)
			}
			fence := &tunReadFence{ctx: t.Context(), scope: scope, self4: self}
			keep, err := d.drainTUNBeforeFence(t.Context(), fence, 4)
			if !keep || err != nil {
				t.Fatalf("offload=%t exhausted pool: keep=%t err=%v", offload, keep, err)
			}
			var probe [256]byte
			if n, err := unix.Read(int(reader.Fd()), probe[:]); err != nil || n == 0 {
				t.Fatalf("offload=%t expected 1 unread trailing packet, got n=%d err=%v", offload, n, err)
			}
			held.Release()
			loop.Close()
			_ = reader.Close()
			_ = writer.Close()
			if pool.InUse() != 0 {
				t.Fatalf("offload=%t leaked %d buffers", offload, pool.InUse())
			}
		}
	})

	t.Run("unknown FIFO depth fails closed with ErrBusy", func(t *testing.T) {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		reader := os.NewFile(uintptr(fds[0]), "tun-reader")
		writer := os.NewFile(uintptr(fds[1]), "tun-writer")
		defer reader.Close()
		defer writer.Close()

		pool, err := buffer.NewPool(16, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pkt := testnet.UDPPacket(self, retained, 64)
		// Refill one datagram on every Handle call while keeping l.tun tiny (2)
		// and pre-seeding 4 datagrams, so the kernel socket can never drain to
		// EAGAIN even under GOMAXPROCS=1 and -race.
		engine := &refillTUNEngine{writerFd: int(writer.Fd()), pkt: pkt}
		loop := node.NewLoopWithCapacity(engine, 4, 2)
		d := &Daemon{tun: reader, pool: pool, loop: loop}

		for range 4 {
			if _, err := writer.Write(pkt); err != nil {
				t.Fatal(err)
			}
		}

		stopStep := make(chan struct{})
		stepDone := make(chan struct{})
		go func() {
			defer close(stepDone)
			var out []node.Action
			for {
				select {
				case <-stopStep:
					for loop.HasWork() {
						loop.Step(func() node.Time { return 0 }, &out)
					}
					return
				default:
				}
				if loop.HasWork() {
					loop.Step(func() node.Time { return 0 }, &out)
				} else {
					runtime.Gosched()
				}
			}
		}()

		fence := &tunReadFence{ctx: t.Context(), scope: scope, self4: self}
		keep, err := d.drainTUNBeforeFence(t.Context(), fence, 0)
		close(stopStep)
		<-stepDone
		loop.Close()

		if !keep || !errors.Is(err, node.ErrBusy) {
			t.Fatalf("drainTUNBeforeFence(txq=0): keep=%t err=%v, want keep=true ErrBusy", keep, err)
		}
		if pool.InUse() != 0 {
			t.Fatalf("leaked %d pool buffers", pool.InUse())
		}
	})
}

type refillTUNEngine struct {
	writerFd int
	pkt      []byte
}

func (e *refillTUNEngine) NextDeadline() node.Time { return node.Never }
func (e *refillTUNEngine) Close()                  {}
func (e *refillTUNEngine) Handle(_ node.Time, ev node.Event, _ *[]node.Action) {
	if ev.Kind == node.ReceiveTun {
		_, _ = unix.Write(e.writerFd, e.pkt)
		ev.Packet.Buffer.Release()
	}
}

type recordingWriteDevice struct {
	mu     sync.Mutex
	frames [][]byte
}

func (d *recordingWriteDevice) Read([]byte) (int, error)        { return 0, io.EOF }
func (d *recordingWriteDevice) Close() error                    { return nil }
func (d *recordingWriteDevice) SetReadDeadline(time.Time) error { return nil }
func (d *recordingWriteDevice) SetWriteDeadline(time.Time) error {
	return nil
}
func (d *recordingWriteDevice) Write(raw []byte) (int, error) {
	d.mu.Lock()
	d.frames = append(d.frames, append([]byte(nil), raw...))
	d.mu.Unlock()
	return len(raw), nil
}

func testIPv4TCPPacket(src, dst netip.Addr, seq uint32, id uint16, payloadLen int) []byte {
	total := 40 + payloadLen
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	pkt[8] = 64
	pkt[9] = unix.IPPROTO_TCP
	s4, d4 := src.As4(), dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], testnet.PacketChecksum(pkt[:20]))
	binary.BigEndian.PutUint16(pkt[20:22], 12345)
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	binary.BigEndian.PutUint32(pkt[24:28], seq)
	binary.BigEndian.PutUint32(pkt[28:32], 1)
	pkt[32] = 0x50
	pkt[33] = 0x10 // ACK
	binary.BigEndian.PutUint16(pkt[34:36], 65535)
	for i := range payloadLen {
		pkt[40+i] = byte(i + int(id))
	}
	var pseudo [12]byte
	copy(pseudo[0:4], s4[:])
	copy(pseudo[4:8], d4[:])
	pseudo[9] = unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(20+payloadLen))
	binary.BigEndian.PutUint16(pkt[36:38], testnet.PacketChecksum(pseudo[:], pkt[20:]))
	return pkt
}

func TestWriteTUNOffloadCoalescingAndPolicyBarrier(t *testing.T) {
	dev := &recordingWriteDevice{}
	engine := &completionEngine{done: make(chan node.Event, 1)}
	d := &Daemon{
		tun:        dev,
		tunOffload: true,
		loop:       node.NewLoop(engine),
		tunJobs:    make(chan tunJob, 16),
	}
	defer d.loop.Close()

	pool, err := buffer.NewPool(16, 2048)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("10.77.0.1")
	dst := netip.MustParseAddr("10.77.0.2")

	var writesBeforePolicy int
	d.applyPolicy = func(context.Context, node.Action) error {
		dev.mu.Lock()
		writesBeforePolicy = len(dev.frames)
		dev.mu.Unlock()
		return nil
	}

	enqueue := func(gen uint64, raw []byte) {
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("pool exhausted")
		}
		b = b.Window(0, len(raw))
		copy(b.Bytes(), raw)
		d.tunJobs <- tunJob{packet: b, generation: gen}
	}

	// Queue 3 contiguous gen-1 TCP segments, then a policy barrier, then 2
	// contiguous gen-2 TCP segments. The writer must coalesce gen-1 into 1
	// write BEFORE running applyPolicy, and coalesce gen-2 AFTER applyPolicy.
	d.tunGeneration.Store(1)
	enqueue(1, testIPv4TCPPacket(src, dst, 1000, 1, 1000))
	enqueue(1, testIPv4TCPPacket(src, dst, 2000, 2, 1000))
	enqueue(1, testIPv4TCPPacket(src, dst, 3000, 3, 500))
	policy := node.Action{Kind: node.ApplyPolicy, Op: node.OpID{Instance: 1, Seq: 1}}
	d.tunJobs <- tunJob{policy: &policy}
	// Simulate policy advancing generation inside applyPolicy by bumping it
	// during applyPolicy, then enqueuing gen-2 packets.
	d.applyPolicy = func(context.Context, node.Action) error {
		dev.mu.Lock()
		writesBeforePolicy = len(dev.frames)
		dev.mu.Unlock()
		d.tunGeneration.Store(2)
		return nil
	}
	enqueue(2, testIPv4TCPPacket(src, dst, 4000, 4, 1000))
	enqueue(2, testIPv4TCPPacket(src, dst, 5000, 5, 1000))
	close(d.tunJobs)

	d.writeTUN(t.Context())

	if writesBeforePolicy != 1 {
		t.Fatalf("expected 1 coalesced write before policy barrier, got %d", writesBeforePolicy)
	}
	if len(dev.frames) != 2 {
		t.Fatalf("expected 2 total coalesced writes, got %d", len(dev.frames))
	}
	h0 := linuxio.DecodeVirtioNetHdr(dev.frames[0][:linuxio.VirtioNetHdrSize])
	h1 := linuxio.DecodeVirtioNetHdr(dev.frames[1][:linuxio.VirtioNetHdrSize])
	if h0.GSOType != linuxio.VirtioNetHdrGSOTCPv4 || h0.GSOSize != 1000 || len(dev.frames[0]) != linuxio.VirtioNetHdrSize+40+2500 {
		t.Fatalf("unexpected gen-1 GRO frame: hdr=%+v len=%d", h0, len(dev.frames[0]))
	}
	if h1.GSOType != linuxio.VirtioNetHdrGSOTCPv4 || h1.GSOSize != 1000 || len(dev.frames[1]) != linuxio.VirtioNetHdrSize+40+2000 {
		t.Fatalf("unexpected gen-2 GRO frame: hdr=%+v len=%d", h1, len(dev.frames[1]))
	}
	if pool.InUse() != 0 || d.tunDrops.Load() != 0 {
		t.Fatalf("unexpected pool=%d drops=%d", pool.InUse(), d.tunDrops.Load())
	}
}

func TestDrainTUNBeforeFenceOffloadDropsStaleGSOSuperpacket(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := os.NewFile(uintptr(fds[0]), "tun-reader")
	writer := os.NewFile(uintptr(fds[1]), "tun-writer")
	defer reader.Close()
	defer writer.Close()

	pool, err := buffer.NewPool(32, 2048)
	if err != nil {
		t.Fatal(err)
	}
	engine := &recordingTUNEngine{}
	loop := node.NewLoopWithCapacity(engine, 4, 16)
	defer loop.Close()
	d := &Daemon{tun: reader, tunOffload: true, pool: pool, loop: loop}

	self := netip.MustParseAddr("10.77.0.1")
	changed := netip.MustParseAddr("8.8.8.8")
	retained := netip.MustParseAddr("8.8.8.9")
	scope := ipcheck.IPv4Scope{
		Prefix: netip.MustParsePrefix("8.8.8.0/24"),
		Except: []netip.Prefix{netip.PrefixFrom(retained, 32)},
	}

	makeGSOFrame := func(dst netip.Addr, payloadLen int) []byte {
		pkt := testIPv4TCPPacket(self, dst, 1000, 1, payloadLen)
		frame := make([]byte, linuxio.VirtioNetHdrSize+len(pkt))
		linuxio.EncodeVirtioNetHdr(frame[:linuxio.VirtioNetHdrSize], linuxio.VirtioNetHdr{
			Flags:      linuxio.VirtioNetHdrFNeedsCsum,
			GSOType:    linuxio.VirtioNetHdrGSOTCPv4,
			HdrLen:     40,
			GSOSize:    1000,
			CsumStart:  20,
			CsumOffset: 16,
		})
		copy(frame[linuxio.VirtioNetHdrSize:], pkt)
		return frame
	}

	// Queue a 3-segment stale GSO superpacket followed by a 2-segment unaffected GSO superpacket.
	if _, err := writer.Write(makeGSOFrame(changed, 2500)); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(makeGSOFrame(retained, 1800)); err != nil {
		t.Fatal(err)
	}

	fence := &tunReadFence{ctx: t.Context(), scope: scope, self4: self}
	keep, err := d.drainTUNBeforeFence(t.Context(), fence, 0)
	if !keep || err != nil {
		t.Fatalf("drainTUNBeforeFence(offload): keep=%t err=%v", keep, err)
	}
	var out []node.Action
	for loop.HasWork() {
		loop.Step(func() node.Time { return 0 }, &out)
	}
	engine.mu.Lock()
	got := append([]netip.Addr(nil), engine.dsts...)
	engine.mu.Unlock()
	if len(got) != 2 || got[0] != retained || got[1] != retained {
		t.Fatalf("unexpected forwarded segments: %v (want 2x %v)", got, retained)
	}
	if d.tunDrops.Load() != 1 || pool.InUse() != 0 {
		t.Fatalf("unexpected drops=%d inUse=%d", d.tunDrops.Load(), pool.InUse())
	}
}

func TestDaemonPoolReserveCoversAdapterQueues(t *testing.T) {
	controlReserve := min(512, daemonPoolBuffers/8)
	dataLimit := daemonPoolBuffers - daemonAdapterReserve - controlReserve
	if dataLimit < 512 {
		t.Fatalf("insufficient engine data queue budget: pool=%d adapter=%d control=%d data=%d",
			daemonPoolBuffers, daemonAdapterReserve, controlReserve, dataLimit)
	}
}
