//go:build linux && integration

package integration

import (
	"bytes"
	"net"
	"net/netip"
	"os/exec"
	"testing"
	"time"

	"tam/internal/buffer"
	"tam/internal/linuxio"
	"tam/internal/netnstest"
	"tam/internal/node"
	"tam/internal/wire"
)

func isolated(t *testing.T) bool {
	t.Helper()
	if !netnstest.Enter(t) {
		return false
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("loopback: %v %s", err, out)
	}
	return true
}

func TestUDPBatch(t *testing.T) {
	if !isolated(t) {
		return
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			pool, err := buffer.NewPool(80, wire.MaxLinkMessage)
			if err != nil {
				t.Fatal(err)
			}
			origin := time.Now()
			var completed []node.Event
			config := linuxio.UDPConfig{Listen: netip.MustParseAddrPort(address), Pool: pool, Now: func() node.Time { return node.Time(time.Since(origin)) }, Complete: func(ev node.Event) { completed = append(completed, ev) }}
			a, err := linuxio.OpenUDP(config)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			b, err := linuxio.OpenUDP(config)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			var actions [linuxio.BatchSize]node.UDPSend
			for i := range actions {
				buf, ok := pool.Acquire()
				if !ok {
					t.Fatal("pool exhausted")
				}
				buf = buf.Window(0, 64)
				clear(buf.Bytes())
				buf.Bytes()[0] = byte(i)
				actions[i] = node.UDPSend{Report: true, Op: node.OpID{Instance: 1, Seq: uint64(i + 1)}, Buffer: buf, Remote: b.Local()}
			}
			if err := a.SendBatch(actions[:]); err != nil {
				t.Fatal(err)
			}
			var packets [linuxio.BatchSize]node.Packet
			n, err := b.Receive(packets[:])
			if err != nil || n != len(actions) {
				t.Fatalf("receive n=%d err=%v", n, err)
			}
			for i, p := range packets[:n] {
				if p.Remote != a.Local() || p.Local != b.Local() || len(p.Buffer.Bytes()) != 64 || p.Buffer.Bytes()[0] != byte(i) {
					t.Fatal("packet corrupted", i)
				}
				p.Buffer.Release()
			}
			// A kernel without UDP segmentation needs one attempt before the
			// ordinary sendmmsg batch.
			writes := a.Stats().WriteCalls
			if len(completed) != len(actions) || pool.InUse() != 0 || writes < 1 || writes > 2 || b.Stats().ReadCalls != 1 {
				t.Fatal("batch accounting", len(completed), pool.InUse(), a.Stats())
			}
			for _, ev := range completed {
				if ev.At <= 0 || ev.Err != nil {
					t.Fatal("invalid actual-send completion", ev)
				}
			}
			// One packet must be sent and returned immediately, without filling a batch.
			buf, _ := pool.Acquire()
			buf = buf.Window(0, 4)
			copy(buf.Bytes(), "test")
			single := node.UDPSend{Buffer: buf, Remote: b.Local()}
			if err := a.SendBatch([]node.UDPSend{single}); err != nil {
				t.Fatal(err)
			}
			n, err = b.Receive(packets[:])
			if err != nil || n != 1 || !bytes.Equal(packets[0].Buffer.Bytes(), []byte("test")) {
				t.Fatal("single packet waited for a batch", n, err)
			}
			packets[0].Buffer.Release()
			allocs := testing.AllocsPerRun(100, func() {
				buf, ok := pool.Acquire()
				if !ok {
					t.Fatal("pool exhausted")
				}
				buf = buf.Window(0, 64)
				var send [1]node.UDPSend
				send[0] = node.UDPSend{Buffer: buf, Remote: b.Local()}
				if err := a.SendBatch(send[:]); err != nil {
					t.Fatal(err)
				}
				count, err := b.Receive(packets[:])
				if err != nil || count != 1 {
					t.Fatal("single packet receive", count, err)
				}
				packets[0].Buffer.Release()
			})
			if allocs != 0 {
				t.Fatalf("UDP send/receive allocated %g times", allocs)
			}
			// Close must wake a reader blocked in the runtime poller.
			done := make(chan error, 1)
			go func() { _, err := b.Receive(packets[:]); done <- err }()
			b.Close()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("closed receive succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("close left a blocked reader")
			}
			if pool.InUse() != 0 {
				t.Fatal("close leaked receive buffers")
			}
			a.Close()
			before := len(completed)
			var pending [2]node.UDPSend
			for i := range pending {
				buf, _ := pool.Acquire()
				buf = buf.Window(0, 1)
				pending[i] = node.UDPSend{Report: true, Buffer: buf, Remote: b.Local()}
			}
			if err := a.SendBatch(pending[:]); err == nil {
				t.Fatal("send after close succeeded")
			}
			if len(completed) != before+len(pending) || pool.InUse() != 0 {
				t.Fatal("closed sender retained a pending batch")
			}
			for _, ev := range completed[before:] {
				if ev.Err == nil || ev.At != 0 {
					t.Fatal("closed sender reported a successful write", ev)
				}
			}
		})
	}
}

func TestUDPTruncationAndExhaustedPool(t *testing.T) {
	if !isolated(t) {
		return
	}
	pool, err := buffer.NewPool(1, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	u, err := linuxio.OpenUDP(linuxio.UDPConfig{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Pool: pool,
		Now: func() node.Time { return 1 }, Complete: func(node.Event) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	sender, err := net.Dial("udp4", u.Local().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	send := func(raw []byte) {
		t.Helper()
		if _, err := sender.Write(raw); err != nil {
			t.Fatal(err)
		}
	}
	var packets [linuxio.BatchSize]node.Packet
	send(make([]byte, wire.MaxLinkMessage+1))
	if n, err := u.Receive(packets[:]); err != nil || n != 0 || u.Stats().Truncated != 1 {
		t.Fatal("oversized UDP was delivered", n, err, u.Stats())
	}
	send([]byte("valid"))
	if n, err := u.Receive(packets[:]); err != nil || n != 1 || string(packets[0].Buffer.Bytes()) != "valid" {
		t.Fatal("truncation damaged the next receive", n, err)
	}
	// Retain the only lease while another datagram arrives. The receiver must
	// consume and drop it, without allocating a replacement or spinning.
	send([]byte("excess"))
	if n, err := u.Receive(packets[1:]); err != nil || n != 0 || u.Stats().NoBuffer != 1 {
		t.Fatal("exhausted pool did not drop the datagram", n, err, u.Stats())
	}
	packets[0].Buffer.Release()
	u.Close()
	if pool.InUse() != 0 {
		t.Fatal("UDP drop retained a lease")
	}
}

func TestUDPGROCoalescingAndPartialDrain(t *testing.T) {
	if !isolated(t) {
		return
	}
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			pool, err := buffer.NewPool(128, wire.MaxLinkMessage)
			if err != nil {
				t.Fatal(err)
			}
			origin := time.Now()
			config := linuxio.UDPConfig{
				Listen:   netip.MustParseAddrPort(address),
				Pool:     pool,
				Now:      func() node.Time { return node.Time(time.Since(origin)) },
				Complete: func(node.Event) {},
			}
			a, err := linuxio.OpenUDP(config)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			b, err := linuxio.OpenUDP(config)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()

			var actions [linuxio.BatchSize]node.UDPSend
			sizes := make([]int, len(actions))
			for i := range actions {
				sz := 1280
				if i == len(actions)-1 {
					// Trailing shorter datagram exercises both UDP_SEGMENT
					// short-tail sending and uneven UDP_GRO receive splitting.
					sz = 400
				}
				sizes[i] = sz
				buf, ok := pool.Acquire()
				if !ok {
					t.Fatal("pool exhausted")
				}
				buf = buf.Window(0, sz)
				clear(buf.Bytes())
				buf.Bytes()[0] = byte(i)
				buf.Bytes()[sz-1] = byte(255 - i)
				actions[i] = node.UDPSend{Buffer: buf, Remote: b.Local()}
			}
			if err := a.SendBatch(actions[:]); err != nil {
				t.Fatal(err)
			}
			// Receive with a small destination slice so coalesced GRO segments
			// must be served across multiple Receive calls without re-reading.
			var small [10]node.Packet
			received := 0
			for received < len(actions) {
				n, err := b.Receive(small[:])
				if err != nil || n == 0 {
					t.Fatalf("partial drain failed at %d: n=%d err=%v", received, n, err)
				}
				for i := range n {
					raw := small[i].Buffer.Bytes()
					wantLen := sizes[received]
					if len(raw) != wantLen || raw[0] != byte(received) || raw[wantLen-1] != byte(255-received) || small[i].Remote != a.Local() {
						t.Fatalf("packet %d corrupted: len=%d (want %d) first=%d last=%d", received, len(raw), wantLen, raw[0], raw[len(raw)-1])
					}
					small[i].Buffer.Release()
					received++
				}
			}
			rxStats := b.Stats()
			txStats := a.Stats()
			groEnabled := b.GROEnabled()
			// Close sockets before checking pool.InUse: on the non-GRO fallback,
			// Receive retains unused pre-acquired buffers until the next Receive
			// or Close.
			a.Close()
			b.Close()

			reads := rxStats.ReadCalls
			maxReads := uint64((len(actions) + len(small) - 1) / len(small))
			if pool.InUse() != 0 || reads < 1 || reads > maxReads {
				t.Fatalf("unexpected partial drain accounting: stats=%+v inUse=%d", rxStats, pool.InUse())
			}
			// Because len(small) == 10 < 32, a single recvmmsg can only deliver
			// all 32 datagrams when the kernel actually coalesced them via
			// UDP_GRO. Log rather than fail if loopback GRO is disabled in the
			// test environment.
			if groEnabled && txStats.WriteCalls == 1 && reads != 1 {
				t.Logf("loopback did not coalesce UDP_GRO into 1 recvmmsg: rx=%+v tx=%+v", rxStats, txStats)
			}
		})
	}
}
