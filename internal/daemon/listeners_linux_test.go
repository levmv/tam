package daemon

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

type fakeUDPSocket struct {
	local     netip.AddrPort
	closed    chan struct{}
	once      sync.Once
	wasClosed atomic.Bool
}

func newFakeUDPSocket(local netip.AddrPort) *fakeUDPSocket {
	return &fakeUDPSocket{local: local, closed: make(chan struct{})}
}

func (s *fakeUDPSocket) Local() netip.AddrPort { return s.local }
func (s *fakeUDPSocket) Receive([]node.Packet) (int, error) {
	<-s.closed
	return 0, os.ErrClosed
}
func (s *fakeUDPSocket) SendBatch([]node.UDPSend) error { return nil }
func (s *fakeUDPSocket) Stats() linuxio.UDPStats        { return linuxio.UDPStats{} }
func (s *fakeUDPSocket) Close() error {
	s.once.Do(func() {
		s.wasClosed.Store(true)
		close(s.closed)
	})
	return nil
}

func TestSyncListenersSkipsUnsupportedOptionalUDPFamily(t *testing.T) {
	var workers sync.WaitGroup
	var opened []*fakeUDPSocket
	v6Err := error(unix.EAFNOSUPPORT)
	d := &Daemon{
		origin: time.Now(),
		openUDP: func(addr netip.AddrPort) (udpSocket, error) {
			if addr.Addr().Is6() && v6Err != nil {
				return nil, v6Err
			}
			s := newFakeUDPSocket(addr)
			opened = append(opened, s)
			return s, nil
		},
	}
	defer func() {
		for _, u := range d.udp {
			u.stop()
		}
		workers.Wait()
	}()

	policy := func(v4Listen string, v4Adv []netip.AddrPort, v6Adv []netip.AddrPort) *node.Policy {
		return &node.Policy{View: roster.NodeView{Self: roster.LocalNode{Endpoints: []roster.Endpoint{
			{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort(v4Listen), Addresses: v4Adv},
			{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::]:10001"), Addresses: v6Adv},
		}}}}
	}
	adv4 := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:10000")}
	adv6 := []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:10001")}

	// Unadvertised udp6 with EAFNOSUPPORT is skipped while udp4 binds cleanly.
	pOptional := policy("0.0.0.0:10000", adv4, nil)
	changed, err := d.syncListeners(pOptional, &workers)
	if err != nil || !changed || len(d.udp) != 1 || d.udp[0].socket.Local() != netip.MustParseAddrPort("0.0.0.0:10000") {
		t.Fatalf("optional unsupported udp6 failed sync: changed=%v, err=%v, udp=%d", changed, err, len(d.udp))
	}
	original := d.udp[0].socket

	// Repeating sync with the same policy is a no-op and keeps the udp4 socket.
	changed, err = d.syncListeners(pOptional, &workers)
	if err != nil || changed || len(d.udp) != 1 || d.udp[0].socket != original {
		t.Fatalf("repeated sync with optional unsupported udp6 was not idempotent: changed=%v, err=%v", changed, err)
	}

	// EPROTONOSUPPORT on an unadvertised family is skipped the same way.
	v6Err = unix.EPROTONOSUPPORT
	changed, err = d.syncListeners(pOptional, &workers)
	if err != nil || changed || len(d.udp) != 1 || d.udp[0].socket != original {
		t.Fatalf("optional EPROTONOSUPPORT was not skipped cleanly: changed=%v, err=%v", changed, err)
	}

	// Advertised udp6 must still report EAFNOSUPPORT while keeping udp4 active
	// (and allowing udp4 to move to its new port independently).
	v6Err = unix.EAFNOSUPPORT
	changed, err = d.syncListeners(policy("0.0.0.0:10002", adv4, adv6), &workers)
	if !errors.Is(err, unix.EAFNOSUPPORT) || !changed || len(d.udp) != 1 || d.udp[0].socket.Local() != netip.MustParseAddrPort("0.0.0.0:10002") {
		t.Fatalf("advertised unsupported udp6 did not report error while keeping udp4 active: changed=%v, err=%v", changed, err)
	}
	if !opened[0].wasClosed.Load() {
		t.Fatal("superseded udp4 socket was not closed after moving")
	}
	moved := d.udp[0].socket
	// Retrying the same policy with udp4 already on the new port is a no-op with the same error.
	changed, err = d.syncListeners(policy("0.0.0.0:10002", adv4, adv6), &workers)
	if !errors.Is(err, unix.EAFNOSUPPORT) || changed || len(d.udp) != 1 || d.udp[0].socket != moved {
		t.Fatalf("repeated advertised unsupported udp6 caused churn: changed=%v, err=%v", changed, err)
	}

	// If every configured UDP listener is optional and all families are unsupported, fail.
	allUnsupported := &Daemon{
		origin: time.Now(),
		openUDP: func(netip.AddrPort) (udpSocket, error) {
			return nil, unix.EAFNOSUPPORT
		},
	}
	changed, err = allUnsupported.syncListeners(policy("0.0.0.0:10000", nil, nil), &workers)
	if !errors.Is(err, unix.EAFNOSUPPORT) || changed || len(allUnsupported.udp) != 0 {
		t.Fatalf("all unsupported optional UDP listeners did not fail: changed=%v, err=%v, udp=%d", changed, err, len(allUnsupported.udp))
	}
}

func TestSyncListenersKeepsWorkingFamilyOnColdStartConflict(t *testing.T) {
	var workers sync.WaitGroup
	v6Blocked := true
	d := &Daemon{
		origin: time.Now(),
		openUDP: func(addr netip.AddrPort) (udpSocket, error) {
			if addr.Addr().Is6() && v6Blocked {
				return nil, unix.EADDRINUSE
			}
			return newFakeUDPSocket(addr), nil
		},
	}
	defer func() {
		for _, u := range d.udp {
			u.stop()
		}
		workers.Wait()
	}()

	p := &node.Policy{View: roster.NodeView{Self: roster.LocalNode{Endpoints: []roster.Endpoint{
		{
			Name:      "udp4",
			Profile:   roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:10000")},
		},
		{
			Name:    "udp6",
			Profile: roster.UDP,
			Listen:  netip.MustParseAddrPort("[::]:10001"),
		},
	}}}}

	// Cold start: occupied unadvertised udp6 port must still leave udp4 active,
	// report EADDRINUSE for status, and keep retrying udp6.
	changed, err := d.syncListeners(p, &workers)
	if !errors.Is(err, unix.EADDRINUSE) || !changed || len(d.udp) != 1 || d.udp[0].socket.Local() != netip.MustParseAddrPort("0.0.0.0:10000") {
		t.Fatalf("cold-start udp6 conflict left node without udp4: changed=%v, err=%v, udp=%d", changed, err, len(d.udp))
	}
	v4 := d.udp[0].socket
	if v4.(*fakeUDPSocket).wasClosed.Load() {
		t.Fatal("working udp4 socket was closed on udp6 EADDRINUSE")
	}

	// Retry while udp6 is still busy: no churn, same udp4 socket, same conflict error.
	changed, err = d.syncListeners(p, &workers)
	if !errors.Is(err, unix.EADDRINUSE) || changed || len(d.udp) != 1 || d.udp[0].socket != v4 {
		t.Fatalf("retry during udp6 conflict replaced udp4 or cleared error: changed=%v, err=%v", changed, err)
	}

	// Once the udp6 port becomes free, retry binds udp6 and clears the error.
	v6Blocked = false
	changed, err = d.syncListeners(p, &workers)
	if err != nil || !changed || len(d.udp) != 2 || d.udp[0].socket != v4 || d.udp[1].socket.Local() != netip.MustParseAddrPort("[::]:10001") {
		t.Fatalf("recovery after udp6 conflict did not bind udp6 cleanly: changed=%v, err=%v, udp=%d", changed, err, len(d.udp))
	}
}

func TestDispatchUDPMissingFamilyAndFullQueue(t *testing.T) {
	pool, err := buffer.NewPool(4, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	engine := &completionEngine{done: make(chan node.Event, 4)}
	d := &Daemon{
		origin: time.Now(),
		pool:   pool,
		loop:   node.NewLoop(engine),
		udp: []udpWorker{{
			socket: newFakeUDPSocket(netip.MustParseAddrPort("0.0.0.0:10000")),
			queue:  make(chan node.UDPSend, 1),
		}},
	}
	defer d.loop.Close()

	send := func(seq uint64, local, remote string) {
		t.Helper()
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("pool exhausted")
		}
		var l netip.AddrPort
		if local != "" {
			l = netip.MustParseAddrPort(local)
		}
		a := node.Action{
			Kind:   node.Send,
			Op:     node.OpID{Instance: 1, Seq: seq},
			Report: true,
			Packet: node.Packet{Buffer: b, Local: l, Remote: netip.MustParseAddrPort(remote)},
		}
		d.dispatch(&a)
	}
	stepDone := func() node.Event {
		t.Helper()
		var out []node.Action
		d.loop.Step(d.now, &out)
		select {
		case ev := <-engine.done:
			return ev
		default:
			t.Fatal("missing SendDone completion")
			return node.Event{}
		}
	}

	// Missing IPv6 listener reports EAFNOSUPPORT without incrementing queue drops.
	send(1, "[::]:10001", "[2001:db8::1]:10000")
	if ev := stepDone(); ev.Kind != node.SendDone || ev.Op != (node.OpID{Instance: 1, Seq: 1}) || !errors.Is(ev.Err, unix.EAFNOSUPPORT) {
		t.Fatalf("missing family reported %+v, want EAFNOSUPPORT", ev)
	}
	if d.sendDrops.Load() != 0 || pool.InUse() != 0 {
		t.Fatalf("missing family leaked buffer or bumped queue drops: drops=%d, inUse=%d", d.sendDrops.Load(), pool.InUse())
	}

	// Mismatched local bind on an existing family reports net.ErrClosed.
	send(2, "0.0.0.0:9999", "192.0.2.1:10000")
	if ev := stepDone(); ev.Kind != node.SendDone || ev.Op != (node.OpID{Instance: 1, Seq: 2}) || !errors.Is(ev.Err, net.ErrClosed) {
		t.Fatalf("mismatched local socket reported %+v, want net.ErrClosed", ev)
	}
	if d.sendDrops.Load() != 0 || pool.InUse() != 0 {
		t.Fatalf("mismatched local socket leaked buffer or bumped queue drops: drops=%d, inUse=%d", d.sendDrops.Load(), pool.InUse())
	}

	// Full queue on a matching listener counts as a queue drop and reports ErrBusy.
	send(3, "0.0.0.0:10000", "192.0.2.1:10000")
	send(4, "0.0.0.0:10000", "192.0.2.1:10000")
	if ev := stepDone(); ev.Kind != node.SendDone || ev.Op != (node.OpID{Instance: 1, Seq: 4}) || !errors.Is(ev.Err, node.ErrBusy) {
		t.Fatalf("full UDP queue reported %+v, want ErrBusy", ev)
	}
	if d.sendDrops.Load() != 1 {
		t.Fatalf("full UDP queue drops = %d, want 1", d.sendDrops.Load())
	}
	queued := <-d.udp[0].queue
	queued.Buffer.Release()
	if pool.InUse() != 0 {
		t.Fatalf("leaked packet buffers: %d", pool.InUse())
	}
}
