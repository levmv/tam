//go:build linux && integration

package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/linuxio"
	"tam/internal/netnstest"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func listenerTestPolicy(t *testing.T) *node.Policy {
	t.Helper()
	f, err := testnet.New([32]byte{89}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	v4, _ := f.Service.Address(1, false, false)
	v6, _ := f.Service.Address(1, true, false)
	service, _ := f.Service.Address(1, true, true)
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", v4.String() + "/32", "dev", "lo"},
		{"-6", "addr", "add", v6.String() + "/128", "dev", "lo", "nodad"},
		{"-6", "addr", "add", service.String() + "/128", "dev", "lo", "nodad"},
	} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	p := &node.Policy{Service: f.Service}
	p.View.Self.Identity = f.Source.Nodes[0].Identity
	return p
}

func TestDNSListenerRecovery(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	p := listenerTestPolicy(t)
	p.View.Names = []roster.Name{{NodeID: 1, Name: "host"}}
	v4, _ := p.Service.Address(1, false, false)
	r := newDNSRuntime(t.Context(), "lo", 1, nil, false, true)
	t.Cleanup(r.stop)
	r.sync(p, 0)
	if r.err != nil {
		t.Fatal(r.err)
	}
	d := &Daemon{node: &node.Node{}, dns: r}
	dnsError := func() error {
		var s node.Status
		d.addStatusIssues(&s)
		return s.DNSErr
	}
	// Expire each operation while its socket still owns the port.
	for _, tc := range []struct {
		addr     net.Addr
		deadline func(time.Time) error
	}{
		{r.listeners[0].udp.LocalAddr(), r.listeners[0].udp.SetReadDeadline},
		{r.listeners[1].tcp.Addr(), r.listeners[1].tcp.SetDeadline},
	} {
		if err := tc.deadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		until := time.Now().Add(3 * time.Second)
		for dnsError() == nil {
			if time.Now().After(until) {
				t.Fatalf("%s listener failure was not reported", tc.addr.Network())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := tc.deadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, tc.addr.Network(), tc.addr.String())
		}}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		got, err := resolver.LookupNetIP(ctx, "ip4", "host.tam.")
		cancel()
		if err != nil || len(got) != 1 || got[0].Unmap() != v4 || dnsError() != nil {
			t.Fatalf("%s DNS after retry: got %v, lookup error %v, listener error %v", tc.addr.Network(), got, err, dnsError())
		}
	}
}

func TestProxyListenerRecovery(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	p := listenerTestPolicy(t)
	p.View.Self.Functions.Lan = true
	r := newProxyRuntime(t.Context(), roster.NodeRef{}, nil)
	t.Cleanup(r.stop)
	wait := func(what string, ready func() bool) {
		t.Helper()
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			r.mu.Lock()
			ok := ready()
			r.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		local, mesh := r.listenerErrors()
		t.Fatalf("waiting for %s: local=%v mesh=%v", what, local, mesh)
	}

	r.publish(p)
	r.mu.Lock()
	local, original := r.local, r.svc
	r.mu.Unlock()
	if local == nil || original == nil {
		t.Fatal("proxy listeners did not start")
	}
	// Force AcceptTCP to fail while the socket still holds the port.
	if err := original.SetDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	var replacement *net.TCPListener
	wait("automatic mesh bind", func() bool {
		replacement = r.svc
		return replacement != nil && replacement != original && r.serviceErr == nil
	})
	// A late error on a retired socket must not tear down its replacement.
	r.listenerFailed(original, net.ErrClosed)
	r.mu.Lock()
	intact := r.local == local && r.svc == replacement && r.serviceErr == nil
	r.mu.Unlock()
	if !intact {
		t.Fatal("retry or stale accept failure disturbed a working listener")
	}

	// A policy transition can span the retry. Only publish may resume service.
	clientOnly := *p
	clientOnly.View.Self.Functions.Lan = false
	r.listenerFailed(replacement, net.ErrClosed)
	r.prepare(&clientOnly)
	wait("retry to stop during prepare", func() bool {
		return !r.retrying && !r.accepting && r.svc == nil
	})
	r.publish(&clientOnly)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.svc != nil || r.serviceErr != nil || r.local != local || !r.accepting {
		t.Fatal("removing the LAN role did not leave just the local proxy running")
	}
}

func TestListenerReplacementAndFailedBind(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pool, err := buffer.NewPool(80, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{origin: time.Now(), pool: pool, loop: node.NewLoop(&completionEngine{done: make(chan node.Event, 1)})}
	defer d.loop.Close()
	var workers sync.WaitGroup
	defer func() {
		for _, u := range d.udp {
			u.socket.Close()
			close(u.queue)
		}
		workers.Wait()
		if pool.InUse() != 0 {
			t.Error("retired listener leaked packet buffers")
		}
	}()
	policy := func(v4 string) *node.Policy {
		return &node.Policy{View: roster.NodeView{Self: roster.LocalNode{Endpoints: []roster.Endpoint{
			{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort(v4)},
			{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::1]:10000")},
		}}}}
	}
	v4 := func() udpWorker {
		for _, u := range d.udp {
			if u.socket.Local().Addr().Is4() {
				return u
			}
		}
		t.Fatal("missing IPv4 listener")
		return udpWorker{}
	}
	changed, err := d.syncListeners(policy("127.0.0.1:10000"), &workers)
	if err != nil || !changed {
		t.Fatal("initial listener", changed, err)
	}
	original := v4()
	ipv6 := d.udp[1]
	changed, err = d.syncListeners(policy("127.0.0.1:10000"), &workers)
	if err != nil || changed || v4().socket != original.socket || v4().queue != original.queue {
		t.Fatal("unchanged listener was replaced", changed, err)
	}
	changed, err = d.syncListeners(policy("127.0.0.1:10001"), &workers)
	if err != nil || !changed || v4().socket == original.socket {
		t.Fatal("listener did not move", changed, err)
	}
	blocker, err := linuxio.OpenUDP(linuxio.UDPConfig{Listen: netip.MustParseAddrPort("127.0.0.1:10002"), Pool: pool, Now: d.now, Complete: d.complete})
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	survivor := v4().socket
	changed, err = d.syncListeners(policy("127.0.0.1:10002"), &workers)
	if err == nil || changed || v4().socket != survivor {
		t.Fatal("failed bind discarded the working listener", changed, err)
	}
	for _, addr := range []string{"0.0.0.0:10001", "127.0.0.1:10001"} {
		changed, err = d.syncListeners(policy(addr), &workers)
		if err != nil || !changed || v4().socket.Local().String() != addr {
			t.Fatalf("replace IPv4 listener with %s: changed=%v, err=%v", addr, changed, err)
		}
	}
	overlap, err := d.openListener(netip.MustParseAddrPort("127.0.0.2:10001"))
	if err != nil {
		t.Fatal(err)
	}
	defer overlap.stop()
	survivor = v4().socket
	changed, err = d.syncListeners(policy("0.0.0.0:10001"), &workers)
	if !errors.Is(err, unix.EADDRINUSE) || !changed || v4().socket == survivor || v4().socket.Local() != survivor.Local() {
		t.Fatalf("restore IPv4 listener after overlapping bind: changed=%v, err=%v", changed, err)
	}
	if len(d.udp) != 2 || d.udp[0] != ipv6 && d.udp[1] != ipv6 {
		t.Fatal("IPv6 listener did not survive IPv4 changes")
	}
}
