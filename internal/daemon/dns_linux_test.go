package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSWriteStopsWhenPolicyIsCancelled(t *testing.T) {
	policy, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := &stalledDNSWrite{ctx: t.Context(), writing: make(chan struct{}), expired: make(chan struct{})}
	finished := make(chan error, 1)
	go func() { finished <- writeTCPDNS(policy, socket, []byte("DNS response")) }()
	<-socket.writing
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("revoking the policy left a DNS write blocked")
	}
}

func TestForwardedDNSWriteStopsWhenUpstreamChanges(t *testing.T) {
	var upstreams proxyDNSRuntime
	upstreams.publish(t.Context(), []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")})
	d := dnsRuntime{queryContext: t.Context(), upstreams: &upstreams}
	key := dnsQueryKey{policy: d.queryContext, servers: upstreams.active.Load()}
	socket := &stalledDNSWrite{ctx: t.Context(), writing: make(chan struct{}), expired: make(chan struct{})}
	finished := make(chan error, 1)
	go func() {
		response := dnsmessage.Message{Header: dnsmessage.Header{Response: true}}
		finished <- d.sendForwarded(key, &response, nil, true, 512, func(ctx context.Context, wire []byte) error {
			return writeTCPDNS(ctx, socket, wire)
		})
	}()
	select {
	case <-socket.writing:
	case <-time.After(time.Second):
		t.Fatal("the DNS response never reached the socket")
	}
	upstreams.publish(t.Context(), []netip.AddrPort{netip.MustParseAddrPort("192.0.2.54:53")})
	select {
	case err := <-finished:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("changing the upstream left a DNS write blocked")
	}
}

type stalledDNSWrite struct {
	net.Conn
	ctx     context.Context
	writing chan struct{}
	expired chan struct{}
}

func (w *stalledDNSWrite) SetWriteDeadline(deadline time.Time) error {
	// Simulate a socket that stays blocked until the policy expires it.
	if !deadline.After(time.Now()) {
		close(w.expired)
	}
	return nil
}

func (w *stalledDNSWrite) Write([]byte) (int, error) {
	close(w.writing)
	select {
	case <-w.expired:
		return 0, os.ErrDeadlineExceeded
	case <-w.ctx.Done():
		return 0, w.ctx.Err()
	}
}
