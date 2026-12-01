package daemon

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"tam/internal/linuxio"
	"tam/internal/proxy"
)

func TestDialDualStackPrefersIPv6AndFallsBack(t *testing.T) {
	v6 := netip.MustParseAddr("2606:4700:4700::1111")
	v6Second := netip.MustParseAddr("2606:4700:4700::1001")
	v4 := netip.MustParseAddr("1.1.1.1")

	t.Run("prefers ipv6 when both resolve quickly", func(t *testing.T) {
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  20 * time.Millisecond,
			dialDelay: 50 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				return []netip.Addr{v4}, nil
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v6 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v6, proxy.Success)
		}
	})

	t.Run("falls back immediately when ipv6 dial fails", func(t *testing.T) {
		start := time.Now()
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  50 * time.Millisecond,
			dialDelay: 500 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				return []netip.Addr{v4}, nil
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if addr.Is6() {
					return dualStackAttempt[netip.Addr]{code: proxy.Unreachable, tried: true}
				}
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v4 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v4, proxy.Success)
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("IPv4 fallback waited for dialDelay: %v", elapsed)
		}
	})

	t.Run("falls back to ipv4 when ipv6 dial stalls", func(t *testing.T) {
		start := time.Now()
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  10 * time.Millisecond,
			dialDelay: 25 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				return []netip.Addr{v4}, nil
			},
			dial: func(ctx context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if addr.Is6() {
					<-ctx.Done()
					return dualStackAttempt[netip.Addr]{code: proxy.Unreachable, tried: true}
				}
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v4 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v4, proxy.Success)
		}
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Fatalf("IPv4 fallback took too long: %v", elapsed)
		}
	})

	t.Run("staggers second address in same family when first stalls", func(t *testing.T) {
		start := time.Now()
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  10 * time.Millisecond,
			dialDelay: 25 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6, v6Second}, nil
				}
				return nil, errors.New("no A record")
			},
			dial: func(ctx context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if addr == v6 {
					<-ctx.Done()
					return dualStackAttempt[netip.Addr]{code: proxy.Unreachable, tried: true}
				}
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v6Second {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v6Second, proxy.Success)
		}
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Fatalf("second AAAA fallback took too long: %v", elapsed)
		}
	})

	t.Run("bounds stalled batch so later candidates still run", func(t *testing.T) {
		live := netip.MustParseAddr("2606:4700:4700::1004")
		dead := []netip.Addr{
			netip.MustParseAddr("2606:4700:4700::1001"),
			netip.MustParseAddr("2606:4700:4700::1002"),
			netip.MustParseAddr("2606:4700:4700::1003"),
		}
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:       5 * time.Millisecond,
			dialDelay:      10 * time.Millisecond,
			attemptTimeout: 30 * time.Millisecond,
			maxConcurrent:  2,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return append(dead, live), nil
				}
				return nil, errors.New("no A record")
			},
			dial: func(ctx context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if addr != live {
					<-ctx.Done()
					return dualStackAttempt[netip.Addr]{code: proxy.Unreachable, tried: true}
				}
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != live {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, live, proxy.Success)
		}
	})

	t.Run("late A answer is not starved by four stalled AAAA addresses", func(t *testing.T) {
		dead := []netip.Addr{
			netip.MustParseAddr("2606:4700:4700::1001"),
			netip.MustParseAddr("2606:4700:4700::1002"),
			netip.MustParseAddr("2606:4700:4700::1003"),
			netip.MustParseAddr("2606:4700:4700::1004"),
		}
		var v6Started atomic.Int32
		threeStarted := make(chan struct{})
		start := time.Now()
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:       5 * time.Millisecond,
			dialDelay:      10 * time.Millisecond,
			attemptTimeout: 5 * time.Second,
			maxConcurrent:  4,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return dead, nil
				}
				<-threeStarted
				time.Sleep(15 * time.Millisecond)
				return []netip.Addr{v4}, nil
			},
			dial: func(ctx context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if addr.Is6() {
					if v6Started.Add(1) == 3 {
						close(threeStarted)
					}
					<-ctx.Done()
					return dualStackAttempt[netip.Addr]{code: proxy.Unreachable, tried: true}
				}
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v4 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v4, proxy.Success)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("late IPv4 answer waited for stalled IPv6 attempts: %v", elapsed)
		}
	})

	t.Run("starts ipv4 when aaaa lookup stalls", func(t *testing.T) {
		start := time.Now()
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  20 * time.Millisecond,
			dialDelay: 100 * time.Millisecond,
			lookup: func(ctx context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return []netip.Addr{v4}, nil
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v4 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v4, proxy.Success)
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("IPv4 did not start after dnsDelay: %v", elapsed)
		}
	})

	t.Run("ipv6 only domain succeeds when a fails", func(t *testing.T) {
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  15 * time.Millisecond,
			dialDelay: 25 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				return nil, errors.New("no A record")
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v6 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v6, proxy.Success)
		}
	})

	t.Run("policy error denies immediately", func(t *testing.T) {
		_, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  20 * time.Millisecond,
			dialDelay: 50 * time.Millisecond,
			lookup: func(ctx context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return nil, proxy.ErrDNSPolicy
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
			dial: func(_ context.Context, _ netip.Addr) dualStackAttempt[netip.Addr] {
				t.Fatal("dial should not run after DNS policy error")
				return dualStackAttempt[netip.Addr]{}
			},
		})
		if code != proxy.Denied {
			t.Fatalf("code = %d, want %d", code, proxy.Denied)
		}
	})

	t.Run("prefers refused over unreachable and denied over missing records", func(t *testing.T) {
		_, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  10 * time.Millisecond,
			dialDelay: 10 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				return []netip.Addr{v4}, nil
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if addr.Is6() {
					return dualStackAttempt[netip.Addr]{code: proxy.Unreachable, tried: true}
				}
				return dualStackAttempt[netip.Addr]{code: proxy.Refused, tried: true}
			},
		})
		if code != proxy.Refused {
			t.Fatalf("code = %d, want %d", code, proxy.Refused)
		}

		_, code = dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  10 * time.Millisecond,
			dialDelay: 10 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return nil, errors.New("no AAAA")
				}
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			},
			allow: func(addr netip.Addr) bool { return !addr.IsLoopback() },
			dial: func(_ context.Context, _ netip.Addr) dualStackAttempt[netip.Addr] {
				t.Fatal("disallowed address should not be dialed")
				return dualStackAttempt[netip.Addr]{}
			},
		})
		if code != proxy.Denied {
			t.Fatalf("code = %d, want %d", code, proxy.Denied)
		}
	})

	t.Run("discards second concurrent winner", func(t *testing.T) {
		gate := make(chan struct{})
		var started atomic.Int32
		var discarded atomic.Int32
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsDelay:  5 * time.Millisecond,
			dialDelay: 5 * time.Millisecond,
			lookup: func(_ context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				return []netip.Addr{v4}, nil
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				if started.Add(1) == 2 {
					close(gate)
				}
				<-gate
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
			discard: func(_ netip.Addr) {
				discarded.Add(1)
			},
		})
		if code != proxy.Success || !got.IsValid() {
			t.Fatalf("got (%v, %d), want success", got, code)
		}
		if discarded.Load() != 1 {
			t.Fatalf("discarded = %d, want 1", discarded.Load())
		}
	})

	t.Run("dnsCancel aborts pending lookup without breaking active dial", func(t *testing.T) {
		dnsCtx, cancelDNS := context.WithCancel(t.Context())
		dialStarted := make(chan struct{})
		dnsCanceled := make(chan struct{})
		go func() {
			<-dialStarted
			cancelDNS()
			close(dnsCanceled)
		}()
		got, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsCancel: dnsCtx,
			dnsDelay:  10 * time.Millisecond,
			dialDelay: 25 * time.Millisecond,
			lookup: func(ctx context.Context, ipv6 bool) ([]netip.Addr, error) {
				if ipv6 {
					return []netip.Addr{v6}, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				close(dialStarted)
				<-dnsCanceled
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Success || got != v6 {
			t.Fatalf("got (%v, %d), want (%v, %d)", got, code, v6, proxy.Success)
		}
	})

	t.Run("dnsCancel prevents dialing stale A answer waiting on AAAA", func(t *testing.T) {
		dnsCtx, cancelDNS := context.WithCancel(t.Context())
		aReturned := make(chan struct{})
		go func() {
			<-aReturned
			time.Sleep(10 * time.Millisecond)
			cancelDNS()
		}()
		_, code := dialDualStack(t.Context(), dualStackOptions[netip.Addr]{
			dnsCancel: dnsCtx,
			dnsDelay:  200 * time.Millisecond,
			dialDelay: 200 * time.Millisecond,
			lookup: func(ctx context.Context, ipv6 bool) ([]netip.Addr, error) {
				if !ipv6 {
					close(aReturned)
					return []netip.Addr{v4}, nil
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
			dial: func(_ context.Context, addr netip.Addr) dualStackAttempt[netip.Addr] {
				t.Errorf("dialed stale DNS address %s after dnsCancel", addr)
				return dualStackAttempt[netip.Addr]{value: addr, code: proxy.Success, tried: true}
			},
		})
		if code != proxy.Unreachable {
			t.Fatalf("code = %d, want %d", code, proxy.Unreachable)
		}
	})
}

func TestWatchClientClosePreservesHalfCloseAndDetectsReset(t *testing.T) {
	pair := func(t *testing.T) (*net.TCPConn, *net.TCPConn) {
		t.Helper()
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		server, err := listener.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		return client, server
	}

	t.Run("preserves early bytes and TCP half-close FIN", func(t *testing.T) {
		client, server := pair(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop := linuxio.WatchPeerClose(ctx, server, cancel)
		defer stop()

		const early = "early tunnel payload"
		if _, err := io.WriteString(client, early); err != nil {
			t.Fatal(err)
		}
		if err := client.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("early bytes or CloseWrite FIN triggered cancellation")
		case <-time.After(40 * time.Millisecond):
		}

		stop()
		if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(server)
		if err != nil || string(got) != early {
			t.Fatalf("early bytes after CloseWrite: %q, %v", got, err)
		}
	})

	t.Run("cancels promptly on peer TCP reset", func(t *testing.T) {
		client, server := pair(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		stop := linuxio.WatchPeerClose(ctx, server, cancel)
		defer stop()

		if err := client.SetLinger(0); err != nil {
			t.Fatal(err)
		}
		_ = client.Close()
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("TCP reset did not cancel watchClientClose")
		}
	})

	t.Run("context cancel releases socket close before stop is called", func(t *testing.T) {
		_, server := pair(t)
		ctx, cancel := context.WithCancel(t.Context())
		stop := linuxio.WatchPeerClose(ctx, server, cancel)
		defer stop()

		cancel()
		closed := make(chan error, 1)
		go func() {
			closed <- server.Close()
		}()
		select {
		case err := <-closed:
			if err != nil {
				t.Fatalf("server.Close() after cancel: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("server.Close() blocked while watchClientClose was active")
		}
	})
}
