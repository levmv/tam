package proxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func tcpLoopbackPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan *net.TCPConn, 1)
	go func() { c, _ := ln.AcceptTCP(); accepted <- c }()
	client, err := net.DialTCP("tcp4", nil, ln.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client, server
}

func TestRelayHalfCloseAndCancel(t *testing.T) {
	client, left := tcpLoopbackPair(t)
	right, backend := tcpLoopbackPair(t)
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() { Relay(t.Context(), left, right); close(done) }()
	for _, step := range []struct {
		w, r *net.TCPConn
		msg  string
	}{{client, backend, "ping"}, {backend, client, "pong"}} {
		if _, err := step.w.Write([]byte(step.msg)); err != nil || step.w.CloseWrite() != nil {
			t.Fatalf("half-close write %q failed: %v", step.msg, err)
		}
		if got, err := io.ReadAll(step.r); err != nil || string(got) != step.msg {
			t.Fatalf("read %q, want %q (err=%v)", got, step.msg, err)
		}
	}
	pLeft, pLeftPeer := net.Pipe()
	pRight, pRightPeer := net.Pipe()
	t.Cleanup(func() { _ = pLeftPeer.Close(); _ = pRightPeer.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	go func() { Relay(ctx, pLeft, pRight); close(stopped) }()
	cancel()
	for _, ch := range []<-chan struct{}{done, stopped} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("Relay did not return")
		}
	}
}
