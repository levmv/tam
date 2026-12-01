package linuxio

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchPeerCloseUnixHalfCloseAndDisconnect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ctl.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan *net.UnixConn, 1)
	go func() {
		c, err := ln.AcceptUnix()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	// Normal control client behavior: write request, half-close write side, wait for reply.
	if _, err := io.WriteString(client, "req"); err != nil {
		t.Fatal(err)
	}
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stop := WatchPeerClose(ctx, server, cancel)
	defer stop()

	select {
	case <-ctx.Done():
		t.Fatal("Unix CloseWrite half-close unexpectedly cancelled WatchPeerClose")
	case <-time.After(40 * time.Millisecond):
	}

	// Full client disconnect must trigger cancellation promptly.
	_ = client.Close()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("Unix peer Close did not cancel WatchPeerClose")
	}
}
