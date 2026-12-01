package proxy

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"time"
)

const idleTimeout = 5 * time.Minute

// Relay preserves half-closes between TCP sockets. The timer covers idle connections even if
// both reads block in the kernel, and cancellation closes both descriptors.
func Relay(parent context.Context, left, right net.Conn) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		_ = left.Close()
		_ = right.Close()
	})
	defer func() {
		if stop() {
			_ = left.Close()
			_ = right.Close()
		}
	}()
	start := time.Now()
	var activity atomic.Int64
	finished := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		// Keep one bounded copy buffer per direction. The reader wrapper
		// counts activity even while the opposite direction has no data.
		r := relayReader{Reader: src, start: start, activity: &activity}
		_, err := io.Copy(struct{ io.Writer }{dst}, r)
		half, dstTCP := dst.(*net.TCPConn)
		_, srcTCP := src.(*net.TCPConn)
		if err != nil || !srcTCP || !dstTCP || half.CloseWrite() != nil {
			cancel()
		}
		finished <- struct{}{}
	}
	go copyHalf(left, right)
	go copyHalf(right, left)
	timer := time.NewTimer(idleTimeout)
	defer timer.Stop()
	for pending := 2; pending != 0; {
		select {
		case <-finished:
			pending--
		case <-timer.C:
			last := time.Duration(activity.Load())
			if remaining := idleTimeout - (time.Since(start) - last); remaining > 0 {
				timer.Reset(remaining)
			} else {
				cancel()
			}
		}
	}
}

type relayReader struct {
	io.Reader
	start    time.Time
	activity *atomic.Int64
}

func (r relayReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n != 0 {
		r.activity.Store(int64(time.Since(r.start)))
	}
	return n, err
}
