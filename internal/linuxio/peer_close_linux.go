package linuxio

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// WatchPeerClose cancels an in-flight operation if the remote peer resets or
// disconnects conn while leaving normal half-close FINs and unread request
// bytes untouched. Polling with Events=0 ignores POLLIN and POLLRDHUP while
// still catching POLLHUP, POLLERR, and POLLNVAL. Cancelling ctx wakes poll via
// eventfd immediately so RawConn.Control never blocks socket teardown.
//
// The returned stop function is idempotent and waits for the watcher goroutine
// to release conn before returning.
func WatchPeerClose(ctx context.Context, conn syscall.Conn, cancel context.CancelFunc) func() {
	raw, err := conn.SyscallConn()
	if err != nil {
		cancel()
		return func() {}
	}
	wake, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return func() {}
	}
	var wakeMu sync.Mutex
	closed := false
	signalWake := func() {
		wakeMu.Lock()
		if !closed {
			var one [8]byte
			binary.NativeEndian.PutUint64(one[:], 1)
			_, _ = unix.Write(wake, one[:])
		}
		wakeMu.Unlock()
	}
	stopAfter := context.AfterFunc(ctx, signalWake)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := raw.Control(func(fd uintptr) {
			fds := []unix.PollFd{
				{Fd: int32(fd), Events: 0},
				{Fd: int32(wake), Events: unix.POLLIN},
			}
			for {
				n, err := unix.Poll(fds, -1)
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if err != nil || n <= 0 || fds[1].Revents != 0 {
					return
				}
				if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
					cancel()
					return
				}
			}
		}); err != nil {
			cancel()
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			stopAfter()
			signalWake()
			<-done
			wakeMu.Lock()
			closed = true
			_ = unix.Close(wake)
			wakeMu.Unlock()
		})
	}
}
