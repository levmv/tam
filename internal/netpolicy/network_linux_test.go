package netpolicy

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestRaiseReceiveBuffer(t *testing.T) {
	t.Run("force succeeds", func(t *testing.T) {
		var calls []bool
		err := raiseReceiveBuffer(func(size int, force bool) error {
			if size != netlinkReceiveBuffer {
				t.Fatalf("size = %d, want %d", size, netlinkReceiveBuffer)
			}
			calls = append(calls, force)
			return nil
		}, netlinkReceiveBuffer)
		if err != nil || len(calls) != 1 || !calls[0] {
			t.Fatalf("got err=%v calls=%v, want nil [true]", err, calls)
		}
	})

	t.Run("eperm falls back", func(t *testing.T) {
		var calls []bool
		err := raiseReceiveBuffer(func(_ int, force bool) error {
			calls = append(calls, force)
			if force {
				return unix.EPERM
			}
			return nil
		}, netlinkReceiveBuffer)
		if err != nil || len(calls) != 2 || !calls[0] || calls[1] {
			t.Fatalf("got err=%v calls=%v, want nil [true false]", err, calls)
		}
	})

	t.Run("other error propagates", func(t *testing.T) {
		want := errors.New("boom")
		var calls []bool
		err := raiseReceiveBuffer(func(_ int, force bool) error {
			calls = append(calls, force)
			return want
		}, netlinkReceiveBuffer)
		if !errors.Is(err, want) || len(calls) != 1 || !calls[0] {
			t.Fatalf("got err=%v calls=%v, want %v [true]", err, calls, want)
		}
	})
}
