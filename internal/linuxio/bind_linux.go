package linuxio

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// BindOutput pins an outgoing IP socket to the interface found by a route
// lookup. The kernel cannot switch the socket to another interface.
func BindOutput(raw syscall.RawConn, index int) error {
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, index)
	}); err != nil {
		return err
	}
	return optionErr
}
