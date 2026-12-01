package linuxio

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// OpenTUN creates a new nonpersistent TUN with no extra packet headers.
// An existing interface with the same name makes the open fail. Closing the
// file removes the interface and its routes. Install filters before bringing it up.
func OpenTUN(name string) (*os.File, error) {
	return openTUNFlags(name, unix.IFF_TUN|unix.IFF_NO_PI|unix.IFF_TUN_EXCL)
}

// OpenTUNOffload creates a new nonpersistent TUN with virtio-net offload
// headers (IFF_VNET_HDR) for TCP GSO/GRO when supported by the kernel, falling
// back transparently to plain OpenTUN when offload ioctls are unavailable.
// When offload is true, every read and write carries a VirtioNetHdrSize-byte
// VirtioNetHdr prefix before the IP packet.
func OpenTUNOffload(name string) (file *os.File, offload bool, err error) {
	file, err = openTUNFlags(name, unix.IFF_TUN|unix.IFF_NO_PI|unix.IFF_TUN_EXCL|unix.IFF_VNET_HDR)
	if err != nil {
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
			file, err = OpenTUN(name)
			return file, false, err
		}
		return nil, false, err
	}
	if err := configureTUNOffload(file); err != nil {
		_ = file.Close()
		file, err = OpenTUN(name)
		return file, false, err
	}
	return file, true, nil
}

func openTUNFlags(name string, flags uint16) (*os.File, error) {
	req, err := unix.NewIfreq(name)
	if err != nil || name == "" {
		return nil, unix.EINVAL
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	req.SetUint16(flags)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "tam-tun"), nil
}

func configureTUNOffload(file *os.File) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	if err := raw.Control(func(fd uintptr) {
		if ioctlErr = unix.IoctlSetPointerInt(int(fd), unix.TUNSETVNETHDRSZ, VirtioNetHdrSize); ioctlErr != nil {
			return
		}
		ioctlErr = unix.IoctlSetInt(int(fd), unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6|unix.TUN_F_TSO_ECN)
	}); err != nil {
		return err
	}
	return ioctlErr
}
