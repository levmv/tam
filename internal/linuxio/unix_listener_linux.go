package linuxio

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// UnixListener holds the filesystem name until Release. Close interrupts
// Accept without releasing the name while existing connections drain.
type UnixListener struct {
	*net.UnixListener
	lock    *os.File
	path    string
	owner   os.FileInfo
	release sync.Once
}

// ListenUnix binds a socket in a trusted directory with mode 0660. A group
// of -1 keeps the group assigned by the filesystem at creation. A lock
// serializes stale socket cleanup and binds across service restarts.
func ListenUnix(path string, gid int) (_ *UnixListener, err error) {
	if !filepath.IsAbs(path) || gid < -1 || gid >= 0 && uint64(gid) >= uint64(^uint32(0)) {
		return nil, ErrConfig
	}
	parent, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	ownerUID := parent.Sys().(*syscall.Stat_t).Uid
	if !parent.IsDir() || parent.Mode().Perm()&0022 != 0 || ownerUID != 0 && ownerUID != uid {
		return nil, fmt.Errorf("socket directory must be owned by root or the service user and writable only by its owner")
	}
	fd, err := unix.Open(path+".lock", unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), path+".lock")
	defer func() {
		if err != nil {
			_ = lock.Close()
		}
	}()
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("lock socket: %w", err)
	}
	if err := removeStale(path, uid); err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = listener.Close()
		}
	}()
	owner, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if gid >= 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(path, 0660); err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	return &UnixListener{UnixListener: listener, lock: lock, path: path, owner: owner}, nil
}

func removeStale(path string, uid uint32) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Sys().(*syscall.Stat_t).Uid != uid {
		return fmt.Errorf("socket path is occupied: %w", unix.EADDRINUSE)
	}
	c, err := net.DialTimeout("unix", path, 250*time.Millisecond)
	if err == nil {
		_ = c.Close()
		return fmt.Errorf("socket is already serving: %w", unix.EADDRINUSE)
	}
	if !errors.Is(err, unix.ECONNREFUSED) {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(info, current) {
		return unix.EADDRINUSE
	}
	return os.Remove(path)
}

// Release closes the listener, removes the owned socket name, and drops its lock.
func (l *UnixListener) Release() {
	l.release.Do(func() {
		_ = l.Close()
		if info, err := os.Lstat(l.path); err == nil && os.SameFile(info, l.owner) {
			_ = os.Remove(l.path)
		}
		_ = l.lock.Close()
	})
}
