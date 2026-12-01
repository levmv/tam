package storage

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// OSFS holds an exclusive lock on an existing state directory.
// The caller must prepare it with mode 0700 and the daemon's UID.
type OSFS struct {
	root *os.Root
	dir  *os.File
}

func OpenOS(dir string) (*OSFS, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	d, err := r.Open(".")
	if err != nil {
		_ = r.Close()
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = d.Close()
		_ = r.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("node state directory %q is in use by another process: %w", dir, err)
		}
		return nil, fmt.Errorf("lock node state directory %q: %w", dir, err)
	}
	return &OSFS{root: r, dir: d}, nil
}

// CheckPrivate verifies the ownership and permissions of the directory
// held by this lock. Checking the descriptor avoids a second path lookup.
func (f *OSFS) CheckPrivate() error {
	info, err := f.dir.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("storage: state directory must have mode 0700 and belong to the service user: %w", fs.ErrPermission)
	}
	return nil
}

// TransferOwnership hands a private state directory owned by the caller to
// the service user. Change the directory last so a failed transfer can resume
// under the same lock without exposing partially transferred state.
func (f *OSFS) TransferOwnership(uid, gid int) error {
	info, err := f.dir.Stat()
	if err != nil {
		return err
	}
	owner := info.Sys().(*syscall.Stat_t)
	if owner.Uid == uint32(uid) && owner.Gid == uint32(gid) && info.Mode().Perm() == 0700 {
		return nil
	}
	if err := f.CheckPrivate(); err != nil {
		return err
	}
	names, err := f.Names()
	if err != nil {
		return err
	}
	for _, name := range names {
		info, err := f.root.Lstat(name)
		if err != nil {
			return err
		}
		file := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || file.Nlink != 1 ||
			file.Uid != owner.Uid && file.Uid != uint32(uid) {
			return fmt.Errorf("storage: cannot transfer %s: %w", name, fs.ErrPermission)
		}
	}
	for _, name := range names {
		p, err := f.openRegular(name, os.O_RDONLY)
		if err != nil {
			return err
		}
		err = errors.Join(p.Chown(uid, gid), p.Sync(), p.Close())
		if err != nil {
			return err
		}
	}
	return errors.Join(f.dir.Chown(uid, gid), f.dir.Sync())
}

func (f *OSFS) Open(name string, flags int) (File, error) {
	p, err := f.openRegular(name, flags)
	if err != nil {
		return nil, err
	}
	return osFile{p}, nil
}

func (f *OSFS) openRegular(name string, flags int) (*os.File, error) {
	if name == "" || name == "." || strings.ContainsAny(name, "/\\") {
		return nil, fs.ErrInvalid
	}
	// Reject special files without waiting for a FIFO peer or acquiring a tty.
	p, err := f.root.OpenFile(name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0600)
	if err != nil {
		return nil, err
	}
	info, err := p.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fs.ErrInvalid
	}
	if err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

func (f *OSFS) Rename(old, next string) error { return f.root.Rename(old, next) }
func (f *OSFS) Remove(name string) error      { return f.root.Remove(name) }
func (f *OSFS) SyncDir() error                { return f.dir.Sync() }
func (f *OSFS) Names() ([]string, error) {
	d, err := f.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer d.Close()
	var names []string
	for {
		entries, err := d.ReadDir(128)
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if err == io.EOF {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func (f *OSFS) Close() error { return errors.Join(f.dir.Close(), f.root.Close()) }

type osFile struct{ *os.File }

func (f osFile) Size() (int64, error) {
	i, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return i.Size(), nil
}
