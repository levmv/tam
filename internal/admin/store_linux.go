package admin

import (
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

const (
	directoryName  = ".tam"
	keyName        = "admin.key"
	directoryFlags = unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_DIRECTORY
)

var ErrPermissions = errors.New("admin: key directory or file has unexpected owner or permissions")

// Store holds the administrator's private directory open. Only key creation
// writes to it. The caller owns the descriptor and closes it after use.
type Store struct {
	dir      *os.File
	uid, gid int
}

// OpenStore opens .tam relative to the owner's home and rejects symlinks at
// both levels. Set create when installing a key, so the directory is ready
// and its name is durable. Files created under sudo belong to the given uid.
func OpenStore(home string, uid, gid int, create bool) (*Store, error) {
	parent, err := unix.Open(home, directoryFlags, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	var st unix.Stat_t
	if err := unix.Fstat(parent, &st); err != nil {
		return nil, err
	}
	if int(st.Uid) != uid {
		return nil, ErrPermissions
	}
	fd, err := unix.Openat(parent, directoryName, directoryFlags, 0)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := installDirectory(parent, uid, gid); err != nil {
			return nil, err
		}
		fd, err = unix.Openat(parent, directoryName, directoryFlags, 0)
	}
	if err != nil {
		return nil, err
	}
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if int(st.Uid) != uid || st.Mode&07777 != 0700 {
		_ = unix.Close(fd)
		return nil, ErrPermissions
	}
	if create {
		// Another attempt may have installed .tam without syncing its name.
		if err := unix.Fsync(parent); err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
	}
	return &Store{dir: os.NewFile(uintptr(fd), directoryName), uid: uid, gid: gid}, nil
}

func installDirectory(parent, uid, gid int) error {
	// Set ownership before giving the directory its final name. An interrupted
	// sudo run can leave an empty temporary directory, and the next run can
	// still install .tam.
	temp := ".tam-" + rand.Text()
	if err := unix.Mkdirat(parent, temp, 0700); err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(parent, temp, unix.AT_REMOVEDIR)
		}
	}()
	fd, err := unix.Openat(parent, temp, directoryFlags, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if int(st.Uid) != os.Geteuid() {
		return ErrPermissions
	}
	// A newly created directory can inherit setgid from the home.
	if err := unix.Fchmod(fd, 0700); err != nil {
		return err
	}
	if int(st.Uid) != uid {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			return err
		}
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	if err := unix.Renameat2(parent, temp, parent, directoryName, unix.RENAME_NOREPLACE); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil
		}
		return err
	}
	published = true
	return nil
}

func (s *Store) Close() error { return s.dir.Close() }

// Sync makes a key name durable after an interrupted Create.
func (s *Store) Sync() error { return s.dir.Sync() }

// Read rejects symlinks, nonregular files and anything outside the fixed
// envelope size before allocating or reading key material.
func (s *Store) Read() ([]byte, error) {
	fd, err := unix.Openat(int(s.dir.Fd()), keyName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), keyName)
	defer file.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode != unix.S_IFREG|0600 || int(st.Uid) != s.uid {
		return nil, ErrPermissions
	}
	if st.Size != fileSize {
		return nil, ErrFormat
	}
	raw, err := io.ReadAll(io.LimitReader(file, fileSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) != fileSize {
		return nil, ErrFormat
	}
	return raw, nil
}

// Create publishes a complete key file durably without replacing an existing
// key. The caller supplies the encrypted envelope produced by Seal.
func (s *Store) Create(raw []byte) error {
	if len(raw) != fileSize {
		return ErrFormat
	}
	dir := int(s.dir.Fd())
	temp := ".admin-" + rand.Text()
	fd, err := unix.Openat(dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = unix.Unlinkat(dir, temp, 0)
		}
	}()
	f := os.NewFile(uintptr(fd), temp)
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if os.Geteuid() != s.uid {
		if err := f.Chown(s.uid, s.gid); err != nil {
			return err
		}
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := unix.Renameat2(dir, temp, dir, keyName, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	published = true
	return s.dir.Sync()
}
