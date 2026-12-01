package admin

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateKeyStore(t *testing.T) {
	home := t.TempDir()
	uid, gid := os.Geteuid(), os.Getegid()
	if err := os.Chmod(home, 0700|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(home, uid, gid, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	dir := filepath.Join(home, directoryName)
	path := filepath.Join(dir, keyName)
	if info, err := os.Stat(dir); err != nil || info.Mode() != os.ModeDir|0700 {
		t.Fatalf("private directory mode: %v, %v", info, err)
	}
	raw := bytes.Repeat([]byte{0x3e}, fileSize)
	if err := store.Create(raw); err != nil {
		t.Fatal(err)
	}
	other := make([]byte, fileSize)
	if err := store.Create(other); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("replaced the original key: %v", err)
	}
	if got, err := store.Read(); err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("could not read original key: %v", err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("unexpected key directory contents: %v, %v", files, err)
	}
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(); !errors.Is(err, ErrPermissions) {
		t.Fatalf("accepted group-readable key: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(); !errors.Is(err, ErrPermissions) {
		t.Fatalf("accepted FIFO as a key: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "elsewhere"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Read(); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("followed key symlink: %v", err)
	}
	if err := os.Chmod(dir, 0750); err != nil {
		t.Fatal(err)
	}
	if store, err := OpenStore(home, uid, gid, false); !errors.Is(err, ErrPermissions) {
		if store != nil {
			_ = store.Close()
		}
		t.Fatalf("opened a directory with group access: %v", err)
	}
}
