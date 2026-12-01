package storage

import (
	"errors"
	"io"
	"io/fs"
	"os"
)

// ReadFile reads one small state file within the caller's byte limit.
func ReadFile(files FS, name string, maxSize int) ([]byte, error) {
	f, err := files.Open(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size, err := f.Size()
	if err != nil {
		return nil, err
	}
	if size <= 0 || size > int64(maxSize) {
		return nil, ErrCorrupt
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, size), raw); err != nil {
		clear(raw)
		return nil, err
	}
	return raw, nil
}

// ReplaceFile atomically replaces a file and syncs its directory. The caller
// must hold exclusive ownership of the state directory.
func ReplaceFile(files FS, name string, raw []byte) (err error) {
	temp := "." + name + ".tmp"
	if err := files.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := files.Open(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	n, err := file.WriteAt(raw, 0)
	if err != nil {
		return err
	}
	if n != len(raw) {
		return io.ErrShortWrite
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := files.Rename(temp, name); err != nil {
		return err
	}
	return files.SyncDir()
}
