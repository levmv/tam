// Package memfs models file contents and directory entries with independent
// durability. It runs the production storage code without real disk I/O.
package memfs

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"sync"

	"tam/internal/storage"
)

var ErrNoSpace = errors.New("memfs: no space left")

type inode struct {
	data, syncedData     []byte
	openFiles            int
	named, hasSyncedName bool
}

// FS tracks unsynced file data and names separately. Crash restores their last
// synced versions and invalidates open descriptors.
type FS struct {
	mu                 sync.Mutex
	names, syncedNames map[string]*inode
	inodes             map[*inode]struct{}
	generation         uint64
	openFiles          int
	// LimitBytes caps the total size of live files; zero is unlimited.
	// Unlinked files count until their last descriptor closes.
	// Set it only while filesystem operations are idle.
	LimitBytes int64
	short      bool
	shortBytes int
	writeErr   error
}

func New() *FS {
	return &FS{names: make(map[string]*inode), syncedNames: make(map[string]*inode), inodes: make(map[*inode]struct{}), generation: 1}
}

func (f *FS) Open(name string, flags int) (storage.File, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, exists := f.names[name]
	if exists && flags&os.O_CREATE != 0 && flags&os.O_EXCL != 0 {
		return nil, fs.ErrExist
	}
	if !exists {
		if flags&os.O_CREATE == 0 {
			return nil, fs.ErrNotExist
		}
		n = &inode{named: true}
		f.names[name] = n
		f.inodes[n] = struct{}{}
	}
	if flags&os.O_TRUNC != 0 {
		n.data = nil
	}
	f.openFiles++
	n.openFiles++
	return &file{fs: f, node: n, generation: f.generation, writable: flags&(os.O_RDWR|os.O_WRONLY) != 0}, nil
}

func (f *FS) Rename(old, next string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.names[old]
	if !ok {
		return fs.ErrNotExist
	}
	if old == next {
		return nil
	}
	if replaced := f.names[next]; replaced != nil {
		replaced.named = false
		f.collect(replaced)
	}
	f.names[next] = n
	delete(f.names, old)
	return nil
}

func (f *FS) Remove(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.names[name]
	if !ok {
		return fs.ErrNotExist
	}
	delete(f.names, name)
	n.named = false
	f.collect(n)
	return nil
}

func (f *FS) Names() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var names []string
	for name := range f.names {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

func (f *FS) SyncDir() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.syncedNames)
	for n := range f.inodes {
		n.hasSyncedName = false
	}
	for name, n := range f.names {
		f.syncedNames[name] = n
		n.hasSyncedName = true
	}
	for n := range f.inodes {
		f.collect(n)
	}
	return nil
}

func (f *FS) Crash() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.names)
	for n := range f.inodes {
		n.named = false
		n.openFiles = 0
	}
	for name, n := range f.syncedNames {
		n.data = bytes.Clone(n.syncedData)
		f.names[name] = n
		n.named = true
	}
	for n := range f.inodes {
		f.collect(n)
	}
	f.generation++
	f.openFiles = 0
	f.short = false
}

// FailNextWrite limits the next nonempty WriteAt to at most n bytes and returns
// err. A nil err simulates a short write without an I/O error.
func (f *FS) FailNextWrite(n int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.short, f.shortBytes, f.writeErr = true, max(0, n), err
}

func (f *FS) OpenFiles() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.openFiles
}

func (f *FS) fits(node *inode, size int64) bool {
	if size <= int64(len(node.data)) || f.LimitBytes == 0 {
		return true
	}
	used := int64(0)
	for n := range f.inodes {
		if n != node && (n.named || n.openFiles != 0) {
			used += int64(len(n.data))
		}
	}
	return size <= f.LimitBytes-used
}

func (f *FS) collect(n *inode) {
	if !n.named && !n.hasSyncedName && n.openFiles == 0 {
		delete(f.inodes, n)
		n.data, n.syncedData = nil, nil
	}
}

type file struct {
	fs               *FS
	node             *inode
	generation       uint64
	writable, closed bool
}

func (f *file) valid() bool { return !f.closed && f.generation == f.fs.generation }
func (f *file) ReadAt(p []byte, offset int64) (int, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if !f.valid() {
		return 0, fs.ErrClosed
	}
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	if len(p) == 0 {
		return 0, nil
	}
	if offset >= int64(len(f.node.data)) {
		return 0, io.EOF
	}
	n := copy(p, f.node.data[offset:])
	if n != len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (f *file) WriteAt(p []byte, offset int64) (int, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if !f.valid() {
		return 0, fs.ErrClosed
	}
	if !f.writable || offset < 0 || offset > int64(int(^uint(0)>>1))-int64(len(p)) {
		return 0, fs.ErrInvalid
	}
	if len(p) == 0 {
		return 0, nil
	}
	var err error
	if f.fs.short {
		f.fs.short = false
		p = p[:min(len(p), f.fs.shortBytes)]
		err = f.fs.writeErr
	}
	end := offset + int64(len(p))
	if !f.fs.fits(f.node, max(end, int64(len(f.node.data)))) {
		return 0, ErrNoSpace
	}
	if end > int64(len(f.node.data)) {
		f.node.data = append(f.node.data, make([]byte, int(end)-len(f.node.data))...)
	}
	return copy(f.node.data[offset:], p), err
}

func (f *file) Size() (int64, error) {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if !f.valid() {
		return 0, fs.ErrClosed
	}
	return int64(len(f.node.data)), nil
}

func (f *file) Truncate(size int64) error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if !f.valid() {
		return fs.ErrClosed
	}
	if !f.writable || size < 0 || uint64(size) > uint64(^uint(0)>>1) {
		return fs.ErrInvalid
	}
	if !f.fs.fits(f.node, size) {
		return ErrNoSpace
	}
	if size > int64(len(f.node.data)) {
		f.node.data = append(f.node.data, make([]byte, int(size)-len(f.node.data))...)
	} else {
		f.node.data = f.node.data[:size]
	}
	return nil
}

func (f *file) Sync() error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if !f.valid() {
		return fs.ErrClosed
	}
	f.node.syncedData = bytes.Clone(f.node.data)
	return nil
}

func (f *file) Close() error {
	f.fs.mu.Lock()
	defer f.fs.mu.Unlock()
	if f.closed {
		return fs.ErrClosed
	}
	f.closed = true
	if f.generation == f.fs.generation {
		f.fs.openFiles--
		f.node.openFiles--
		f.fs.collect(f.node)
	}
	return nil
}
