package storage

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"

	"tam/internal/roster"
)

func documentName(rev roster.Revision) string { return fmt.Sprintf("doc-%x", rev.Hash) }
func isDocumentName(name string) bool {
	if len(name) != 68 || !strings.HasPrefix(name, "doc-") {
		return false
	}
	_, err := hex.DecodeString(name[4:])
	return err == nil
}

// documentRef tracks a verified file's name and open snapshots separately.
// Removing the name invalidates it as a Save target; existing snapshots remain
// readable until closed.
type documentRef struct {
	snapshots int
	pins      int // Archives can retain names without consuming snapshot descriptors.
	named     bool
}

// Assembly receives document chunks into a file, in any order. Commit verifies
// the complete document before publishing it. The owner must Commit or Abort.
type Assembly struct {
	store  *Store
	file   File
	name   string
	slot   int
	size   int64
	closed bool
	err    error
}

func (s *Store) BeginDocument(size int64) (*Assembly, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return nil, err
	}
	if size < 48+roster.SignatureSize || size > int64(s.limits.Body)+roster.MaxHeaderBytes+roster.SignatureSize {
		return nil, ErrLimit
	}
	slot := -1
	for i, a := range s.assemblies {
		if a == nil {
			slot = i
			break
		}
	}
	if slot < 0 || s.assemblySerial == ^uint64(0) {
		return nil, ErrLimit
	}
	s.assemblySerial++
	name := fmt.Sprintf(".assembly-%016x", s.assemblySerial)
	f, err := s.fs.Open(name, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, err
	}
	if err := f.Truncate(recordHeader + size); err != nil {
		cleanup := errors.Join(f.Close(), s.fs.Remove(name))
		if cleanup != nil {
			s.failed = cleanup
		}
		return nil, errors.Join(err, cleanup)
	}
	a := &Assembly{store: s, file: f, name: name, slot: slot, size: size}
	s.assemblies[slot] = a
	return a, nil
}

func (a *Assembly) WriteAt(p []byte, offset int64) (int, error) {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.closed {
		return 0, ErrClosed
	}
	if err := s.ready(); err != nil {
		return 0, err
	}
	if a.err != nil {
		return 0, a.err
	}
	if offset < 0 || offset > a.size || int64(len(p)) > a.size-offset {
		return 0, ErrLimit
	}
	n, err := a.file.WriteAt(p, recordHeader+offset)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		a.err = err
	}
	return n, err
}

// Commit verifies and durably stores the document and its signed header.
// The caller must verify ancestry before installing the revision with Save.
// Keep the returned snapshot open while its revision is a candidate for Save.
func (a *Assembly) Commit() (*Snapshot, error) {
	return a.commit(nil)
}

// CommitRevision requires the document to match expected before publishing
// the file or adding its header to history.
func (a *Assembly) CommitRevision(expected roster.Revision) (*Snapshot, error) {
	if expected.Version == 0 || expected.Hash == (roster.Key{}) {
		return nil, ErrState
	}
	return a.commit(func(d *roster.Document) error {
		if d.Revision() != expected {
			return roster.ErrHash
		}
		return nil
	})
}

// CommitLinear publishes a document from an import bundle. If previous is
// set, the document must name it as its only parent.
func (a *Assembly) CommitLinear(previous roster.Revision) (*Snapshot, error) {
	return a.commit(func(d *roster.Document) error {
		return checkLinearParent(d.Parents(), previous)
	})
}

func (a *Assembly) commit(check func(*roster.Document) error) (*Snapshot, error) {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.closed {
		return nil, ErrClosed
	}
	if err := s.ready(); err != nil {
		return nil, err
	}
	if a.err != nil {
		return nil, a.err
	}
	if s.snapshots == MaxSnapshots {
		return nil, ErrLimit
	}
	d, err := roster.ReadDocument(io.NewSectionReader(a.file, recordHeader, a.size), a.size, s.public, s.limits)
	if err != nil {
		return nil, err
	}
	if check != nil {
		if err := check(d); err != nil {
			return nil, err
		}
	}
	crc, err := checksumRange(a.file, recordHeader, a.size)
	if err != nil {
		return nil, err
	}
	header := encodeRecord(documentRecord, a.size, crc)
	if err = writeAt(a.file, header[:], 0); err == nil {
		err = a.file.Sync()
	}
	if err == nil {
		err = s.fs.Rename(a.name, documentName(d.Revision()))
	}
	if err == nil {
		err = s.fs.SyncDir()
	}
	if err == nil {
		err = s.appendHeader(d.HeaderBytes(), d.Revision())
	}
	if err != nil {
		s.failed = err
		return nil, err
	}
	a.closed = true
	s.assemblies[a.slot] = nil
	return s.newSnapshot(a.file, d), nil
}

func (a *Assembly) Abort() error {
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	return a.abort()
}

func (a *Assembly) abort() error {
	if a.closed {
		return nil
	}
	a.closed = true
	a.store.assemblies[a.slot] = nil
	err := a.file.Close()
	if removed := a.store.fs.Remove(a.name); !errors.Is(removed, fs.ErrNotExist) {
		err = errors.Join(err, removed)
	}
	if err != nil && !a.store.closed {
		a.store.failed = err
	}
	return err
}

// Snapshot owns an immutable file descriptor and authenticated metadata. Reads
// may run concurrently. Renames, unlinks and Store.Close do not invalidate it;
// Close ends all use, including use of the borrowed Document.
type Snapshot struct {
	mu       sync.Mutex
	store    *Store
	file     File
	document *roster.Document
	reader   io.ReaderAt
	closed   bool
}

func (s *Store) OpenSnapshot(rev roster.Revision) (*Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return nil, err
	}
	if s.snapshots == MaxSnapshots {
		return nil, ErrLimit
	}
	f, d, err := s.openDocument(rev)
	if err != nil {
		return nil, err
	}
	return s.newSnapshot(f, d), nil
}

func (s *Store) newSnapshot(f File, d *roster.Document) *Snapshot {
	s.snapshots++
	ref := s.documents[d.Revision()]
	ref.snapshots++
	ref.named = true
	s.documents[d.Revision()] = ref
	return &Snapshot{store: s, file: f, document: d, reader: d.NewReader()}
}

func (s *Store) openDocument(rev roster.Revision) (File, *roster.Document, error) {
	f, d, err := readDocument(s.fs, rev, s.public, s.limits)
	if err != nil {
		return nil, nil, err
	}
	ref := s.documents[rev]
	ref.named = true
	s.documents[rev] = ref
	return f, d, nil
}

// ReadTargetService verifies the saved target and returns its network identity.
// The caller holds the state lock. The boot guard only needs the signed
// prefixes, so recovery of the history and branch files can wait for the daemon.
func ReadTargetService(files FS, public roster.Key, limits roster.Limits) (roster.Service, error) {
	state, err := readState(files)
	if err != nil {
		return roster.Service{}, err
	}
	if state.Target == (roster.Revision{}) {
		return roster.Service{}, fmt.Errorf("no saved roster target: %w", fs.ErrNotExist)
	}
	f, d, err := readDocument(files, state.Target, public, limits)
	if err != nil {
		return roster.Service{}, err
	}
	return d.Service(), f.Close()
}

func readDocument(files FS, rev roster.Revision, public roster.Key, limits roster.Limits) (File, *roster.Document, error) {
	f, err := files.Open(documentName(rev), os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	end, err := f.Size()
	var n int64
	var torn bool
	if err == nil {
		n, torn, err = inspect(f, 0, end, roster.MaxDocumentBytes, documentRecord)
	}
	if err == nil && (torn || end != recordHeader+n) {
		err = ErrCorrupt
	}
	var d *roster.Document
	if err == nil {
		d, err = roster.ReadDocument(io.NewSectionReader(f, recordHeader, n), n, public, limits)
	}
	if err == nil && d.Revision() != rev {
		err = ErrCorrupt
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, d, nil
}

func (s *Snapshot) Document() *roster.Document { return s.document }
func (s *Snapshot) ReadAt(p []byte, offset int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, ErrClosed
	}
	return s.reader.ReadAt(p, offset)
}

func (s *Snapshot) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.file.Close()
	store := s.store
	store.mu.Lock()
	defer store.mu.Unlock()
	store.snapshots--
	rev := s.document.Revision()
	ref := store.documents[rev]
	ref.snapshots--
	store.documents[rev] = ref
	if ref.snapshots == 0 && ref.pins == 0 {
		if store.closed || !ref.named {
			delete(store.documents, rev)
		} else if store.failed == nil && !store.state.retains(rev) {
			err = errors.Join(err, store.removeDocument(rev))
		}
	}
	if err != nil && !store.closed {
		store.failed = err
	}
	return err
}

func (s *Store) removeDocument(rev roster.Revision) error {
	if err := s.unlinkDocument(rev); err != nil {
		return err
	}
	return s.fs.SyncDir()
}

func (s *Store) unlinkDocument(rev roster.Revision) error {
	ref := s.documents[rev]
	if ref.pins != 0 {
		return nil
	}
	if err := s.fs.Remove(documentName(rev)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	ref.named = false
	if ref.snapshots == 0 {
		delete(s.documents, rev)
	} else {
		s.documents[rev] = ref
	}
	return nil
}
