package storage

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"

	"tam/internal/roster"
)

const (
	MaxHistoryBytes   = 64 << 20
	MaxHistoryHeaders = 100000
	MaxAssemblies     = 2
	MaxSnapshots      = 4
)

// Store serializes file updates and owns active assemblies and the history file.
// Callers must close snapshots; Store.Close leaves them readable.
// Failed updates block writes until Recover succeeds.
type Store struct {
	mu             sync.Mutex
	fs             FS
	public         roster.Key
	limits         roster.Limits
	state          State
	history        File
	historyEnd     int64
	historyCount   int
	cache          [64]historyEntry
	cacheNext      int
	historyHeads   [256]uint64
	assemblies     [MaxAssemblies]*Assembly
	snapshots      int
	documents      map[roster.Revision]documentRef
	assemblySerial uint64
	closed         bool
	failed         error
}

// Create initializes a new identity's state. Existing state or history returns
// fs.ErrExist.
func Create(f FS, public roster.Key, limits roster.Limits, epoch uint64) (*Store, error) {
	return create(f, public, limits, epoch, false)
}

// ResumeCreate retries interrupted preparation before the first use of the
// store. The caller must know that a running engine could never have saved
// a boot epoch here. An existing state or nonempty history stops the retry.
func ResumeCreate(f FS, public roster.Key, limits roster.Limits) (*Store, error) {
	return create(f, public, limits, 0, true)
}

func create(f FS, public roster.Key, limits roster.Limits, epoch uint64, resume bool) (*Store, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if existing, err := f.Open("state", os.O_RDONLY); err == nil {
		_ = existing.Close()
		return nil, fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	flags := os.O_RDWR | os.O_CREATE | os.O_EXCL
	if resume {
		flags &^= os.O_EXCL
	}
	h, err := f.Open("history", flags)
	if err != nil {
		return nil, err
	}
	if resume {
		size, err := h.Size()
		if err != nil || size != 0 {
			return nil, errors.Join(ErrState, err, h.Close())
		}
		if err := f.Remove(".state.tmp"); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, errors.Join(err, h.Close())
		}
	}
	if err := errors.Join(h.Sync(), h.Close()); err != nil {
		return nil, err
	}
	if err := f.SyncDir(); err != nil {
		return nil, err
	}
	if err := replaceState(f, State{BootEpoch: epoch}); err != nil {
		return nil, err
	}
	return Open(f, public, limits)
}

// Open loads saved state, repairs the history tail and removes abandoned files.
// The caller must give it exclusive use of f until Close. Use Recover to retry
// I/O within an existing Store while keeping live candidates available.
func Open(f FS, public roster.Key, limits roster.Limits) (*Store, error) {
	s, _, err := open(f, public, limits, false)
	return s, err
}

// OpenWithTarget also hands the caller the verified target snapshot, if one
// is saved. The caller owns it and must close it, including on startup failure.
func OpenWithTarget(f FS, public roster.Key, limits roster.Limits) (*Store, *Snapshot, error) {
	return open(f, public, limits, true)
}

func open(f FS, public roster.Key, limits roster.Limits, keepTarget bool) (*Store, *Snapshot, error) {
	if err := limits.Validate(); err != nil {
		return nil, nil, err
	}
	s := &Store{fs: f, public: public, limits: limits, documents: make(map[roster.Revision]documentRef)}
	target, err := s.restore(keepTarget)
	if err != nil {
		return nil, nil, err
	}
	return s, target, nil
}

// restore runs with no history descriptor and exclusive ownership of the store.
// Cached State changes only after recovery and directory synchronization succeed.
func (s *Store) restore(keepTarget bool) (_ *Snapshot, err error) {
	f := s.fs
	next, err := readState(f)
	if err != nil {
		return nil, err
	}
	if next.BootEpoch < s.state.BootEpoch {
		return nil, ErrCorrupt
	}
	s.history, err = f.Open("history", os.O_RDWR)
	if err != nil {
		return nil, err
	}
	var target File
	var document *roster.Document
	defer func() {
		if err != nil {
			if target != nil {
				err = errors.Join(err, target.Close())
			}
			err = errors.Join(err, s.history.Close())
			s.history = nil
		}
	}()
	s.cache = [64]historyEntry{}
	s.cacheNext = 0
	s.historyHeads = [256]uint64{}
	if err := s.recoverHistory(); err != nil {
		return nil, err
	}
	if next.Target != (roster.Revision{}) {
		target, document, err = s.openDocument(next.Target)
		if err != nil {
			return nil, err
		}
		if !keepTarget {
			err = target.Close()
			target = nil
			if err != nil {
				return nil, err
			}
		}
		if _, err := s.header(next.Target); err != nil {
			return nil, errors.Join(ErrCorrupt, err)
		}
	}
	if err := visitBranches(next.Branches, func(rev roster.Revision) error {
		_, err := s.header(rev)
		return err
	}); err != nil {
		return nil, errors.Join(ErrCorrupt, err)
	}
	if err := s.cleanupFiles(next); err != nil {
		return nil, err
	}
	s.state = next
	if target != nil {
		return s.newSnapshot(target, document), nil
	}
	return nil, nil
}

func visitBranches(branches *roster.Branches, visit func(roster.Revision) error) error {
	if branches == nil {
		return nil
	}
	for _, tip := range branches.Tips {
		if err := visit(tip); err != nil {
			return err
		}
	}
	if branches.Overflow.Version != 0 {
		return visit(branches.Overflow)
	}
	return nil
}

// Keep committed branch bodies and candidates pinned by open snapshots.
func (s *Store) cleanupFiles(st State) error {
	f := s.fs
	keep := make(map[string]bool)
	if st.Target != (roster.Revision{}) {
		keep[documentName(st.Target)] = true
	}
	_ = visitBranches(st.Branches, func(rev roster.Revision) error {
		keep[documentName(rev)] = true
		return nil
	})
	for rev, ref := range s.documents {
		if ref.snapshots != 0 || ref.pins != 0 {
			keep[documentName(rev)] = true
		}
	}
	names, err := f.Names()
	if err != nil {
		return err
	}
	slices.Sort(names)
	present := make(map[string]bool)
	for _, name := range names {
		if name == ".state.tmp" || strings.HasPrefix(name, ".assembly-") || isDocumentName(name) && !keep[name] {
			if err := f.Remove(name); err != nil {
				return err
			}
		} else {
			present[name] = true
		}
	}
	if err := f.SyncDir(); err != nil {
		return err
	}
	for rev, ref := range s.documents {
		ref.named = present[documentName(rev)]
		if ref.snapshots == 0 && ref.pins == 0 && !ref.named {
			delete(s.documents, rev)
		} else {
			s.documents[rev] = ref
		}
	}
	return nil
}

// Recover aborts unfinished assemblies and reloads state after a failed write.
// Open snapshots remain readable. State after recovery may include a write
// that reported an error after the rename.
func (s *Store) Recover() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.failed == nil {
		return nil
	}
	err := s.closeOwnedFiles()
	if err == nil {
		_, err = s.restore(false)
	}
	s.failed = err
	return err
}

// RosterConfig returns the signing key and limits used to verify documents.
func (s *Store) RosterConfig() (roster.Key, roster.Limits) { return s.public, s.limits }

func (s *Store) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *Store) ready() error {
	if s.closed {
		return ErrClosed
	}
	return s.failed
}

func (s *Store) Save(next State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(next)
}

// SaveBootEpoch stores an epoch without changing the target or PolicyPending.
// Sessions may use the epoch only after this call succeeds.
func (s *Store) SaveBootEpoch(epoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.state
	next.BootEpoch = epoch
	return s.save(next)
}

func (s *Store) save(next State) error {
	if err := s.ready(); err != nil {
		return err
	}
	if next.BootEpoch < s.state.BootEpoch || !validState(next) {
		return ErrState
	}
	if next.Target != (roster.Revision{}) && !s.documents[next.Target].named {
		f, _, err := s.openDocument(next.Target)
		if err != nil {
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if err := visitBranches(next.Branches, func(rev roster.Revision) error {
		if s.state.Branches.Contains(rev) {
			return nil
		}
		if !s.documents[rev].named {
			return ErrState
		}
		_, err := s.header(rev)
		return err
	}); err != nil {
		return err
	}
	if err := replaceState(s.fs, next); err != nil {
		s.failed = err
		return err
	}
	old := s.state
	s.state = next
	removed := false
	remove := func(rev roster.Revision) error {
		if next.retains(rev) {
			return nil
		}
		removed = true
		return s.unlinkDocument(rev)
	}
	var err error
	if old.Target.Version != 0 {
		err = remove(old.Target)
	}
	if err == nil {
		err = visitBranches(old.Branches, remove)
	}
	if err == nil && removed {
		err = s.fs.SyncDir()
	}
	if err != nil {
		s.failed = err
	}
	return err
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.closeOwnedFiles()
}

func (s *Store) closeOwnedFiles() error {
	var err error
	for _, a := range s.assemblies {
		if a != nil {
			err = errors.Join(err, a.abort())
		}
	}
	if s.history != nil {
		err = errors.Join(err, s.history.Close())
		s.history = nil
	}
	return err
}
