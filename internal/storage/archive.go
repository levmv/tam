package storage

import (
	"errors"
	"io/fs"
	"os"

	"tam/internal/roster"
)

// DocumentPins retains the files named by an archive across state changes.
// The caller owns it and closes it after its last OpenSnapshot or handoff.
type DocumentPins struct {
	store *Store
	refs  []roster.Revision
}

func (s *Store) PinDocuments(refs []roster.Revision) (*DocumentPins, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pinDocuments(refs)
}

func (s *Store) pinDocuments(refs []roster.Revision) (*DocumentPins, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if len(refs) > roster.MaxBranchHeads+1 {
		return nil, ErrLimit
	}
	for _, rev := range refs {
		ref := s.documents[rev]
		if !ref.named {
			f, err := s.fs.Open(documentName(rev), os.O_RDONLY)
			if err != nil {
				return nil, err
			}
			if err := f.Close(); err != nil {
				return nil, err
			}
		}
	}
	p := &DocumentPins{store: s, refs: append([]roster.Revision(nil), refs...)}
	for _, rev := range p.refs {
		ref := s.documents[rev]
		ref.named = true
		ref.pins++
		s.documents[rev] = ref
	}
	return p, nil
}

// Add pins a just-verified staged document before its snapshot is closed.
func (p *DocumentPins) Add(rev roster.Revision) error {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(p.refs) >= roster.MaxBranchHeads+1 {
		return ErrLimit
	}
	ref := s.documents[rev]
	if !ref.named {
		return fs.ErrNotExist
	}
	ref.pins++
	s.documents[rev] = ref
	p.refs = append(p.refs, rev)
	return nil
}

func (p *DocumentPins) Close() error {
	s := p.store
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	removed := false
	for _, rev := range p.refs {
		ref := s.documents[rev]
		ref.pins--
		s.documents[rev] = ref
		if ref.pins != 0 || ref.snapshots != 0 || s.state.retains(rev) {
			continue
		}
		if s.closed || !ref.named {
			delete(s.documents, rev)
		} else if s.failed == nil {
			removed = true
			err = errors.Join(err, s.unlinkDocument(rev))
		}
	}
	p.refs = nil
	if err == nil && removed {
		err = s.fs.SyncDir()
	}
	if err != nil {
		s.failed = err
	}
	return err
}

// ArchiveView pins the current roster files and a durable prefix of history.
// Appending history or replacing the installed policy cannot change the view.
type ArchiveView struct {
	Pins        *DocumentPins
	Revisions   []roster.Revision // Installed revision first.
	Headers     int
	HeaderBytes int64 // Signed bytes, without the storage envelope.
	BodyBytes   int64 // Full signed documents, without the storage envelope.
	history     File
	end, offset int64
}

func (s *Store) OpenArchive(expected State) (*ArchiveView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state
	if st.Target.Version == 0 || st.Target != expected.Target || !st.Branches.Equal(expected.Branches) || st.PolicyPending {
		return nil, ErrState
	}
	file, err := s.fs.Open("history", os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	revs := []roster.Revision{st.Target}
	_ = visitBranches(st.Branches, func(rev roster.Revision) error {
		revs = append(revs, rev)
		return nil
	})
	var bodyBytes int64
	for _, rev := range revs {
		body, err := s.fs.Open(documentName(rev), os.O_RDONLY)
		if err != nil {
			return nil, errors.Join(err, file.Close())
		}
		n, err := body.Size()
		if err = errors.Join(err, body.Close()); err != nil {
			return nil, errors.Join(err, file.Close())
		}
		if n <= recordHeader+48+roster.SignatureSize || n > recordHeader+roster.MaxDocumentBytes {
			return nil, errors.Join(ErrCorrupt, file.Close())
		}
		bodyBytes += n - recordHeader
	}
	pins, err := s.pinDocuments(revs)
	if err != nil {
		return nil, errors.Join(err, file.Close())
	}
	headerBytes := s.historyEnd - int64(s.historyCount)*(recordHeader+historyPrefix)
	return &ArchiveView{Pins: pins, Revisions: revs, Headers: s.historyCount, HeaderBytes: headerBytes, BodyBytes: bodyBytes,
		history: file, end: s.historyEnd}, nil
}

func (a *ArchiveView) Header() ([]byte, error) {
	if a.offset >= a.end {
		return nil, ErrCorrupt
	}
	n, torn, err := inspect(a.history, a.offset, a.end, maxHistoryPayload, historyRecord)
	if err != nil || torn {
		return nil, errors.Join(ErrCorrupt, err)
	}
	raw := make([]byte, n-historyPrefix)
	if err := readAt(a.history, raw, a.offset+recordHeader+historyPrefix); err != nil {
		return nil, err
	}
	a.offset += recordHeader + n
	return raw, nil
}

func (a *ArchiveView) Close() error {
	return errors.Join(a.history.Close(), a.Pins.Close())
}
