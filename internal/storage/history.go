package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io/fs"

	"tam/internal/roster"
)

type historyEntry struct {
	revision     roster.Revision
	offset       int64
	headerLength int64
}

// Each history record stores a little-endian previous:u64 and the signed
// header. Previous is the file offset plus one of the preceding record with
// the same first hash byte, or zero. Recovery rebuilds just the chain heads
// in memory because each record already carries its link.
const historyPrefix = 8
const maxHistoryPayload = historyPrefix + roster.MaxHeaderBytes + roster.SignatureSize

func (s *Store) recoverHistory() error {
	s.historyCount = 0
	end, err := s.history.Size()
	if err != nil {
		return err
	}
	if end > MaxHistoryBytes {
		return ErrLimit
	}
	for at := int64(0); at < end; {
		n, torn, err := inspect(s.history, at, end, maxHistoryPayload, historyRecord)
		if err != nil {
			return err
		}
		if torn {
			if err := s.history.Truncate(at); err != nil {
				return err
			}
			if err := s.history.Sync(); err != nil {
				return err
			}
			end = at
			break
		}
		entry, previous, _, err := s.historyPayload(at, n)
		if err != nil {
			return err
		}
		bucket := entry.revision.Hash[0]
		if previous != s.historyHeads[bucket] {
			return ErrCorrupt
		}
		s.historyHeads[bucket] = uint64(at) + 1
		s.historyCount++
		if s.historyCount > MaxHistoryHeaders {
			return ErrLimit
		}
		s.cacheHeader(entry)
		at += recordHeader + n
	}
	s.historyEnd = end
	return nil
}

// AppendHeader stores an authenticated header without requiring its old body.
// The caller decides which revisions belong to its accepted history. Duplicate
// headers are coalesced by revision; no history is evicted.
func (s *Store) AppendHeader(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendHeader(raw, roster.Revision{})
}

// AppendHeaderFor requires the signed header to identify the requested revision.
func (s *Store) AppendHeaderFor(raw []byte, expected roster.Revision) error {
	if expected.Version == 0 || expected.Hash == (roster.Key{}) {
		return ErrState
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendHeader(raw, expected)
}

func (s *Store) appendHeader(raw []byte, expected roster.Revision) error {
	if err := s.ready(); err != nil {
		return err
	}
	h, err := roster.ParseSignedHeader(raw, s.public, s.limits)
	if err != nil {
		return err
	}
	rev := h.Revision()
	if expected.Version != 0 && expected != rev {
		return roster.ErrHash
	}
	return s.writeHeader(raw, rev, true)
}

// AppendLinearHeader verifies and stores a header from an import bundle. If
// previous is nonzero, the header must name it as its only parent.
func (s *Store) AppendLinearHeader(raw []byte, previous roster.Revision) (roster.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return roster.Revision{}, err
	}
	h, err := roster.ParseSignedHeader(raw, s.public, s.limits)
	if err != nil {
		return roster.Revision{}, err
	}
	if err := checkLinearParent(h.Parents, previous); err != nil {
		return roster.Revision{}, err
	}
	rev := h.Revision()
	return rev, s.writeHeader(raw, rev, true)
}

// ArchiveHeaderBatch keeps a large import from syncing after every header.
// Only authenticated headers enter the journal, even on a partial failure.
const ArchiveHeaderBatch = 256

func (s *Store) AppendHeaders(headers [][]byte) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return err
	}
	if len(headers) > ArchiveHeaderBatch {
		return ErrLimit
	}
	start := s.historyEnd
	defer func() {
		if s.historyEnd != start && s.failed == nil {
			if syncErr := s.history.Sync(); syncErr != nil {
				s.failed = syncErr
				err = errors.Join(err, syncErr)
			}
		}
	}()
	for _, raw := range headers {
		parsed, err := roster.ParseSignedHeader(raw, s.public, s.limits)
		if err != nil {
			return err
		}
		if err := s.writeHeader(raw, parsed.Revision(), false); err != nil {
			return err
		}
	}
	return nil
}

func checkLinearParent(parents []roster.Revision, previous roster.Revision) error {
	if len(parents) > 1 || previous.Version != 0 && (len(parents) != 1 || parents[0] != previous) {
		return roster.ErrHistory
	}
	return nil
}

func (s *Store) writeHeader(raw []byte, rev roster.Revision, sync bool) error {
	if _, err := s.header(rev); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	payload := make([]byte, historyPrefix+len(raw))
	binary.LittleEndian.PutUint64(payload[:historyPrefix], s.historyHeads[rev.Hash[0]])
	copy(payload[historyPrefix:], raw)
	if !s.historyFits(len(raw)) {
		return ErrHistoryLimit
	}
	header := encodeRecord(historyRecord, int64(len(payload)), checksumBytes(payload))
	err := writeAt(s.history, header[:], s.historyEnd)
	if err == nil {
		err = writeAt(s.history, payload, s.historyEnd+recordHeader)
	}
	if err == nil && sync {
		err = s.history.Sync()
	}
	if err != nil {
		s.failed = err
		return err
	}
	s.cacheHeader(historyEntry{rev, s.historyEnd, int64(len(raw))})
	s.historyHeads[rev.Hash[0]] = uint64(s.historyEnd) + 1
	s.historyEnd += recordHeader + int64(len(payload))
	s.historyCount++
	return nil
}

func (s *Store) historyFits(headerBytes int) bool {
	return s.historyCount < MaxHistoryHeaders && int64(headerBytes+historyPrefix+recordHeader) <= MaxHistoryBytes-s.historyEnd
}

// CheckEditBudget makes sure a new single-parent header can fit before a
// local command prepares a signed document. Publication checks again.
func (s *Store) CheckEditBudget() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return err
	}
	if !s.historyFits(48 + 40 + roster.SignatureSize) {
		return ErrHistoryLimit
	}
	return nil
}

func (s *Store) cacheHeader(e historyEntry) {
	s.cache[s.cacheNext] = e
	s.cacheNext = (s.cacheNext + 1) % len(s.cache)
}

// Header returns an authenticated signed header in a caller-owned slice.
// Cache misses follow the on-disk hash chain without loading the entire index.
func (s *Store) Header(rev roster.Revision) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return nil, err
	}
	record, err := s.header(rev)
	return record.raw, err
}

// SignedHeader returns the verified, parsed header for walking history.
func (s *Store) SignedHeader(rev roster.Revision) (roster.SignedHeader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return roster.SignedHeader{}, err
	}
	record, err := s.header(rev)
	return record.signed, err
}

type verifiedHeader struct {
	raw    []byte
	signed roster.SignedHeader
}

// RevisionForHash looks up an authenticated header even if its version is not
// known yet. The hash index is shared with ordinary revision lookups.
func (s *Store) RevisionForHash(hash roster.Key) (roster.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return roster.Revision{}, err
	}
	record, err := s.findHeader(roster.Revision{Hash: hash})
	if err != nil {
		return roster.Revision{}, err
	}
	return roster.Revision{Version: record.signed.Version, Hash: hash}, nil
}

func (s *Store) header(rev roster.Revision) (verifiedHeader, error) {
	if rev.Version == 0 {
		return verifiedHeader{}, fs.ErrNotExist
	}
	return s.findHeader(rev)
}

// Version zero selects by hash alone.
func (s *Store) findHeader(rev roster.Revision) (verifiedHeader, error) {
	if rev.Hash == (roster.Key{}) {
		return verifiedHeader{}, fs.ErrNotExist
	}
	matches := func(candidate roster.Revision) bool {
		return candidate.Hash == rev.Hash && (rev.Version == 0 || candidate.Version == rev.Version)
	}
	for _, cached := range s.cache {
		if matches(cached.revision) {
			return s.readHeader(cached)
		}
	}
	for position := s.historyHeads[rev.Hash[0]]; position != 0; {
		at := int64(position - 1)
		if position > uint64(s.historyEnd) {
			return verifiedHeader{}, ErrCorrupt
		}
		n, torn, err := inspect(s.history, at, s.historyEnd, maxHistoryPayload, historyRecord)
		if err != nil {
			return verifiedHeader{}, err
		}
		if torn {
			return verifiedHeader{}, ErrCorrupt
		}
		e, previous, raw, err := s.historyPayload(at, n)
		if err != nil {
			return verifiedHeader{}, err
		}
		if previous >= position || e.revision.Hash[0] != rev.Hash[0] {
			return verifiedHeader{}, ErrCorrupt
		}
		s.cacheHeader(e)
		if matches(e.revision) {
			return s.authenticateHeader(raw)
		}
		position = previous
	}
	return verifiedHeader{}, fs.ErrNotExist
}

func (s *Store) readHeader(e historyEntry) (verifiedHeader, error) {
	n, torn, err := inspect(s.history, e.offset, s.historyEnd, maxHistoryPayload, historyRecord)
	if err != nil {
		return verifiedHeader{}, err
	}
	if torn || n != historyPrefix+e.headerLength {
		return verifiedHeader{}, ErrCorrupt
	}
	actual, previous, raw, err := s.historyPayload(e.offset, n)
	if err != nil {
		return verifiedHeader{}, err
	}
	if actual.revision != e.revision || previous >= uint64(e.offset)+1 {
		return verifiedHeader{}, ErrCorrupt
	}
	return s.authenticateHeader(raw)
}

func (s *Store) historyPayload(at, n int64) (historyEntry, uint64, []byte, error) {
	if n < historyPrefix+48+roster.SignatureSize {
		return historyEntry{}, 0, nil, ErrCorrupt
	}
	payload := make([]byte, n)
	if err := readAt(s.history, payload, at+recordHeader); err != nil {
		return historyEntry{}, 0, nil, err
	}
	raw := payload[historyPrefix:]
	rev := roster.Revision{Version: binary.LittleEndian.Uint64(raw[2:10]), Hash: roster.Key(sha256.Sum256(raw))}
	return historyEntry{rev, at, n - historyPrefix}, binary.LittleEndian.Uint64(payload[:historyPrefix]), raw, nil
}

func (s *Store) authenticateHeader(raw []byte) (verifiedHeader, error) {
	header, err := roster.ParseSignedHeader(raw, s.public, s.limits)
	if err != nil {
		return verifiedHeader{}, err
	}
	return verifiedHeader{raw, header}, nil
}
