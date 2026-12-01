package rostersync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"tam/internal/roster"
	"tam/internal/storage"
)

// The bundle starts with this eight-byte magic, the network's 32-byte public
// signing key, a uint32 header count and a uint32 document length. Each header
// has a uint16 length followed by its signed bytes. All lengths and counts
// are little-endian. Headers form a contiguous chain in oldest-first order,
// ending at the full document's parent. A document with several parents can
// arrive by itself when the receiver already has the necessary history.
const importMagic = "TAMROST\x01"

var ErrImport = errors.New("roster: invalid import bundle")

// StageImport verifies the bundle and returns an open snapshot of the roster.
// Keep it open until the engine takes its own snapshot or rejects the roster.
// Verified historical headers can remain if the rest of the bundle fails.
func StageImport(store *storage.Store, input io.Reader) (*storage.Snapshot, error) {
	return stageImport(store, input, roster.Revision{})
}

// StageEdit stages a signed direct descendant of the reserved snapshot.
// The engine still has to compare base with its current target before saving.
func StageEdit(store *storage.Store, input io.Reader, base roster.Revision) (*storage.Snapshot, error) {
	if base.Version == 0 {
		return nil, roster.ErrHistory
	}
	return stageImport(store, input, base)
}

// EditBundle streams a direct descendant with no intermediate headers.
func EditBundle(public roster.Key, document []byte) io.Reader {
	var prefix [48]byte
	copy(prefix[:8], importMagic)
	copy(prefix[8:40], public[:])
	binary.LittleEndian.PutUint32(prefix[44:], uint32(len(document)))
	return io.MultiReader(bytes.NewReader(prefix[:]), bytes.NewReader(document))
}

func stageImport(store *storage.Store, input io.Reader, previous roster.Revision) (_ *storage.Snapshot, err error) {
	var prefix [48]byte
	if _, err := io.ReadFull(input, prefix[:]); err != nil {
		return nil, errors.Join(ErrImport, err)
	}
	if string(prefix[:8]) != importMagic {
		return nil, ErrImport
	}
	public, limits := store.RosterConfig()
	if roster.Key(prefix[8:40]) != public {
		return nil, roster.ErrNetwork
	}
	headers := binary.LittleEndian.Uint32(prefix[40:44])
	if previous.Version != 0 && headers != 0 {
		return nil, roster.ErrHistory
	}
	length := int64(binary.LittleEndian.Uint32(prefix[44:]))
	if headers > storage.MaxHistoryHeaders || length < 48+roster.SignatureSize || length > int64(limits.Body)+roster.MaxHeaderBytes+roster.SignatureSize {
		return nil, roster.ErrSize
	}
	if err := store.Recover(); err != nil {
		return nil, err
	}
	var historyBytes int
	var raw [roster.MaxHeaderBytes + roster.SignatureSize]byte
	for range headers {
		var size [2]byte
		if _, err := io.ReadFull(input, size[:]); err != nil {
			return nil, errors.Join(ErrImport, err)
		}
		n := int(binary.LittleEndian.Uint16(size[:]))
		historyBytes += n
		if n == 0 || n > len(raw) || historyBytes > storage.MaxHistoryBytes {
			return nil, roster.ErrSize
		}
		if _, err := io.ReadFull(input, raw[:n]); err != nil {
			return nil, errors.Join(ErrImport, err)
		}
		previous, err = store.AppendLinearHeader(raw[:n], previous)
		if err != nil {
			return nil, err
		}
	}
	assembly, err := store.BeginDocument(length)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, assembly.Abort()) }()
	if n, err := io.CopyBuffer(io.NewOffsetWriter(assembly, 0), io.LimitReader(input, length), make([]byte, 32<<10)); err != nil {
		return nil, err
	} else if n != length {
		return nil, errors.Join(ErrImport, io.ErrUnexpectedEOF)
	}
	var trailing [1]byte
	if _, err := io.ReadFull(input, trailing[:]); err != io.EOF {
		return nil, errors.Join(ErrImport, err)
	}
	if previous.Version == 0 {
		return assembly.Commit()
	}
	return assembly.CommitLinear(previous)
}
