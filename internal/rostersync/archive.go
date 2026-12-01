package rostersync

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"tam/internal/roster"
	"tam/internal/storage"
)

// Version 2 starts with the eight-byte magic and the network signing key.
// The two little-endian uint32 counts give the number of signed headers
// and full documents. Headers have uint16 lengths, documents uint32 lengths.
// The installed document comes first, followed by the known branch bodies.
// Historical bodies are omitted. The final document must be followed by EOF.
const archiveMagic = "TAMROST\x02"

const MaxArchiveBytes = 48 + storage.MaxHistoryBytes + (roster.MaxBranchHeads+1)*(4+roster.MaxDocumentBytes)

func ArchiveBytes(view *storage.ArchiveView) int64 {
	return int64(48+2*view.Headers+4*len(view.Revisions)) + view.HeaderBytes + view.BodyBytes
}

func IsArchive(input *bufio.Reader) (bool, error) {
	magic, err := input.Peek(len(archiveMagic))
	if err != nil {
		return false, errors.Join(ErrImport, err)
	}
	return string(magic) == archiveMagic, nil
}

func WriteArchive(ctx context.Context, store *storage.Store, view *storage.ArchiveView, out io.Writer) error {
	public, _ := store.RosterConfig()
	var prefix [48]byte
	copy(prefix[:8], archiveMagic)
	copy(prefix[8:40], public[:])
	binary.LittleEndian.PutUint32(prefix[40:44], uint32(view.Headers))
	binary.LittleEndian.PutUint32(prefix[44:48], uint32(len(view.Revisions)))
	if err := writeArchiveBytes(out, prefix[:]); err != nil {
		return err
	}
	var size [4]byte
	for range view.Headers {
		if err := ctx.Err(); err != nil {
			return err
		}
		raw, err := view.Header()
		if err != nil {
			return err
		}
		binary.LittleEndian.PutUint16(size[:2], uint16(len(raw)))
		if err := writeArchiveBytes(out, size[:2]); err != nil {
			return err
		}
		if err := writeArchiveBytes(out, raw); err != nil {
			return err
		}
	}
	for _, rev := range view.Revisions {
		snapshot, err := store.OpenSnapshot(rev)
		if err != nil {
			return err
		}
		n := snapshot.Document().Size()
		binary.LittleEndian.PutUint32(size[:], uint32(n))
		err = writeArchiveBytes(out, size[:])
		if err == nil {
			_, err = io.CopyN(out, io.NewSectionReader(snapshot, 0, n), n)
		}
		if err = errors.Join(err, snapshot.Close()); err != nil {
			return err
		}
	}
	return nil
}

func writeArchiveBytes(out io.Writer, data []byte) error {
	n, err := out.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return err
}

// StageArchive validates the entire stream before returning pinned documents.
// Verified headers are useful even if a later record is invalid. The caller
// owns the pins and decides which revisions belong to its active history.
func StageArchive(ctx context.Context, store *storage.Store, input io.Reader, network roster.Service) (_ []roster.Revision, _ *storage.DocumentPins, err error) {
	var prefix [48]byte
	if _, err := io.ReadFull(input, prefix[:]); err != nil {
		return nil, nil, errors.Join(ErrImport, err)
	}
	if string(prefix[:8]) != archiveMagic {
		return nil, nil, ErrImport
	}
	public, limits := store.RosterConfig()
	if roster.Key(prefix[8:40]) != public {
		return nil, nil, roster.ErrNetwork
	}
	headers, documents := binary.LittleEndian.Uint32(prefix[40:44]), binary.LittleEndian.Uint32(prefix[44:48])
	if headers == 0 || headers > storage.MaxHistoryHeaders || documents == 0 || documents > roster.MaxBranchHeads+1 {
		return nil, nil, roster.ErrSize
	}
	if err := store.Recover(); err != nil {
		return nil, nil, err
	}
	var size [4]byte
	var headersBatch [storage.ArchiveHeaderBatch][]byte
	batch := headersBatch[:0]
	var historyBytes int
	for range headers {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if _, err := io.ReadFull(input, size[:2]); err != nil {
			return nil, nil, errors.Join(ErrImport, err)
		}
		n := int(binary.LittleEndian.Uint16(size[:2]))
		historyBytes += n
		if n < 48+roster.SignatureSize || n > roster.MaxHeaderBytes+roster.SignatureSize || historyBytes > storage.MaxHistoryBytes {
			return nil, nil, roster.ErrSize
		}
		raw := make([]byte, n)
		if _, err := io.ReadFull(input, raw); err != nil {
			return nil, nil, errors.Join(ErrImport, err)
		}
		batch = append(batch, raw)
		if len(batch) == cap(batch) {
			if err := store.AppendHeaders(batch); err != nil {
				return nil, nil, err
			}
			clear(batch)
			batch = batch[:0]
		}
	}
	if err := store.AppendHeaders(batch); err != nil {
		return nil, nil, err
	}
	pins, err := store.PinDocuments(nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, pins.Close())
		}
	}()
	revisions := make([]roster.Revision, 0, documents)
	for range documents {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if _, err := io.ReadFull(input, size[:]); err != nil {
			return nil, nil, errors.Join(ErrImport, err)
		}
		n := int64(binary.LittleEndian.Uint32(size[:]))
		if n < 48+roster.SignatureSize || n > int64(limits.Body)+roster.MaxHeaderBytes+roster.SignatureSize {
			return nil, nil, roster.ErrSize
		}
		rev, err := stageArchiveDocument(store, input, n, network, pins, revisions)
		if err != nil {
			return nil, nil, err
		}
		revisions = append(revisions, rev)
	}
	if _, err := io.ReadFull(input, size[:1]); err != io.EOF {
		return nil, nil, errors.Join(ErrImport, err)
	}
	return revisions, pins, nil
}

func stageArchiveDocument(store *storage.Store, input io.Reader, size int64, network roster.Service, pins *storage.DocumentPins, previous []roster.Revision) (_ roster.Revision, err error) {
	assembly, err := store.BeginDocument(size)
	if err != nil {
		return roster.Revision{}, err
	}
	defer func() { err = errors.Join(err, assembly.Abort()) }()
	if _, err := io.CopyN(io.NewOffsetWriter(assembly, 0), input, size); err != nil {
		return roster.Revision{}, errors.Join(ErrImport, err)
	}
	snapshot, err := assembly.Commit()
	if err != nil {
		return roster.Revision{}, err
	}
	defer func() { err = errors.Join(err, snapshot.Close()) }()
	doc := snapshot.Document()
	if err := roster.CheckNetwork(doc.Service(), network); err != nil {
		return roster.Revision{}, err
	}
	rev := doc.Revision()
	if slices.Contains(previous, rev) {
		return roster.Revision{}, ErrImport
	}
	return rev, pins.Add(rev)
}
