package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"

	"tam/internal/roster"
)

var (
	ErrCorrupt       = errors.New("storage: corrupt state")
	ErrLimit         = errors.New("storage: resource limit exceeded")
	ErrHistoryLimit  = errors.New("storage: signed history limit reached")
	ErrClosed        = errors.New("storage: closed")
	ErrState         = errors.New("storage: invalid state transition")
	ErrUninitialized = errors.New("storage: state has not been initialized")
)

const (
	recordHeader   = 24
	stateRecord    = 1
	historyRecord  = 2
	documentRecord = 3
	copyBlock      = 32 << 10
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// Records have a 24-byte LE header: "TAMS", version:u16, kind:u16,
// length:u64, payload CRC32C:u32, header CRC32C:u32 (over the first 20 bytes).
// The header checksum protects the length independently of the payload,
// distinguishing an incomplete payload from a damaged record.
func encodeRecord(kind uint16, length int64, checksum uint32) [recordHeader]byte {
	var b [recordHeader]byte
	prefix := recordPrefix(kind)
	copy(b[:8], prefix[:])
	binary.LittleEndian.PutUint64(b[8:16], uint64(length))
	binary.LittleEndian.PutUint32(b[16:20], checksum)
	binary.LittleEndian.PutUint32(b[20:24], crc32.Checksum(b[:20], crcTable))
	return b
}

func recordPrefix(kind uint16) [8]byte {
	return [8]byte{'T', 'A', 'M', 'S', 1, 0, byte(kind), byte(kind >> 8)}
}

// inspect verifies a record and returns its payload length. A matching but
// incomplete header or payload reports torn; invalid fields or CRC return
// ErrCorrupt.
func inspect(f File, offset, end, ceiling int64, kind uint16) (length int64, torn bool, err error) {
	var b [recordHeader]byte
	if end-offset < recordHeader {
		if err := readAt(f, b[:end-offset], offset); err != nil {
			return 0, false, err
		}
		expected := recordPrefix(kind)
		if !bytes.Equal(b[:min(end-offset, 8)], expected[:min(end-offset, 8)]) {
			return 0, false, ErrCorrupt
		}
		if end-offset >= 16 {
			n := binary.LittleEndian.Uint64(b[8:16])
			if !validRecordLength(kind, n, ceiling) {
				return 0, false, ErrCorrupt
			}
		}
		return 0, true, nil
	}
	if err := readAt(f, b[:], offset); err != nil {
		return 0, false, err
	}
	expected := recordPrefix(kind)
	if !bytes.Equal(b[:8], expected[:]) || binary.LittleEndian.Uint32(b[20:]) != crc32.Checksum(b[:20], crcTable) {
		return 0, false, ErrCorrupt
	}
	n := binary.LittleEndian.Uint64(b[8:16])
	if !validRecordLength(kind, n, ceiling) {
		return 0, false, ErrCorrupt
	}
	length = int64(n)
	if length > end-offset-recordHeader {
		return length, true, nil
	}
	crc, err := checksumRange(f, offset+recordHeader, length)
	if err != nil {
		return 0, false, err
	}
	if crc != binary.LittleEndian.Uint32(b[16:20]) {
		return 0, false, ErrCorrupt
	}
	return length, false, nil
}

func validRecordLength(kind uint16, n uint64, ceiling int64) bool {
	if n > uint64(ceiling) {
		return false
	}
	switch kind {
	case stateRecord:
		return n >= stateBytes && (n-stateBytes)%revisionBytes == 0
	case historyRecord:
		// A signed header has a fixed prefix and signature plus 40 bytes
		// per parent. Even a torn envelope cannot claim a different size.
		const minimum = historyPrefix + 48 + roster.SignatureSize
		return n >= minimum && (n-minimum)%40 == 0
	case documentRecord:
		return n > 48+roster.SignatureSize
	default:
		return false
	}
}

func checksumBytes(p []byte) uint32 { return crc32.Checksum(p, crcTable) }

func checksumRange(r io.ReaderAt, offset, length int64) (uint32, error) {
	h := crc32.New(crcTable)
	buf := make([]byte, min(copyBlock, length))
	n, err := io.CopyBuffer(h, io.NewSectionReader(r, offset, length), buf)
	if err == nil && n != length {
		err = io.ErrUnexpectedEOF
	}
	return h.Sum32(), err
}

func readAt(r io.ReaderAt, p []byte, offset int64) error {
	n, err := r.ReadAt(p, offset)
	if n == len(p) && err == io.EOF {
		return nil
	}
	if err == nil && n != len(p) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func writeAt(w io.WriterAt, p []byte, offset int64) error {
	n, err := w.WriteAt(p, offset)
	if err == nil && n != len(p) {
		return io.ErrShortWrite
	}
	return err
}
