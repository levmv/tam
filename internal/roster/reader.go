package roster

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// A fixed block size bounds scratch memory and keeps the retained hash index
// small (32 bytes per 32 KiB of body). These hashes are local verification data,
// not additional wire fields or a substitute for the signed whole-body hash.
const documentBlockBytes = 32 << 10

// ReadDocument authenticates a bounded source under the pinned network key.
// It borrows the ReaderAt and never closes it, on success or failure. The owner
// must keep it available while using the document; files should be private,
// immutable snapshots. Overwrites cause ErrHash on affected later reads.
// At most one fixed-size block is buffered; foreign ciphertext is not retained.
//
// Updates must also pass CheckNetwork against installed pins. The roster sync
// worker checks ancestry against trusted revisions before policy acceptance.
// I/O belongs in an adapter worker, not the synchronous Node event loop.
func ReadDocument(src io.ReaderAt, size int64, public Key, limits Limits) (*Document, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if src == nil || size < 48+SignatureSize || size > int64(limits.Body)+MaxHeaderBytes+SignatureSize {
		return nil, ErrSize
	}
	var prefix [12]byte
	if err := readExactlyAt(src, prefix[:], 0); err != nil {
		return nil, err
	}
	count := int(binary.LittleEndian.Uint16(prefix[10:]))
	if count > MaxParents {
		return nil, ErrSize
	}
	offset := int64(48 + 40*count + SignatureSize)
	if offset > size {
		return nil, ErrSize
	}
	headerRaw := make([]byte, int(offset))
	if err := readExactlyAt(src, headerRaw, 0); err != nil {
		return nil, err
	}
	header, err := ParseSignedHeader(headerRaw, public, limits)
	if err != nil {
		return nil, err
	}
	if size-offset != int64(header.BodyLength) {
		return nil, ErrSize
	}
	d := &Document{header: header, headerRaw: headerRaw, source: src, size: size, bodyOffset: offset, limits: limits}
	d.blocks = make([]Key, (int(header.BodyLength)+documentBlockBytes-1)/documentBlockBytes)
	buf := make([]byte, documentBlockBytes)
	h := sha256.New()
	for i := range d.blocks {
		pos := offset + int64(i)*documentBlockBytes
		block := buf[:min(int64(len(buf)), size-pos)]
		if err := readExactlyAt(src, block, pos); err != nil {
			return nil, err
		}
		h.Write(block)
		d.blocks[i] = Key(sha256.Sum256(block))
	}
	if Key(h.Sum(nil)) != header.BodyHash {
		return nil, ErrHash
	}
	// Reuse the buffer for authenticated index reads. A source modified between
	// the hash pass and this pass must not supply unverified metadata.
	r := checkedDocumentReader{document: d, buf: buf, cached: -1}
	d.body, d.offsets, err = readBodyIndex(&r, offset, size, limits)
	if err != nil {
		return nil, err
	}
	if d.body.Service.NetPublic != public {
		return nil, ErrNetwork
	}
	return d, nil
}

func readExactlyAt(src io.ReaderAt, dst []byte, offset int64) error {
	n, err := src.ReadAt(dst, offset)
	if n != len(dst) && err == nil {
		return io.ErrUnexpectedEOF
	}
	if n == len(dst) && err == io.EOF {
		return nil
	}
	return err
}

// ReadAt implements io.ReaderAt over the authenticated original bytes. Every
// returned body block is checked before copying it into p. The signed header
// comes from the verified copy. This permits bounded export/chunk transmission
// without loading the full document; concurrent reads use independent scratch.
func (d *Document) ReadAt(p []byte, offset int64) (int, error) {
	r := checkedDocumentReader{document: d, cached: -1}
	return r.ReadAt(p, offset)
}

// NewReader returns a reader with its own one-block cache of authenticated
// bytes. It avoids rereading and hashing a block for each small export chunk.
// Calls on this reader must be serialized; independent readers may run in
// parallel. Keep the document's source open and immutable while using the reader.
func (d *Document) NewReader() io.ReaderAt {
	return &checkedDocumentReader{document: d, cached: -1}
}

type checkedDocumentReader struct {
	document *Document
	buf      []byte
	cached   int
}

func (r *checkedDocumentReader) ReadAt(p []byte, offset int64) (int, error) {
	d := r.document
	if offset < 0 {
		return 0, ErrSize
	}
	if len(p) == 0 {
		return 0, nil
	}
	if offset >= d.size {
		return 0, io.EOF
	}
	n := 0
	if offset < d.bodyOffset {
		n = copy(p, d.headerRaw[offset:])
		offset += int64(n)
	}
	for n < len(p) && offset < d.size {
		if r.buf == nil {
			r.buf = make([]byte, documentBlockBytes)
		}
		index := int((offset - d.bodyOffset) / documentBlockBytes)
		start := d.bodyOffset + int64(index)*documentBlockBytes
		block := r.buf[:min(int64(len(r.buf)), d.size-start)]
		if r.cached != index {
			r.cached = -1
			if err := readExactlyAt(d.source, block, start); err != nil {
				return n, err
			}
			if Key(sha256.Sum256(block)) != d.blocks[index] {
				return n, ErrHash
			}
			r.cached = index
		}
		copied := copy(p[n:], block[offset-start:])
		n += copied
		offset += int64(copied)
	}
	if n != len(p) {
		return n, io.EOF
	}
	return n, nil
}

// ReadSection loads just one section into an owned ciphertext slice. It checks
// the local per-type byte budget before allocation. Section is the metadata-only
// alternative when the caller does not need the ciphertext yet.
func (d *Document) ReadSection(recipient, typ uint8) (Section, error) {
	info, ok := d.Section(recipient, typ)
	if !ok {
		return Section{}, ErrValue
	}
	return d.readSection(info)
}
func (d *Document) readSection(info SectionInfo) (Section, error) {
	if err := info.Descriptor.Validate(d.limits); err != nil {
		return Section{}, err
	}
	b := make([]byte, int(info.PlainLength)+16)
	if err := readExactlyAt(d, b, info.Offset); err != nil {
		return Section{}, err
	}
	return Section{info.Descriptor, info.WrappedKey, b}, nil
}
