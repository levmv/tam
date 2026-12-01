package roster

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func documentBytes(t testing.TB, d *Document) []byte {
	t.Helper()
	b := make([]byte, int(d.Size()))
	if err := readExactlyAt(d, b, 0); err != nil {
		t.Fatal(err)
	}
	return b
}

type observedReader struct {
	source                    io.ReaderAt
	maxRead, bytesRead, calls int
	err                       error
	short                     bool
	after                     func([]byte, int64)
}

func (r *observedReader) ReadAt(p []byte, off int64) (int, error) {
	r.maxRead = max(r.maxRead, len(p))
	r.bytesRead += len(p)
	r.calls++
	if r.err != nil {
		return 0, r.err
	}
	if r.short {
		return 0, nil
	}
	n, err := r.source.ReadAt(p, off)
	if r.after != nil {
		r.after(p[:n], off)
	}
	return n, err
}

func TestFileDocumentIndexesLargeForeignSection(t *testing.T) {
	f := testFixture(t, 1)
	body := fixtureBody(t, f, 1)
	// An opaque, large administrator section must not become retained memory
	// in the receiver merely because this node keeps its small own view.
	plain := make([]byte, 4<<20)
	context := Context{NetID: f.service.NetID, Format: FormatVersion, Version: 1, Descriptor: body.Sections[0].Descriptor}
	context.PlainLength = uint32(len(plain))
	var err error
	body.Sections[0], err = SealSection(context, f.service.AdminPublic, plain, fixtureEntropy(42, 64), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := SignDocument(f.network, 1, nil, body, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "roster")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	r := &observedReader{source: file}
	d, err := ReadDocument(r, int64(len(raw)), f.service.NetPublic, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if d.Size() != int64(len(raw)) || r.maxRead > documentBlockBytes {
		t.Fatal("unbounded file read")
	}
	for _, s := range d.body.Sections {
		if s.Ciphertext != nil {
			t.Fatal("document retained ciphertext")
		}
	}
	if len(d.blocks)*32 > len(raw)/1024+32 {
		t.Fatal("hash index grew beyond its block budget")
	}
	r.bytesRead, r.calls = 0, 0
	view, err := d.OpenView(1, f.nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	checkLogicalEqual(t, f.views[0], *view)
	if r.bytesRead > 2*documentBlockBytes || r.calls > 2 {
		t.Fatal("own view opening reread unrelated sections")
	}
	if !bytes.Equal(documentBytes(t, d), raw) {
		t.Fatal("file export changed signed bytes")
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.OpenView(1, f.nodes[0]); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed borrowed source: %v", err)
	}
}

func TestDocumentSnapshotDetectsChanges(t *testing.T) {
	f := testFixture(t, 1)
	raw, d := fixtureDocument(t, f, 1, nil)
	originalHeader := d.HeaderBytes()
	// Header reads use the verified copy even if the backing header changes.
	raw[0] ^= 1
	gotHeader := make([]byte, len(originalHeader))
	if err := readExactlyAt(d, gotHeader, 0); err != nil || !bytes.Equal(gotHeader, originalHeader) {
		t.Fatal("header snapshot changed", err)
	}
	info, ok := d.Section(1, NodeViewSection)
	if !ok {
		t.Fatal("missing view")
	}
	raw[info.Offset] ^= 1
	if _, err := d.OpenView(1, f.nodes[0]); err != ErrHash {
		t.Fatalf("modified ciphertext escaped snapshot check: %v", err)
	}
	buf := bytes.Repeat([]byte{0x55}, 1)
	if n, err := d.ReadAt(buf, info.Offset); n != 0 || err != ErrHash || buf[0] != 0x55 {
		t.Fatal("unverified bytes were returned")
	}

	raw, _ = fixtureDocument(t, f, 1, nil)
	bodyOffset := int64(len(originalHeader))
	r := &observedReader{source: bytes.NewReader(raw)}
	changed := false
	r.after = func(_ []byte, offset int64) {
		if offset == bodyOffset && !changed {
			raw[bodyOffset+4] ^= 1
			changed = true
		}
	}
	if _, err := ReadDocument(r, int64(len(raw)), f.service.NetPublic, DefaultLimits()); err != ErrHash || !changed {
		t.Fatalf("metadata changed between hashing and indexing: %v", err)
	}
}

func TestDocumentReaderErrorsAndBounds(t *testing.T) {
	f := testFixture(t, 1)
	raw, _ := fixtureDocument(t, f, 1, nil)
	failure := errors.New("injected read failure")
	for name, r := range map[string]*observedReader{
		"error": {source: bytes.NewReader(raw), err: failure},
		"short": {source: bytes.NewReader(raw), short: true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadDocument(r, int64(len(raw)), f.service.NetPublic, DefaultLimits())
			want := failure
			if r.short {
				want = io.ErrUnexpectedEOF
			}
			if err != want {
				t.Fatalf("read error: %v", err)
			}
		})
	}
	r := &observedReader{source: bytes.NewReader(raw)}
	for _, size := range []int64{-1, 0, 111, MaxDocumentBytes + 1} {
		if _, err := ReadDocument(r, size, f.service.NetPublic, DefaultLimits()); err != ErrSize || r.calls != 0 {
			t.Fatal("invalid length reached source")
		}
	}
	d, err := ReadDocument(r, int64(len(raw)), f.service.NetPublic, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, off := range []int64{0, d.bodyOffset - 1, d.bodyOffset, d.Size() - 1, d.Size(), d.Size() + 1} {
		buf := make([]byte, 5)
		n, err := d.ReadAt(buf, off)
		wantN := int(min(int64(len(buf)), max(int64(0), d.Size()-off)))
		if n != wantN || n < len(buf) && err != io.EOF || n == len(buf) && err != nil {
			t.Fatalf("offset %d: %d, %v", off, n, err)
		}
		if !bytes.Equal(buf[:n], raw[min(off, int64(len(raw))):min(off+int64(n), int64(len(raw)))]) {
			t.Fatal("incorrect read range")
		}
	}
	if _, err := d.ReadAt(make([]byte, 1), -1); err != ErrSize {
		t.Fatal("negative offset accepted")
	}
	if n, err := d.ReadAt(nil, d.Size()+1); n != 0 || err != nil {
		t.Fatal("empty read failed")
	}
	r.err = failure
	if _, err := d.OpenView(1, f.nodes[0]); err != failure {
		t.Fatal("late I/O failure hidden", err)
	}
	r.err, r.short = nil, true
	if _, err := d.OpenView(1, f.nodes[0]); err != io.ErrUnexpectedEOF {
		t.Fatal("late short read hidden", err)
	}
}
