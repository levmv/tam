package rostersync

import (
	"bytes"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func fixture(t *testing.T) (*testnet.Network, *storage.Store, *memfs.FS, *Worker) {
	t.Helper()
	f, err := testnet.New([32]byte{67}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	files := memfs.New()
	s, err := storage.Create(files, f.Service.NetPublic, roster.DefaultLimits(), 0)
	if err != nil {
		t.Fatal(err)
	}
	w, err := New(s, f.Service, f.Nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		if files.OpenFiles() != 0 {
			t.Error("worker leaked descriptors")
		}
		f.Close()
	})
	return f, s, files, w
}

func document(t *testing.T, f *testnet.Network, version uint64, parent ...roster.Revision) ([]byte, *roster.Document) {
	t.Helper()
	raw, err := f.Publish(version, parent, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	d, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return raw, d
}

func assemble(t *testing.T, w *Worker, handle uint64, raw []byte, rev roster.Revision) {
	t.Helper()
	// Reverse order demonstrates that coverage, not file length or the last
	// received offset, determines completion.
	for offset := ((len(raw) - 1) / wire.RosterChunkBytes) * wire.RosterChunkBytes; offset >= 0; offset -= wire.RosterChunkBytes {
		_, err := w.Do(Request{Kind: WriteChunk, Handle: handle, Revision: rev, Total: uint32(len(raw)), Offset: uint32(offset), Data: raw[offset:min(len(raw), offset+wire.RosterChunkBytes)]})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Do(Request{Kind: Finish, Handle: handle, Revision: rev}); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerCoverageQuotasAndOriginalByteServing(t *testing.T) {
	f, s, files, w := fixture(t)
	raw1, d1 := document(t, f, 1)
	raw2, d2 := document(t, f, 2, d1.Revision())
	q := Request{Kind: WriteChunk, Handle: 1, Revision: d1.Revision(), Total: uint32(len(raw1)), Data: raw1[:wire.RosterChunkBytes]}
	if _, err := w.Do(q); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(q); err != roster.ErrValue {
		t.Fatal("overlap accepted", err)
	}
	if _, err := w.Do(Request{Kind: Finish, Handle: 1, Revision: d1.Revision()}); err != storage.ErrState {
		t.Fatal("hole committed", err)
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 1}); err != nil {
		t.Fatal(err)
	}
	assemble(t, w, 2, raw1, d1.Revision())
	assemble(t, w, 3, raw2, d2.Revision())
	if _, err := w.Do(Request{Kind: Open, Handle: 4, Revision: d1.Revision()}); err != storage.ErrLimit {
		t.Fatal("receiver quota ignored", err)
	}
	result, err := w.Do(Request{Kind: Check, Handle: 3, Revision: d2.Revision()})
	if err != nil || result.Local == nil || result.Local.Policy == nil {
		t.Fatal("genesis chain rejected", err, result)
	}
	var exported []byte
	for offset := 0; offset < len(raw2); offset += wire.RosterChunkBytes {
		result, err := w.Do(Request{Kind: ReadChunk, Revision: d2.Revision(), Object: wire.RosterDocument, Offset: uint32(offset)})
		if err != nil {
			t.Fatal(err)
		}
		exported = append(exported, result.Data...)
	}
	if !bytes.Equal(exported, raw2) {
		t.Fatal("serving changed signed bytes")
	}
	if files.OpenFiles() > 4 {
		t.Fatal("unbounded open files", files.OpenFiles())
	}
	if err := s.Save(storage.State{BootEpoch: 1, Target: d2.Revision(), PolicyPending: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenSnapshot(d1.Revision()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("unneeded old body retained", err)
	}
	if _, err := s.Header(d1.Revision()); err != nil {
		t.Fatal("old header was removed", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	names, _ := files.Names()
	for _, name := range names {
		if strings.HasPrefix(name, ".assembly-") {
			t.Fatal("temporary file leaked", name)
		}
	}
}

func TestWorkerServesRetainedBranch(t *testing.T) {
	f, s, files, w := fixture(t)
	_, first := document(t, f, 1)
	rawA, a := document(t, f, 2, first.Revision())
	rawB, b := document(t, f, 2, first.Revision())
	assemble(t, w, 1, rawA, a.Revision())
	assemble(t, w, 2, rawB, b.Revision())
	if err := s.Save(storage.State{BootEpoch: 1, Target: a.Revision(),
		Branches: &roster.Branches{Tips: []roster.Revision{b.Revision()}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(Request{Kind: Accept, Handle: 1, Revision: a.Revision()}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 2, Revision: b.Revision()}); err != nil {
		t.Fatal(err)
	}
	filesBefore := files.OpenFiles()
	for _, doc := range []struct {
		revision roster.Revision
		raw      []byte
	}{{b.Revision(), rawB}, {a.Revision(), rawA}, {b.Revision(), rawB}} {
		for offset := 0; offset < len(doc.raw); offset += wire.RosterChunkBytes {
			part, err := w.Do(Request{Kind: ReadChunk, Revision: doc.revision, Object: wire.RosterDocument, Offset: uint32(offset)})
			if err != nil || !bytes.Equal(part.Data, doc.raw[offset:min(len(doc.raw), offset+wire.RosterChunkBytes)]) {
				t.Fatalf("read %v at %d: %v", doc.revision, offset, err)
			}
		}
	}
	if got := files.OpenFiles(); got != filesBefore+1 {
		t.Fatalf("expected one cached branch, open files = %d", got)
	}
	found, err := w.Do(Request{Kind: LookupRevision, Revision: roster.Revision{Hash: b.Revision().Hash}})
	if err != nil || found.Version != b.Revision().Version {
		t.Fatalf("lookup of retained branch: version %d, %v", found.Version, err)
	}
	if err := s.Save(storage.State{BootEpoch: 1, Target: a.Revision()}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 2, Revision: b.Revision()}); err != nil {
		t.Fatal(err)
	}
	if got := files.OpenFiles(); got != filesBefore {
		t.Fatalf("retired branch kept a descriptor, open files = %d", got)
	}
}

func TestWorkerMissingHistoryAndBoundedTraversal(t *testing.T) {
	f, s, _, w := fixture(t)
	_, first := document(t, f, 1)
	parent := first.Revision()
	var last []byte
	var d *roster.Document
	for version := uint64(2); version <= HistoryBatch+3; version++ {
		last, d = document(t, f, version, parent)
		if err := s.AppendHeader(d.HeaderBytes()); err != nil {
			t.Fatal(err)
		}
		parent = d.Revision()
	}
	assemble(t, w, 1, last, d.Revision())
	q := Request{Kind: Check, Handle: 1, Revision: d.Revision()}
	result, err := w.Do(q)
	if err != nil || !result.More || result.Local != nil {
		t.Fatal("history did not yield at batch limit", err, result)
	}
	result, err = w.Do(q)
	if err != nil || result.Missing != first.Revision() {
		t.Fatal("missing genesis was not requested", err, result)
	}
	if _, err := w.Do(Request{Kind: PutHeader, Revision: d.Revision(), Data: first.HeaderBytes()}); err != roster.ErrHash {
		t.Fatal("mixed header accepted", err)
	}
	if _, err := w.Do(Request{Kind: PutHeader, Revision: first.Revision(), Data: first.HeaderBytes()}); err != nil {
		t.Fatal(err)
	}
	result, err = w.Do(q)
	if err != nil || result.Local == nil || result.Local.Revision != d.Revision() {
		t.Fatal("restored history rejected", err, result)
	}
	// Rechecking against another anchor must not reuse the previous proof.
	q.Anchor = roster.Revision{Version: d.Revision().Version, Hash: roster.Key{99}}
	if _, err := w.Do(q); err != roster.ErrHistory {
		t.Fatal("unrelated anchor accepted", err)
	}
}

func TestWorkerFailureDiscardsFilesAndDoesNotTrustRequestedHash(t *testing.T) {
	f, store, files, w := fixture(t)
	raw, d := document(t, f, 1)
	wrong := d.Revision()
	wrong.Hash[0] ^= 1
	for offset := 0; offset < len(raw); offset += wire.RosterChunkBytes {
		if _, err := w.Do(Request{Kind: WriteChunk, Handle: 1, Revision: wrong, Total: uint32(len(raw)), Offset: uint32(offset), Data: raw[offset:min(len(raw), offset+wire.RosterChunkBytes)]}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.Do(Request{Kind: Finish, Handle: 1, Revision: wrong}); err != roster.ErrHash {
		t.Fatal("requested hash substituted for signed hash", err)
	}
	if _, err := store.Header(d.Revision()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("substituted object's history was published", err)
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 1}); err != nil {
		t.Fatal(err)
	}
	files.FailNextWrite(1, nil)
	if _, err := w.Do(Request{Kind: WriteChunk, Handle: 2, Revision: d.Revision(), Total: uint32(len(raw)), Data: raw[:wire.RosterChunkBytes]}); err == nil {
		t.Fatal("short write succeeded")
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 2}); err != nil {
		t.Fatal(err)
	}
	if files.OpenFiles() != 1 || w.bytes != 0 {
		t.Fatal("failed assembly leaked resources", files.OpenFiles(), w.bytes)
	}
	assemble(t, w, 3, raw, d.Revision())
}

func TestWorkerKeepsAdvertisedSnapshotUntilEachAcceptance(t *testing.T) {
	f, store, files, w := fixture(t)
	raw1, d1 := document(t, f, 1)
	assemble(t, w, 1, raw1, d1.Revision())
	if err := store.Save(storage.State{Target: d1.Revision()}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Do(Request{Kind: Discard, Handle: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Load(); err != nil {
		t.Fatal(err)
	}
	previous := d1.Revision()
	for handle := uint64(2); handle <= 3; handle++ {
		raw, d := document(t, f, handle, previous)
		assemble(t, w, handle, raw, d.Revision())
		if err := store.Save(storage.State{Target: d.Revision()}); err != nil {
			t.Fatal(err)
		}
		// Another candidate can be canceled while replacement persistence is
		// awaiting acknowledgment. It cannot retire the advertised snapshot.
		if _, err := w.Do(Request{Kind: Open, Handle: 100 + handle, Revision: d.Revision()}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Do(Request{Kind: Discard, Handle: 100 + handle}); err != nil {
			t.Fatal(err)
		}
		if result, err := w.Do(Request{Kind: ReadChunk, Revision: previous, Object: wire.RosterDocument}); err != nil || len(result.Data) == 0 {
			t.Fatal("advertised body disappeared before acceptance", err)
		}
		if _, err := w.Do(Request{Kind: Accept, Handle: handle, Revision: d.Revision()}); err != nil {
			t.Fatal(err)
		}
		if result, err := w.Do(Request{Kind: ReadChunk, Revision: d.Revision(), Object: wire.RosterDocument}); err != nil || len(result.Data) == 0 {
			t.Fatal("accepted candidate was not transferred to serving", err)
		}
		if files.OpenFiles() != 2 {
			t.Fatal("retired snapshot descriptor survived acceptance", files.OpenFiles())
		}
		previous = d.Revision()
	}
}
