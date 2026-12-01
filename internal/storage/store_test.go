package storage_test

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"sync"
	"testing"

	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
	"tam/internal/testnet"
)

type revision struct {
	raw, header []byte
	id          roster.Revision
}

func revisions(t testing.TB, count int) (roster.Key, []revision) {
	t.Helper()
	n, err := testnet.New([32]byte{81}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	var result []revision
	var parents []roster.Revision
	for i := 0; i < count; i++ {
		raw, err := n.Publish(uint64(i+1), parents, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		d, err := roster.ParseDocument(raw, n.Service.NetPublic, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		result = append(result, revision{raw, d.HeaderBytes(), d.Revision()})
		parents = []roster.Revision{d.Revision()}
	}
	return n.Service.NetPublic, result
}

func createStore(t testing.TB, f storage.FS, public roster.Key) *storage.Store {
	t.Helper()
	s, err := storage.Create(f, public, roster.DefaultLimits(), 7)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func openStore(t testing.TB, f storage.FS, public roster.Key) *storage.Store {
	t.Helper()
	s, err := storage.Open(f, public, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func publishDocument(t testing.TB, s *storage.Store, r revision) *storage.Snapshot {
	t.Helper()
	a, err := s.BeginDocument(int64(len(r.raw)))
	if err != nil {
		t.Fatal(err)
	}
	// Receive the tail before the prefix, through the real positional writer.
	mid := len(r.raw) / 2
	for _, part := range []struct {
		offset int
		raw    []byte
	}{{mid, r.raw[mid:]}, {0, r.raw[:mid]}} {
		if _, err := a.WriteAt(part.raw, int64(part.offset)); err != nil {
			t.Fatal(err)
		}
	}
	p, err := a.Commit()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func contents(t testing.TB, p io.ReaderAt, size int) []byte {
	t.Helper()
	b := make([]byte, size)
	if n, err := p.ReadAt(b, 0); err != nil || n != len(b) {
		t.Fatalf("read: %d %v", n, err)
	}
	return b
}

func TestSnapshotsAndAtomicStateOnBothFilesystems(t *testing.T) {
	public, revs := revisions(t, 2)
	for _, backend := range []string{"memory", "linux"} {
		t.Run(backend, func(t *testing.T) {
			var f storage.FS
			if backend == "memory" {
				f = memfs.New()
			} else {
				osfs, err := storage.OpenOS(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer osfs.Close()
				f = osfs
			}
			s := createStore(t, f, public)
			old := publishDocument(t, s, revs[0])
			if err := s.Save(storage.State{BootEpoch: 7, Target: revs[0].id}); err != nil {
				t.Fatal(err)
			}
			next := publishDocument(t, s, revs[1])
			want := storage.State{BootEpoch: 8, Target: revs[1].id, PolicyPending: true}
			if err := s.Save(want); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(contents(t, old, len(revs[0].raw)), revs[0].raw) {
				t.Fatal("replace changed a pinned old snapshot")
			}
			if _, err := s.OpenSnapshot(revs[0].id); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("old body was not evicted: %v", err)
			}
			if err := s.Save(storage.State{BootEpoch: 8, Target: revs[0].id}); !errors.Is(err, fs.ErrNotExist) {
				t.Fatal("an unlinked snapshot became a durable target", err)
			}
			if err := s.SaveBootEpoch(9); err != nil {
				t.Fatal(err)
			}
			want.BootEpoch = 9
			if err := old.Close(); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(contents(t, next, len(revs[1].raw)), revs[1].raw) {
				t.Fatal("store close invalidated a borrowed snapshot")
			}
			if err := next.Close(); err != nil {
				t.Fatal(err)
			}
			if m, ok := f.(*memfs.FS); ok {
				m.Crash()
			}
			s = openStore(t, f, public)
			defer s.Close()
			if s.State() != want {
				t.Fatal("state fields did not survive together", s.State())
			}
			for _, r := range revs {
				raw, err := s.Header(r.id)
				if err != nil || !bytes.Equal(raw, r.header) {
					t.Fatalf("eviction lost history: %v", err)
				}
			}
			want.PolicyPending = false
			if err := s.Save(want); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAssemblyLimitsAndCancellation(t *testing.T) {
	public, revs := revisions(t, 1)
	r := revs[0]
	f := memfs.New()
	s := createStore(t, f, public)
	defer s.Close()
	var assemblies []*storage.Assembly
	for range storage.MaxAssemblies {
		a, err := s.BeginDocument(int64(len(r.raw)))
		if err != nil {
			t.Fatal(err)
		}
		assemblies = append(assemblies, a)
	}
	if _, err := s.BeginDocument(int64(len(r.raw))); err != storage.ErrLimit {
		t.Fatalf("assembly cap: %v", err)
	}
	if _, err := assemblies[0].WriteAt([]byte{1}, int64(len(r.raw))); err != storage.ErrLimit {
		t.Fatal("write exceeded declared size", err)
	}
	if _, err := assemblies[0].Commit(); err == nil {
		t.Fatal("missing chunks passed authentication")
	}
	for _, a := range assemblies {
		if err := a.Abort(); err != nil {
			t.Fatal(err)
		}
		if _, err := a.WriteAt([]byte{1}, 0); err != storage.ErrClosed {
			t.Fatal("late chunk revived an aborted assembly", err)
		}
	}
	if _, err := s.BeginDocument(roster.MaxDocumentBytes + 1); err != storage.ErrLimit {
		t.Fatal("oversized document was admitted", err)
	}
	assemblies = nil
	for range storage.MaxAssemblies {
		a, err := s.BeginDocument(int64(len(r.raw)))
		if err != nil {
			t.Fatal(err)
		}
		assemblies = append(assemblies, a)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if f.OpenFiles() != 0 {
		t.Fatal("closing two active assemblies leaked descriptors", f.OpenFiles())
	}
	for _, a := range assemblies {
		if _, err := a.WriteAt([]byte{1}, 0); err != storage.ErrClosed {
			t.Fatal("late write revived a closed store", err)
		}
	}
}

func TestSnapshotLimitsAndRelease(t *testing.T) {
	public, revs := revisions(t, 1)
	r := revs[0]
	f := memfs.New()
	s := createStore(t, f, public)
	defer s.Close()
	p := publishDocument(t, s, r)
	var snapshots = []*storage.Snapshot{p}
	for i := 1; i < storage.MaxSnapshots; i++ {
		next, err := s.OpenSnapshot(r.id)
		if err != nil {
			t.Fatal(err)
		}
		snapshots = append(snapshots, next)
	}
	if _, err := s.OpenSnapshot(r.id); err != storage.ErrLimit {
		t.Fatal("snapshot cap", err)
	}
	if f.OpenFiles() != 1+storage.MaxSnapshots {
		t.Fatal("unexpected descriptor count", f.OpenFiles())
	}
	// Parallel readers must not share a mutable cursor or scratch buffer.
	var wg sync.WaitGroup
	for _, p := range snapshots {
		wg.Go(func() {
			buf := make([]byte, len(r.raw))
			n, err := p.ReadAt(buf, 0)
			if err != nil || n != len(buf) || !bytes.Equal(buf, r.raw) {
				t.Error("concurrent snapshot read changed bytes", n, err)
			}
		})
	}
	wg.Wait()
	for _, p := range snapshots {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.OpenSnapshot(r.id); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("cancelled unpublished body was retained", err)
	}
	if f.OpenFiles() != 1 {
		t.Fatal("cancellation leaked descriptors", f.OpenFiles())
	}
}

func TestWriteFailuresCannotResetEpoch(t *testing.T) {
	for _, failure := range []string{"short", "full"} {
		t.Run(failure, func(t *testing.T) {
			f := memfs.New()
			s := createStore(t, f, roster.Key{})
			if failure == "short" {
				f.FailNextWrite(5, nil)
			} else {
				f.LimitBytes = 100
			}
			err := s.SaveBootEpoch(8)
			if failure == "short" && !errors.Is(err, io.ErrShortWrite) || failure == "full" && !errors.Is(err, memfs.ErrNoSpace) {
				t.Fatalf("write failure: %v", err)
			}
			if s.SaveBootEpoch(9) == nil {
				t.Fatal("write continued after an uncertain failure")
			}
			_ = s.Close()
			f.Crash()
			f.LimitBytes = 0
			s = openStore(t, f, roster.Key{})
			defer s.Close()
			if s.State().BootEpoch != 7 {
				t.Fatal("failed write replaced durable epoch")
			}
			if err := s.SaveBootEpoch(6); err != storage.ErrState {
				t.Fatal("epoch rollback accepted", err)
			}
			if err := s.SaveBootEpoch(8); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMissingAndCorruptStateAreNotFreshIdentities(t *testing.T) {
	f := memfs.New()
	if _, err := storage.Open(f, roster.Key{}, roster.DefaultLimits()); err != storage.ErrUninitialized {
		t.Fatal(err)
	}
	s := createStore(t, f, roster.Key{})
	_ = s.Close()
	p, err := f.Open("state", os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.WriteAt([]byte{255}, 24); err != nil {
		t.Fatal(err)
	}
	_ = p.Sync()
	_ = p.Close()
	f.Crash()
	if _, err := storage.Open(f, roster.Key{}, roster.DefaultLimits()); !errors.Is(err, storage.ErrCorrupt) {
		t.Fatalf("corruption fell back to epoch zero: %v", err)
	}
}

func TestOSDirectoryLockAndPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	f, err := storage.OpenOS(dir)
	if err != nil {
		t.Fatal(err)
	}
	if duplicate, err := storage.OpenOS(dir); err == nil {
		_ = duplicate.Close()
		t.Fatal("state directory was opened by two owners")
	}
	s := createStore(t, f, roster.Key{})
	for _, name := range []string{"state", "history"} {
		st, err := os.Stat(dir + "/" + name)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("private file %s: %v %v", name, st, err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f, err = storage.OpenOS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s = openStore(t, f, roster.Key{})
	defer s.Close()
}
