package storage_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"

	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
	"tam/internal/testnet"
)

func TestRestartCleansStagingMadeVisibleByAnotherDirectorySync(t *testing.T) {
	public, revs := revisions(t, 1)
	f := memfs.New()
	s := createStore(t, f, public)
	a, err := s.BeginDocument(int64(len(revs[0].raw)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.WriteAt(revs[0].raw[:20], 0); err != nil {
		t.Fatal(err)
	}
	// A different durable operation can also persist the temporary name.
	if err := s.SaveBootEpoch(8); err != nil {
		t.Fatal(err)
	}
	f.Crash()
	s = openStore(t, f, public)
	if names, _ := f.Names(); len(names) != 2 {
		t.Fatal("interrupted staging survived recovery", names)
	}
	if s.State().BootEpoch != 8 {
		t.Fatal("cleanup lost the acknowledged epoch")
	}
	if _, err := a.WriteAt([]byte{1}, 20); err == nil {
		t.Fatal("a descriptor from a crashed process remained writable")
	}
	_ = s.Close()
	f.Crash()
	s = openStore(t, f, public)
	defer s.Close()
	p := publishDocument(t, s, revs[0])
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotCorruptionAndWrongNetworkFailClosed(t *testing.T) {
	public, revs := revisions(t, 1)
	r := revs[0]
	f := memfs.New()
	s := createStore(t, f, public)
	p := publishDocument(t, s, r)
	if err := s.Save(storage.State{BootEpoch: 8, Target: r.id, PolicyPending: true}); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("doc-%x", r.id.Hash)
	file, err := f.Open(path, os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	// Damage a body byte while the authenticated reader still pins the inode.
	if _, err := file.WriteAt([]byte{r.raw[len(r.raw)-1] ^ 1}, 24+int64(len(r.raw))-1); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ReadAt(make([]byte, len(r.raw)), 0); !errors.Is(err, roster.ErrHash) {
		t.Fatal("snapshot returned unauthenticated body bytes", err)
	}
	_ = file.Sync()
	_ = file.Close()
	_ = p.Close()
	_ = s.Close()
	f.Crash()
	if _, err := storage.Open(f, public, roster.DefaultLimits()); !errors.Is(err, storage.ErrCorrupt) {
		t.Fatal("corrupt target became an empty state", err)
	}
	// A separately intact target is still rejected with the wrong network pin.
	f = memfs.New()
	s = createStore(t, f, public)
	p = publishDocument(t, s, r)
	if err := s.Save(storage.State{BootEpoch: 8, Target: r.id}); err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
	_ = s.Close()
	if _, err := storage.Open(f, roster.Key{1}, roster.DefaultLimits()); !errors.Is(err, roster.ErrSignature) {
		t.Fatal("foreign network target was accepted", err)
	}
}

func TestFailedAssemblyAllocationReturnsItsFileAndBudget(t *testing.T) {
	public, revs := revisions(t, 1)
	f := memfs.New()
	s := createStore(t, f, public)
	defer s.Close()
	f.LimitBytes = 100
	if _, err := s.BeginDocument(int64(len(revs[0].raw))); !errors.Is(err, memfs.ErrNoSpace) {
		t.Fatal("expected a full disk", err)
	}
	if names, _ := f.Names(); len(names) != 2 || f.OpenFiles() != 1 {
		t.Fatal("failed allocation retained a file", names, f.OpenFiles())
	}
	f.LimitBytes = 0
	p := publishDocument(t, s, revs[0])
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveBootEpoch(8); err != nil {
		t.Fatal("private staging failure damaged the installed state", err)
	}
}

func TestOversizedHistoryRejectedBeforeReading(t *testing.T) {
	dir := t.TempDir()
	f, err := storage.OpenOS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := createStore(t, f, roster.Key{})
	_ = s.Close()
	h, err := f.Open("history", os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	// A sparse file tests the size guard without constructing a 64 MiB slice.
	if err := h.Truncate(storage.MaxHistoryBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = h.Close()
	if _, err := storage.Open(f, roster.Key{}, roster.DefaultLimits()); !errors.Is(err, storage.ErrLimit) {
		t.Fatal("oversized history was scanned", err)
	}
}

func TestRecoverKeepsLiveCandidateAndQuotas(t *testing.T) {
	public, revs := revisions(t, 2)
	f := memfs.New()
	s := createStore(t, f, public)
	defer s.Close()
	old := publishDocument(t, s, revs[0])
	defer old.Close()
	before := storage.State{BootEpoch: 7, Target: revs[0].id}
	if err := s.Save(before); err != nil {
		t.Fatal(err)
	}
	next := publishDocument(t, s, revs[1])
	defer next.Close()
	a, err := s.BeginDocument(int64(len(revs[1].raw)))
	if err != nil {
		t.Fatal(err)
	}
	want := storage.State{BootEpoch: 8, Target: revs[1].id, PolicyPending: true}
	f.FailNextWrite(5, nil)
	if err := s.Save(want); err == nil {
		t.Fatal("expected a failed state write")
	}
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if s.State() != before || f.OpenFiles() != 3 {
		t.Fatal("recovery lost state or leaked descriptors", s.State(), f.OpenFiles())
	}
	if _, err := a.WriteAt([]byte{1}, 0); err != storage.ErrClosed {
		t.Fatal("recovery retained an incomplete assembly", err)
	}
	if err := s.Save(want); err != nil {
		t.Fatal("retry lost its already published candidate", err)
	}
	if !bytes.Equal(contents(t, old, len(revs[0].raw)), revs[0].raw) {
		t.Fatal("recovery invalidated a pinned old file")
	}
	var extras []*storage.Snapshot
	for i := 2; i < storage.MaxSnapshots; i++ {
		p, err := s.OpenSnapshot(revs[1].id)
		if err != nil {
			t.Fatal(err)
		}
		extras = append(extras, p)
	}
	if _, err := s.OpenSnapshot(revs[1].id); err != storage.ErrLimit {
		t.Fatal("recovery reset the live-snapshot quota", err)
	}
	for _, p := range extras {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

var errRecoveryIO = errors.New("test: recovery I/O failure")

type recoveryFaultFS struct {
	storage.FS
	failLoad, failAfterSync bool
}

func (f *recoveryFaultFS) Open(name string, flags int) (storage.File, error) {
	if name == "state" && f.failLoad {
		f.failLoad = false
		return nil, errRecoveryIO
	}
	return f.FS.Open(name, flags)
}

func (f *recoveryFaultFS) SyncDir() error {
	if err := f.FS.SyncDir(); err != nil {
		return err
	}
	if f.failAfterSync {
		f.failAfterSync = false
		return errRecoveryIO
	}
	return nil
}

func TestRecoverObservesWriteThatCommittedBeforeError(t *testing.T) {
	public, revs := revisions(t, 1)
	f := &recoveryFaultFS{FS: memfs.New()}
	s := createStore(t, f, public)
	defer s.Close()
	p := publishDocument(t, s, revs[0])
	defer p.Close()
	want := storage.State{BootEpoch: 8, Target: revs[0].id, PolicyPending: true}
	f.failAfterSync = true
	if err := s.Save(want); !errors.Is(err, errRecoveryIO) {
		t.Fatal("expected a post-sync error", err)
	}
	if s.State() == want {
		t.Fatal("failed Save was reported as confirmed")
	}
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if s.State() != want {
		t.Fatal("recovery ignored the durable new target", s.State())
	}
	want.PolicyPending = false
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverCanBeRetriedAfterReadFailure(t *testing.T) {
	rawFS := memfs.New()
	f := &recoveryFaultFS{FS: rawFS}
	s := createStore(t, f, roster.Key{})
	rawFS.FailNextWrite(5, nil)
	if err := s.SaveBootEpoch(8); err == nil {
		t.Fatal("expected a write failure")
	}
	f.failLoad = true
	if err := s.Recover(); !errors.Is(err, errRecoveryIO) {
		t.Fatal("recovery hid a read error", err)
	}
	if err := s.SaveBootEpoch(8); !errors.Is(err, errRecoveryIO) {
		t.Fatal("failed recovery allowed writes", err)
	}
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveBootEpoch(8); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if rawFS.OpenFiles() != 0 {
		t.Fatal("repeated recovery leaked descriptors", rawFS.OpenFiles())
	}
}

func TestInstalledTargetRequiresItsHistory(t *testing.T) {
	public, revs := revisions(t, 1)
	f := memfs.New()
	s := createStore(t, f, public)
	p := publishDocument(t, s, revs[0])
	if err := s.Save(storage.State{BootEpoch: 8, Target: revs[0].id}); err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
	_ = s.Close()
	replaceJournal(t, f, nil)
	f.Crash()
	if _, err := storage.Open(f, public, roster.DefaultLimits()); !errors.Is(err, storage.ErrCorrupt) {
		t.Fatal("missing target history was silently ignored", err)
	}
}

type boundedReads struct {
	storage.FS
	max   int
	bytes int64
}

func (f *boundedReads) Open(name string, flags int) (storage.File, error) {
	p, err := f.FS.Open(name, flags)
	if err != nil {
		return nil, err
	}
	return &boundedFile{File: p, owner: f}, nil
}

type boundedFile struct {
	storage.File
	owner *boundedReads
}

func (f *boundedFile) ReadAt(p []byte, offset int64) (int, error) {
	f.owner.max = max(f.owner.max, len(p))
	f.owner.bytes += int64(len(p))
	if len(p) > 32<<10 {
		return 0, errors.New("test: oversized disk read")
	}
	return f.File.ReadAt(p, offset)
}

func TestLargeSnapshotUsesBoundedDiskReads(t *testing.T) {
	n, err := testnet.New([32]byte{90}, 64, false)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	raw, err := n.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 32<<10 {
		t.Fatal("fixture does not cross a disk-read block boundary")
	}
	d, err := roster.ParseDocument(raw, n.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	f := &boundedReads{FS: memfs.New()}
	s := createStore(t, f, n.Service.NetPublic)
	p := publishDocument(t, s, revision{raw, d.HeaderBytes(), d.Revision()})
	if err := s.Save(storage.State{BootEpoch: 8, Target: d.Revision(), PolicyPending: true}); err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
	_ = s.Close()
	s, p, err = storage.OpenWithTarget(f, n.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p == nil || p.Document().Revision() != d.Revision() {
		t.Fatal("open did not return the verified target")
	}
	defer p.Close()
	f.bytes = 0
	var chunk [1200]byte
	for offset := 0; offset < len(raw); offset += len(chunk) {
		part := chunk[:min(len(chunk), len(raw)-offset)]
		if n, err := p.ReadAt(part, int64(offset)); err != nil || n != len(part) || !bytes.Equal(part, raw[offset:offset+len(part)]) {
			t.Fatal("chunked export changed original bytes", offset, n, err)
		}
	}
	if f.bytes > int64(len(raw)) {
		t.Fatal("small chunks reread authenticated blocks", f.bytes, len(raw))
	}
	if f.max != 32<<10 {
		t.Fatal("fixture did not exercise a full disk-read block", f.max)
	}
}

func TestHistoryIndexSurvivesCacheEvictionAndRevisionReordering(t *testing.T) {
	public, revs := revisions(t, 90)
	f := memfs.New()
	s := createStore(t, f, public)
	// History transport can provide valid headers in an order different from
	// their version order. The disk index must use the exact signed revision.
	for i := len(revs) - 1; i >= 0; i-- {
		if err := s.AppendHeader(revs[i].header); err != nil {
			t.Fatal(err)
		}
	}
	_ = s.Close()
	f.Crash()
	s = openStore(t, f, public)
	defer s.Close()
	before := len(journal(t, f))
	for i := len(revs) - 1; i >= 0; i-- {
		raw, err := s.Header(revs[i].id)
		if err != nil || !bytes.Equal(raw, revs[i].header) {
			t.Fatal("cache miss lost a stored revision", i, err)
		}
	}
	if err := s.AppendHeader(revs[len(revs)-1].header); err != nil {
		t.Fatal(err)
	}
	if len(journal(t, f)) != before {
		t.Fatal("a duplicate outside the cache grew history")
	}
}
