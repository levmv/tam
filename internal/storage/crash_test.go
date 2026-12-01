package storage_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"testing"

	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

var errCrash = errors.New("test: power loss")

func TestInitializationAtEveryCrashStep(t *testing.T) {
	steps := 0
	for cut := 0; cut <= steps; cut++ {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			f := &cutFS{FS: memfs.New(), armed: true, after: cut}
			_, err := storage.Create(f, roster.Key{}, roster.DefaultLimits(), 7)
			if cut == 0 {
				if err != nil {
					t.Fatal(err)
				}
				steps = f.steps
			} else if !errors.Is(err, errCrash) {
				t.Fatal("initialization did not cut power", cut, err)
			}
			f.armed = false
			f.Crash()
			s, err := storage.Open(f, roster.Key{}, roster.DefaultLimits())
			if errors.Is(err, storage.ErrUninitialized) && cut != 0 {
				return
			}
			if err != nil {
				t.Fatal("initialization left corrupt or mixed state", err)
			}
			defer s.Close()
			if s.State().BootEpoch != 7 {
				t.Fatal("initialization reset the requested epoch")
			}
		})
	}
}

// cutFS simulates a crash between a filesystem operation taking effect and its
// caller receiving the successful result.
type cutFS struct {
	*memfs.FS
	armed bool
	after int
	steps int
}

func (f *cutFS) step(err error) error {
	if err != nil || !f.armed {
		return err
	}
	f.steps++
	if f.steps == f.after {
		f.FS.Crash()
		return errCrash
	}
	return nil
}

func (f *cutFS) Open(name string, flags int) (storage.File, error) {
	p, err := f.FS.Open(name, flags)
	if flags&os.O_CREATE != 0 {
		err = f.step(err)
	}
	if err != nil {
		return nil, err
	}
	return &cutFile{File: p, owner: f}, nil
}

func (f *cutFS) Rename(old, next string) error { return f.step(f.FS.Rename(old, next)) }
func (f *cutFS) Remove(name string) error      { return f.step(f.FS.Remove(name)) }
func (f *cutFS) SyncDir() error                { return f.step(f.FS.SyncDir()) }

type cutFile struct {
	storage.File
	owner *cutFS
}

func (f *cutFile) WriteAt(p []byte, offset int64) (int, error) {
	n, err := f.File.WriteAt(p, offset)
	return n, f.owner.step(err)
}

func (f *cutFile) Truncate(n int64) error { return f.owner.step(f.File.Truncate(n)) }
func (f *cutFile) Sync() error            { return f.owner.step(f.File.Sync()) }

func TestAtomicTargetAndPendingAtEveryCrashStep(t *testing.T) {
	public, revs := revisions(t, 2)
	old := storage.State{BootEpoch: 7, Target: revs[0].id}
	next := storage.State{BootEpoch: 8, Target: revs[1].id, PolicyPending: true}
	steps := 0
	for cut := 0; cut <= steps; cut++ {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			f := &cutFS{FS: memfs.New()}
			s := createStore(t, f, public)
			p := publishDocument(t, s, revs[0])
			if err := s.Save(old); err != nil {
				t.Fatal(err)
			}
			_ = p.Close()
			// The candidate stays pinned until the simulated process exits.
			publishDocument(t, s, revs[1])
			f.armed, f.after = true, cut
			err := s.Save(next)
			if cut == 0 {
				if err != nil {
					t.Fatal(err)
				}
				steps = f.steps
			} else if !errors.Is(err, errCrash) {
				t.Fatalf("step %d did not cut power: %v", cut, err)
			}
			f.armed = false
			f.Crash()
			recovered := openStore(t, f, public)
			defer recovered.Close()
			got := recovered.State()
			if got != old && got != next {
				t.Fatalf("mixed atomic state: %+v", got)
			}
			if cut == 0 && got != next {
				t.Fatal("acknowledged state did not survive")
			}
			snapshot, err := recovered.OpenSnapshot(got.Target)
			if err != nil {
				t.Fatal("target survived without its document", err)
			}
			_ = snapshot.Close()
			if err := recovered.SaveBootEpoch(got.BootEpoch + 1); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDocumentPublishAtEveryCrashStep(t *testing.T) {
	public, revs := revisions(t, 1)
	r := revs[0]
	steps := 0
	for cut := 0; cut <= steps; cut++ {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			f := &cutFS{FS: memfs.New()}
			s := createStore(t, f, public)
			a, err := s.BeginDocument(int64(len(r.raw)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.WriteAt(r.raw, 0); err != nil {
				t.Fatal(err)
			}
			f.armed, f.after = true, cut
			_, err = a.Commit()
			if cut == 0 {
				if err != nil {
					t.Fatal(err)
				}
				steps = f.steps
			} else if !errors.Is(err, errCrash) {
				t.Fatalf("publish step %d: %v", cut, err)
			}
			f.armed = false
			f.Crash()
			recovered := openStore(t, f, public)
			defer recovered.Close()
			if recovered.State().Target != (roster.Revision{}) {
				t.Fatal("publication installed a target")
			}
			names, _ := f.Names()
			if len(names) != 2 {
				t.Fatal("recovery retained an interrupted/unpublished object", names)
			}
			p := publishDocument(t, recovered, r)
			if err := recovered.Save(storage.State{BootEpoch: 8, Target: r.id, PolicyPending: true}); err != nil {
				t.Fatal(err)
			}
			_ = p.Close()
		})
	}
}

func journal(t testing.TB, f storage.FS) []byte {
	t.Helper()
	p, err := f.Open("history", os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	n, err := p.Size()
	if err != nil {
		t.Fatal(err)
	}
	return contents(t, p, int(n))
}

func replaceJournal(t testing.TB, f storage.FS, raw []byte) {
	t.Helper()
	p, err := f.Open("history", os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if _, err := p.WriteAt(raw, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Sync(); err != nil {
		t.Fatal(err)
	}
}

func TestEveryIncompleteHistoryTailIsRepairedBeforeAppend(t *testing.T) {
	public, revs := revisions(t, 3)
	f := memfs.New()
	s := createStore(t, f, public)
	if err := s.AppendHeader(revs[0].header); err != nil {
		t.Fatal(err)
	}
	first := journal(t, f)
	if err := s.AppendHeader(revs[1].header); err != nil {
		t.Fatal(err)
	}
	complete := journal(t, f)
	_ = s.Close()
	for cut := len(first); cut < len(complete); cut++ {
		t.Run(fmt.Sprint(cut-len(first)), func(t *testing.T) {
			f := memfs.New()
			s := createStore(t, f, public)
			_ = s.Close()
			replaceJournal(t, f, complete[:cut])
			f.Crash()
			s = openStore(t, f, public)
			if got := journal(t, f); !bytes.Equal(got, first) {
				t.Fatal("incomplete tail was not removed")
			}
			for _, r := range revs[1:] {
				if err := s.AppendHeader(r.header); err != nil {
					t.Fatal(err)
				}
			}
			_ = s.Close()
			f.Crash()
			s = openStore(t, f, public)
			defer s.Close()
			for _, r := range revs {
				raw, err := s.Header(r.id)
				if err != nil || !bytes.Equal(raw, r.header) {
					t.Fatalf("append after recovery lost history: %v", err)
				}
			}
		})
	}
}

func TestCorruptHistoryCannotBecomeATornTail(t *testing.T) {
	public, revs := revisions(t, 2)
	f := memfs.New()
	s := createStore(t, f, public)
	for _, r := range revs {
		if err := s.AppendHeader(r.header); err != nil {
			t.Fatal(err)
		}
	}
	raw := journal(t, f)
	_ = s.Close()
	second := 24 + 8 + len(revs[0].header)
	for _, damage := range []string{"first payload", "last payload", "length", "oversized length", "short garbage"} {
		t.Run(damage, func(t *testing.T) {
			bad := bytes.Clone(raw)
			switch damage {
			case "first payload":
				bad[24] ^= 1
			case "last payload":
				bad[len(bad)-1] ^= 1
			case "length":
				bad[second+8] ^= 128
			case "oversized length":
				binary.LittleEndian.PutUint64(bad[second+8:second+16], ^uint64(0))
				binary.LittleEndian.PutUint32(bad[second+20:second+24], crc32.Checksum(bad[second:second+20], crc32.MakeTable(crc32.Castagnoli)))
			case "short garbage":
				bad = append(bad[:second], []byte("junk")...)
			}
			f := memfs.New()
			s := createStore(t, f, public)
			_ = s.Close()
			replaceJournal(t, f, bad)
			f.Crash()
			if s, err := storage.Open(f, public, roster.DefaultLimits()); !errors.Is(err, storage.ErrCorrupt) {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("damage silently rolled back: %v", err)
			}
			if !bytes.Equal(journal(t, f), bad) {
				t.Fatal("corruption was truncated")
			}
		})
	}
}

func TestIncompleteHeaderWithImpossibleLengthIsCorrupt(t *testing.T) {
	public, revs := revisions(t, 1)
	f := memfs.New()
	s := createStore(t, f, public)
	if err := s.AppendHeader(revs[0].header); err != nil {
		t.Fatal(err)
	}
	header := journal(t, f)[:24]
	_ = s.Close()
	for _, length := range []uint64{0, 1, 119, 121, ^uint64(0)} {
		for cut := 16; cut <= 24; cut++ {
			t.Run(fmt.Sprintf("length%d/cut%d", length, cut), func(t *testing.T) {
				bad := bytes.Clone(header[:cut])
				binary.LittleEndian.PutUint64(bad[8:16], length)
				if cut == 24 {
					binary.LittleEndian.PutUint32(bad[20:24], crc32.Checksum(bad[:20], crc32.MakeTable(crc32.Castagnoli)))
				}
				f := memfs.New()
				s := createStore(t, f, public)
				_ = s.Close()
				replaceJournal(t, f, bad)
				if loaded, err := storage.Open(f, public, roster.DefaultLimits()); !errors.Is(err, storage.ErrCorrupt) {
					if loaded != nil {
						_ = loaded.Close()
					}
					t.Fatal("impossible length was discarded as an incomplete write", err)
				}
				if !bytes.Equal(journal(t, f), bad) {
					t.Fatal("corruption was truncated")
				}
			})
		}
	}
}

func TestCachedHistoryReadsRejectDamagedRecords(t *testing.T) {
	public, revs := revisions(t, 1)
	for _, offset := range []int{16, 20, 24} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			f := memfs.New()
			s := createStore(t, f, public)
			defer s.Close()
			if err := s.AppendHeader(revs[0].header); err != nil {
				t.Fatal(err)
			}
			raw := journal(t, f)
			raw[offset] ^= 1
			replaceJournal(t, f, raw)
			if _, err := s.Header(revs[0].id); !errors.Is(err, storage.ErrCorrupt) {
				t.Fatal("cached position bypassed record integrity", err)
			}
		})
	}
}

func TestRecoverySyncsTailTruncationBeforeAnyAppend(t *testing.T) {
	public, revs := revisions(t, 1)
	f := &cutFS{FS: memfs.New()}
	s := createStore(t, f, public)
	if err := s.AppendHeader(revs[0].header); err != nil {
		t.Fatal(err)
	}
	raw := append(journal(t, f), []byte("TAM")...)
	_ = s.Close()
	replaceJournal(t, f, raw)
	f.Crash()
	// Recovery's first mutation truncates, the second syncs that truncation.
	f.armed, f.after, f.steps = true, 2, 0
	if _, err := storage.Open(f, public, roster.DefaultLimits()); !errors.Is(err, errCrash) {
		t.Fatal("recovery did not sync its truncation", err)
	}
	f.armed = false
	f.Crash()
	if got := journal(t, f); len(got) != len(raw)-3 {
		t.Fatal("recovery returned before its truncation was durable")
	}
	s = openStore(t, f, public)
	defer s.Close()
	if got := journal(t, f); len(got) != len(raw)-3 {
		t.Fatal("truncated tail was not durable")
	}
	if _, err := s.Header(roster.Revision{Version: 99, Hash: roster.Key{1}}); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}
