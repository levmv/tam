package storage_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"

	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

func TestFilesystemSameNameAndEmptyWrite(t *testing.T) {
	for _, backend := range []string{"memory", "linux"} {
		t.Run(backend, func(t *testing.T) {
			var f storage.FS = memfs.New()
			if backend == "linux" {
				root, err := storage.OpenOS(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer root.Close()
				f = root
			}
			p, err := f.Open("data", os.O_RDWR|os.O_CREATE|os.O_EXCL)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			if _, err := p.WriteAt([]byte("abc"), 0); err != nil {
				t.Fatal(err)
			}
			if _, err := p.WriteAt(nil, 100); err != nil {
				t.Fatal(err)
			}
			if n, err := p.Size(); err != nil || n != 3 {
				t.Errorf("empty write changed size: %d %v", n, err)
			}
			if err := f.Rename("data", "data"); err != nil {
				t.Fatal(err)
			}
			p2, err := f.Open("data", os.O_RDONLY)
			if err != nil {
				t.Fatal("same-name rename removed the file", err)
			}
			defer p2.Close()
			if !bytes.Equal(contents(t, p2, 3), []byte("abc")) {
				t.Fatal("same-name rename changed content")
			}
		})
	}
}

func TestMemoryDiskSpaceIncludesUnlinkedOpenFiles(t *testing.T) {
	f := memfs.New()
	f.LimitBytes = 8
	old, err := f.Open("old", os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if _, err := old.WriteAt([]byte("12345678"), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Remove("old"); err != nil {
		t.Fatal(err)
	}
	next, err := f.Open("next", os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if _, err := next.WriteAt([]byte("x"), 0); !errors.Is(err, memfs.ErrNoSpace) {
		t.Fatal("unlink freed the space of a pinned inode", err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := next.WriteAt([]byte("12345678"), 0); err != nil {
		t.Fatal("last close did not free disk space", err)
	}
}

func TestOSRejectsFIFOWithoutWaiting(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(dir+"/fifo", 0600); err != nil {
		t.Fatal(err)
	}
	f, err := storage.OpenOS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	result := make(chan error, 1)
	go func() {
		p, err := f.Open("fifo", os.O_RDONLY)
		if p != nil {
			_ = p.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, fs.ErrInvalid) {
			t.Fatal("nonregular state file was not rejected", err)
		}
	case <-time.After(time.Second):
		select {
		case err := <-result:
			if !errors.Is(err, fs.ErrInvalid) {
				t.Fatal("nonregular state file was not rejected", err)
			}
			return
		default:
		}
		// Unblock a faulty blocking open before releasing the directory root.
		writer, err := os.OpenFile(dir+"/fifo", os.O_RDWR|syscall.O_NONBLOCK, 0)
		if err == nil {
			defer writer.Close()
		}
		<-result
		t.Fatal("opening an invalid state file waited for a FIFO writer")
	}
}
