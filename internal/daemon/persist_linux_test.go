package daemon

import (
	"errors"
	"io"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

func TestPersistRetriesAfterFailedWrite(t *testing.T) {
	files := memfs.New()
	store, err := storage.Create(files, roster.Key{}, roster.DefaultLimits(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	d := &Daemon{store: store}
	records := node.Records{BootEpoch: 2}
	files.FailNextWrite(12, nil)
	if err := d.persistRecords(records); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("persist with short write: %v", err)
	}
	// There may be no roster work to recover the store before a retry.
	if err := d.persistRecords(records); err != nil {
		t.Fatalf("persist retry: %v", err)
	}
	if got := store.State().BootEpoch; got != records.BootEpoch {
		t.Fatalf("saved epoch %d, want %d", got, records.BootEpoch)
	}
}
