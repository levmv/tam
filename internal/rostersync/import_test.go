package rostersync

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"testing"

	"tam/internal/roster"
)

func TestImportRejectsDocumentOutsideBundleHistory(t *testing.T) {
	f, store, _, _ := fixture(t)
	_, first := document(t, f, 1)
	_, second := document(t, f, 2, first.Revision())
	f.Source.Nodes[0].Name = "renamed"
	_, other := document(t, f, 2, first.Revision())
	if other.Revision() == second.Revision() {
		t.Fatal("fixture needs distinct branches")
	}
	raw, third := document(t, f, 3, other.Revision())
	bundle := append([]byte(importMagic), f.Service.NetPublic[:]...)
	bundle = binary.LittleEndian.AppendUint32(bundle, 1)
	bundle = binary.LittleEndian.AppendUint32(bundle, uint32(len(raw)))
	header := second.HeaderBytes()
	bundle = binary.LittleEndian.AppendUint16(bundle, uint16(len(header)))
	bundle = append(bundle, header...)
	bundle = append(bundle, raw...)
	if snapshot, err := StageImport(store, bytes.NewReader(bundle)); !errors.Is(err, roster.ErrHistory) {
		if snapshot != nil {
			_ = snapshot.Close()
		}
		t.Fatalf("got %v, want incompatible history", err)
	}
	if _, err := store.Header(third.Revision()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("rejected document changed history: %v", err)
	}
	if _, err := store.Header(second.Revision()); err != nil {
		t.Fatalf("verified header was lost: %v", err)
	}
}
