package wire

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestRosterVectorAndChunkBoundaries(t *testing.T) {
	// Independently laid out request: two header chunks, offset 1024.
	raw, err := hex.DecodeString("020202000300000000000000" + "0100000000000000000000000000000000000000000000000000000000000000" + "0000000000040000")
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodeRoster(raw)
	if err != nil || r.Kind != RosterRequest || r.Object != RosterHeader || r.Count != 2 || r.Version != 3 || r.Hash != ([32]byte{1}) || r.Offset != 1024 || r.Total != 0 {
		t.Fatalf("vector: %+v %v", r, err)
	}
	dst := make([]byte, MaxFrame)
	n, err := EncodeRoster(dst, r)
	if err != nil || !bytes.Equal(dst[:n], raw) {
		t.Fatal("request vector changed", err)
	}
	for _, total := range []uint32{1, 1024, 1025, 16 * 1024, 16*1024 + 1} {
		for offset := uint32(0); offset < total; offset += RosterChunkBytes {
			p := Roster{Kind: RosterPart, Object: RosterDocument, Version: 3, Hash: [32]byte{1}, Total: total, Offset: offset, Data: bytes.Repeat([]byte{7}, min(RosterChunkBytes, int(total-offset)))}
			n, err := EncodeRoster(dst, p)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := DecodeRoster(dst[:n])
			if err != nil || decoded.Total != total || decoded.Offset != offset || !bytes.Equal(decoded.Data, p.Data) {
				t.Fatal("part round trip", err)
			}
			if _, err := DecodeRoster(dst[:n-1]); err == nil {
				t.Fatal("truncated part accepted")
			}
		}
	}
}

func TestRosterRejectsInvalidObjectsAndRanges(t *testing.T) {
	valid := Roster{Kind: RosterPart, Object: RosterDocument, Version: 1, Hash: [32]byte{1}, Total: 1025, Offset: 1024, Data: []byte{7}}
	for _, change := range []func(*Roster){
		func(r *Roster) { r.Kind = 0 },
		func(r *Roster) { r.Object = 0 },
		func(r *Roster) { r.Version = 0 },
		func(r *Roster) { r.Hash = [32]byte{} },
		func(r *Roster) { r.Offset++ },
		func(r *Roster) { r.Total = r.Offset },
		func(r *Roster) { r.Count = 1 },
		func(r *Roster) { r.Data = []byte{7, 8} },
		func(r *Roster) { r.Kind = RosterRequest; r.Data = nil; r.Total = 0; r.Count = RosterWindow + 1 },
		func(r *Roster) {
			r.Kind = RosterAnnounce
			r.Data = nil
			r.Total = 0
			r.Offset = 0
			r.Object = RosterHeader
		},
	} {
		r := valid
		change(&r)
		if _, err := EncodeRoster(make([]byte, MaxFrame), r); err == nil {
			t.Fatalf("invalid roster accepted: %+v", r)
		}
	}
}

func FuzzRoster(f *testing.F) {
	var seeds [][]byte
	for _, r := range []Roster{
		{Kind: RosterAnnounce, Object: RosterDocument, Version: 1, Hash: [32]byte{1}},
		{Kind: RosterRequest, Object: RosterHeader, Count: RosterWindow, Version: 1, Hash: [32]byte{1}},
		{Kind: RosterPart, Object: RosterDocument, Version: 1, Hash: [32]byte{1}, Total: 1, Data: []byte{7}},
	} {
		seed := make([]byte, RosterPrefixSize+len(r.Data))
		if _, err := EncodeRoster(seed, r); err != nil {
			f.Fatal(err)
		}
		seeds = append(seeds, seed)
	}
	fuzzCodec(f, seeds, RosterPrefixSize+RosterChunkBytes, false, DecodeRoster, EncodeRoster)
}
