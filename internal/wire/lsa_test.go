package wire

import (
	"bytes"
	"testing"
)

func TestLSAEncoding(t *testing.T) {
	vectors := readVectors(t, "lsa")
	var full []LSANeighbor
	for id := range 255 {
		if id != 0 && id != 7 {
			full = append(full, LSANeighbor{NodeID: uint8(id), CostMS: uint16(id)})
		}
	}
	if len(vectors["full"]) != 881 || MaxLSASize != 881 || len(full) != MaxLSANeighbors {
		t.Fatal("maximum LSA size differs from the format")
	}
	for name, neighbors := range map[string][]LSANeighbor{
		"isolated":  nil,
		"neighbors": {{1, 1}, {9, 65534}, {254, 65535}},
		"full":      full,
	} {
		t.Run(name, func(t *testing.T) {
			src := vectors[name]
			want := LSA{
				Origin: 7, RosterVersion: 0x0102030405060708, RosterHash: [32]byte(sequence(32, 0)),
				BootEpoch: 3, Sequence: 4, Neighbors: neighbors,
				Signature: [LSASignatureSize]byte(src[len(src)-LSASignatureSize:]),
			}
			checkVector(t, src, want, DecodeLSA, EncodeLSA)
		})
	}
}

func TestLSAFrameEncoding(t *testing.T) {
	full := readVectors(t, "lsa")["full"]
	for _, f := range []Frame{
		{Header: Header{Type: TypeLSA, TTL: 1, Src: 3, Dst: 4}, Body: full},
		{Header: Header{Type: TypeLSASync, TTL: 1, Src: 3, Dst: 4}},
	} {
		raw := append([]byte{byte(f.Type), 1, 3, 4, 0, 0, 0, 0}, f.Body...)
		got, err := DecodeFrame(raw)
		if err != nil || got.Header != f.Header || !bytes.Equal(got.Body, f.Body) {
			t.Fatalf("decode %d: %v", f.Type, err)
		}
		dst := make([]byte, len(raw))
		if n, err := EncodeFrame(dst, f); err != nil || n != len(raw) || !bytes.Equal(dst, raw) {
			t.Fatalf("encode %d: %d, %v", f.Type, n, err)
		}
		raw[4] = 1
		if _, err := DecodeFrame(raw); err != ErrValue {
			t.Fatalf("type %d accepted a flow: %v", f.Type, err)
		}
	}
}

func TestLSABounds(t *testing.T) {
	vectors := readVectors(t, "lsa")
	full := vectors["full"]
	for _, size := range []int{0, 1, 121, 123, 880} {
		if _, err := DecodeLSA(full[:size]); err != ErrSize {
			t.Errorf("truncation to %d bytes: %v", size, err)
		}
	}
	if _, err := DecodeLSA(append(bytes.Clone(full), 0)); err != ErrSize {
		t.Fatalf("oversized LSA: %v", err)
	}
	for name, change := range map[string]func([]byte){
		"bad count":     func(b []byte) { b[57] = 254 },
		"origin zero":   func(b []byte) { b[0] = 0 },
		"origin 255":    func(b []byte) { b[0] = 255 },
		"bootstrap":     func(b []byte) { clear(b[1:41]) },
		"no version":    func(b []byte) { clear(b[1:9]) },
		"no hash":       func(b []byte) { clear(b[9:41]) },
		"no epoch":      func(b []byte) { clear(b[41:49]) },
		"neighbor zero": func(b []byte) { b[58] = 0 },
		"neighbor 255":  func(b []byte) { b[64] = 255 },
		"self":          func(b []byte) { b[58] = b[0] },
		"zero cost":     func(b []byte) { clear(b[59:61]) },
		"duplicate":     func(b []byte) { b[61] = b[58] },
		"unsorted":      func(b []byte) { b[58], b[61] = b[61], b[58] },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(vectors["neighbors"])
			change(bad)
			if _, err := DecodeLSA(bad); err == nil {
				t.Fatal("accepted invalid LSA")
			}
		})
	}

	valid, err := DecodeLSA(full)
	if err != nil {
		t.Fatal(err)
	}
	for _, neighbors := range [][]LSANeighbor{
		make([]LSANeighbor, MaxLSANeighbors+1), {{2, 1}, {1, 1}}, {{7, 1}}, {{1, 0}},
	} {
		valid.Neighbors = neighbors
		before := bytes.Repeat([]byte{0xb7}, MaxLSASize)
		dst := bytes.Clone(before)
		if n, err := EncodeLSA(dst, valid); err == nil || n != 0 || !bytes.Equal(dst, before) {
			t.Fatalf("invalid encode returned n=%d, err=%v, changed=%t", n, err, !bytes.Equal(dst, before))
		}
	}
}

func TestLSADecodeOwnsNeighbors(t *testing.T) {
	raw := readVectors(t, "lsa")["neighbors"]
	decoded, err := DecodeLSA(raw)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	if decoded.Neighbors[1] != (LSANeighbor{9, 65534}) {
		t.Fatal("decoding borrowed the packet storage")
	}
}
