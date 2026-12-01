package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestReferenceNAgainstPublishedVector(t *testing.T) {
	// flynn/noise v1.1.0 vectors.txt: first unmodified Noise N transcript.
	got := referenceN(sequence(1, 32), sequence(32, 32), nil, nil)
	want := "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662546ba6ae849a52fad21a8cef186539f029"
	if hex.EncodeToString(got) != want {
		t.Fatal("reference N differs from the published transcript")
	}
}

func TestReferenceHKDFAgainstRFC5869(t *testing.T) {
	// RFC 5869 test case 1; the derivations use its first SHA-256 block.
	first, second := hkdf(sha256.New, bytes.Repeat([]byte{0x0b}, 22), sequence(0, 13), sequence(0xf0, 10))
	got := append(first, second...)[:42]
	if hex.EncodeToString(got) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		t.Fatal("reference HKDF differs from RFC 5869")
	}
}
