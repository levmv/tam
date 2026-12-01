package noise

import (
	"testing"

	flynn "github.com/flynn/noise"
)

// This baseline measures the dependency's primitive without a replay window.
// Deterministic keys belong only to this benchmark.
func BenchmarkFlynnCipher(b *testing.B) {
	c := flynn.CipherAESGCM.Cipher([32]byte{1})
	plain := make([]byte, 1280)
	out := make([]byte, 0, 1296)
	ciphertext := c.Encrypt(nil, 0, nil, plain)
	b.Run("Seal", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			out = c.Encrypt(out[:0], 0, nil, plain)
		}
	})
	b.Run("Open", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var err error
			out, err = c.Decrypt(out[:0], 0, nil, ciphertext)
			if err != nil {
				b.Fatal(err)
			}
		}
	})
}
