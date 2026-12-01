//go:build tamdebug

package wire

import (
	"bytes"
	"fmt"
	"testing"
)

func TestEncoderBodyOverlap(t *testing.T) {
	frames := readVectors(t, "frame")
	for _, tc := range []struct {
		name   string
		header int
		body   []byte
		encode func([]byte, []byte) (int, error)
	}{
		{"link", LinkHeaderSize, make([]byte, 24), func(dst, body []byte) (int, error) {
			return EncodeLink(dst, LinkMessage{Kind: KindData, ReceiverIndex: 1, Payload: body})
		}},
		{"frame", FrameHeaderSize, frames["data"][8:], func(dst, body []byte) (int, error) {
			return EncodeFrame(dst, Frame{Header: Header{Type: TypeData, TTL: 8, Src: 1, Dst: 2}, Body: body})
		}},
		{"protected", ProtectedHeaderSize, make([]byte, 17), func(dst, body []byte) (int, error) {
			return EncodeProtected(dst, Protected{KeyID: 1, Ciphertext: body}, TypeData)
		}},
		{"handshake", 4, make([]byte, NoiseInitSize), func(dst, body []byte) (int, error) {
			return EncodeHandshake(dst, Handshake{SenderIndex: 1, Noise: body}, false)
		}},
		{"probe", ProbeHeaderSize, make([]byte, 16), func(dst, body []byte) (int, error) {
			return EncodeProbe(dst, Probe{ID: 1, Padding: body}, false)
		}},
		{"control", 20, make([]byte, EchoShortSize-20), func(dst, body []byte) (int, error) {
			return EncodeControl(dst, Control{Op: ControlEchoRequest, Padding: body})
		}},
	} {
		n := tc.header + len(tc.body)
		for _, offset := range []int{1 - len(tc.body), -1, 0, tc.header - 1, tc.header, tc.header + 1, n} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, offset), func(t *testing.T) {
				storage := bytes.Repeat([]byte{0xb7}, 4*n)
				dst := storage[n:]
				body := storage[n+offset : n+offset+len(tc.body)]
				copy(body, tc.body)
				before := bytes.Clone(storage)
				valid := offset == tc.header || offset == n
				panicked := false
				func() {
					defer func() { panicked = recover() != nil }()
					if size, err := tc.encode(dst, body); valid && (err != nil || size != n) {
						t.Fatalf("valid encoding failed: size=%d err=%v", size, err)
					}
				}()
				if panicked == valid {
					t.Fatalf("panic=%v, valid overlap=%v", panicked, valid)
				}
				if !valid && !bytes.Equal(storage, before) {
					t.Fatal("overlap check ran after modifying storage")
				}
				if valid && !bytes.Equal(dst[tc.header:n], tc.body) {
					t.Fatal("body changed during encoding")
				}
			})
		}
	}
}
