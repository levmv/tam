package wire

import (
	"bytes"
	"fmt"
	"testing"
)

func TestFrameSizeBounds(t *testing.T) {
	vectors := readVectors(t, "frame")
	for _, tc := range []struct {
		name     string
		min, max int
		mtu      bool
	}{
		{"data", 37, 1316, false},
		{"ctrl", 40, 1316, false},
		{"e2e_init", 128, 128, false},
		{"e2e_resp", 84, 84, false},
		{"e2e_confirm", 40, 40, false},
		{"probe", 102, 230, true},
		{"probe_reply", 102, 230, true},
		{"path_challenge", 24, 24, false},
		{"path_response", 24, 24, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var src [MaxFrame + 1]byte
			copy(src[:8], vectors[tc.name][:8])
			h := Header{Type: Type(src[0]), TTL: 8, Src: 1, Dst: 2}
			untouched := bytes.Repeat([]byte{0xb7}, len(src))
			dst := make([]byte, len(src))
			for size := 0; size <= len(src); size++ {
				valid := size >= tc.min && size <= tc.max || tc.mtu && size == 1316
				_, err := DecodeFrame(src[:size])
				if valid && err != nil || !valid && err != ErrSize {
					t.Fatalf("decode length %d: got %v, valid=%v", size, err, valid)
				}
				copy(dst, untouched)
				body := src[FrameHeaderSize:max(FrameHeaderSize, size)]
				n, err := EncodeFrame(dst, Frame{Header: h, Body: body})
				if valid {
					if err != nil || n != size || !bytes.Equal(dst[:n], src[:size]) {
						t.Fatalf("encode length %d: n=%d err=%v", size, n, err)
					}
				} else if err != ErrSize || n != 0 {
					t.Fatalf("encode length %d: n=%d err=%v, want ErrSize", size, n, err)
				}
				if !bytes.Equal(dst[n:], untouched[n:]) {
					t.Fatalf("encode length %d changed bytes outside its output", size)
				}
			}
		})
	}
}

func TestFrameDefersBodyValidation(t *testing.T) {
	vectors := readVectors(t, "frame")
	protected := func(typ Type) func([]byte) error {
		return decodeError(func(p []byte) (Protected, error) { return DecodeProtected(p, typ) })
	}
	handshake := func(response bool) func([]byte) error {
		return decodeError(func(p []byte) (Handshake, error) { return DecodeHandshake(p, response) })
	}
	probe := func(response bool) func([]byte) error {
		return decodeError(func(p []byte) (Probe, error) { return DecodeProbe(p, response) })
	}
	for _, tc := range []struct {
		name   string
		at     int
		value  []byte
		decode func([]byte) error
		want   error
	}{
		{"data", 8, make([]byte, 4), protected(TypeData), ErrValue},
		{"ctrl", 12, bytes.Repeat([]byte{0xff}, 8), protected(TypeControl), ErrValue},
		{"e2e_confirm", 8, make([]byte, 4), protected(TypeE2EConfirm), ErrValue},
		{"e2e_init", 8, make([]byte, 4), handshake(false), ErrValue},
		{"e2e_resp", 12, make([]byte, 4), handshake(true), ErrValue},
		{"probe", 8, make([]byte, 8), probe(false), ErrValue},
		{"probe_reply", 81, []byte{5}, probe(true), ErrValue},
		{"probe", 84, []byte{1}, probe(false), ErrReserved},
		{"probe", 80, []byte{1}, probe(false), ErrSize},
		{"probe", 100, []byte{1}, probe(false), ErrSize},
		{"probe_mtu", 80, []byte{0}, probe(false), ErrSize},
	} {
		t.Run(fmt.Sprintf("%s/%d/%v", tc.name, tc.at, tc.want), func(t *testing.T) {
			src := bytes.Clone(vectors[tc.name])
			copy(src[tc.at:], tc.value)
			before := bytes.Clone(src)
			frame, err := DecodeFrame(src)
			if err != nil {
				t.Fatalf("frame codec inspected body fields: %v", err)
			}
			if err := tc.decode(frame.Body); err != tc.want {
				t.Fatalf("body decoder returned %v, want %v", err, tc.want)
			}
			if !bytes.Equal(src, before) {
				t.Fatal("decoding changed the input")
			}
			dst := make([]byte, len(src))
			if n, err := EncodeFrame(dst, frame); err != nil || n != len(src) || !bytes.Equal(dst, src) {
				t.Fatalf("frame codec did not preserve opaque body bytes: n=%d err=%v", n, err)
			}
			if n, err := EncodeFrame(src, frame); err != nil || n != len(src) || !bytes.Equal(src, before) {
				t.Fatalf("in-place framing changed opaque body bytes: n=%d err=%v", n, err)
			}
		})
	}
}
