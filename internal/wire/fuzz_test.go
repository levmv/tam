package wire

import (
	"bytes"
	"testing"
)

func fuzzCodec[T any](f *testing.F, seeds [][]byte, maxSize int, prefix bool, decode func([]byte) (T, error), encode func([]byte, T) (int, error)) {
	f.Helper()
	f.Add([]byte{})
	f.Add([]byte{0})
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		value, err := decode(src)
		if err != nil {
			return
		}
		dst := make([]byte, maxSize)
		n, err := encode(dst, value)
		if err != nil {
			t.Fatal(err)
		}
		want := src
		if prefix {
			want = src[:n]
		}
		if !bytes.Equal(want, dst[:n]) {
			t.Fatalf("noncanonical round trip: got %x, want %x", dst[:n], want)
		}
	})
}

func FuzzLink(f *testing.F) {
	v := readVectors(f, "link")
	fuzzCodec(f, [][]byte{v["init"], v["resp"], v["data"]}, MaxLinkMessage, false, DecodeLink, EncodeLink)
}

func FuzzLSA(f *testing.F) {
	v := readVectors(f, "lsa")
	fuzzCodec(f, [][]byte{v["isolated"], v["neighbors"], v["full"]}, MaxLSASize, false, DecodeLSA, EncodeLSA)
}

func FuzzHeader(f *testing.F) {
	v := readVectors(f, "frame")
	fuzzCodec(f, [][]byte{v["data"], v["e2e_init"], v["probe"]}, FrameHeaderSize, true, DecodeHeader,
		func(dst []byte, h Header) (int, error) {
			if err := EncodeHeader(dst, h); err != nil {
				return 0, err
			}
			return FrameHeaderSize, nil
		})
}

func FuzzFrame(f *testing.F) {
	v := readVectors(f, "frame")
	var seeds [][]byte
	for _, name := range []string{"data", "ctrl", "e2e_init", "e2e_resp", "probe", "probe_reply", "probe_mtu", "path_challenge", "path_response", "e2e_confirm"} {
		opaque := bytes.Clone(v[name])
		clear(opaque[FrameHeaderSize:])
		seeds = append(seeds, v[name], opaque)
	}
	fuzzCodec(f, seeds, MaxFrame, false, DecodeFrame, EncodeFrame)
}

func FuzzProtected(f *testing.F) {
	v := readVectors(f, "frame")
	f.Add(v["data"][8:], byte(TypeData))
	f.Add(v["ctrl"][8:], byte(TypeControl))
	f.Add(v["e2e_confirm"][8:], byte(TypeE2EConfirm))
	f.Add([]byte{}, byte(0))
	f.Fuzz(func(t *testing.T, src []byte, typ byte) {
		p, err := DecodeProtected(src, Type(typ))
		if err != nil {
			return
		}
		var dst [MaxFrame]byte
		n, err := EncodeProtected(dst[:], p, Type(typ))
		if err != nil || !bytes.Equal(src, dst[:n]) {
			t.Fatalf("protected round trip: %v", err)
		}
	})
}

func FuzzInitPayload(f *testing.F) {
	v := readVectors(f, "payload")
	fuzzCodec(f, [][]byte{v["init"]}, InitPayloadSize, false, DecodeInitPayload, EncodeInitPayload)
}

func FuzzRespPayload(f *testing.F) {
	v := readVectors(f, "payload")
	fuzzCodec(f, [][]byte{v["resp"]}, RespPayloadSize, false, DecodeRespPayload, EncodeRespPayload)
}

func FuzzHandshake(f *testing.F) {
	v := readVectors(f, "frame")
	f.Add(v["e2e_init"][8:], false)
	f.Add(v["e2e_resp"][8:], true)
	f.Add([]byte{}, false)
	f.Fuzz(func(t *testing.T, src []byte, response bool) {
		h, err := DecodeHandshake(src, response)
		if err != nil {
			return
		}
		var dst [120]byte
		n, err := EncodeHandshake(dst[:], h, response)
		if err != nil || !bytes.Equal(src, dst[:n]) {
			t.Fatalf("handshake round trip: %v", err)
		}
	})
}

func FuzzConfirm(f *testing.F) {
	v := readVectors(f, "payload")
	fuzzCodec(f, [][]byte{v["confirm_request"], v["confirm_reply"]}, 4, false, DecodeConfirm, EncodeConfirm)
}

func FuzzProbe(f *testing.F) {
	v := readVectors(f, "frame")
	f.Add(v["probe"][8:], false)
	f.Add(v["probe_reply"][8:], true)
	f.Add(v["probe_mtu"][8:], false)
	f.Add(v["probe_mtu"][8:], true)
	f.Add([]byte{}, false)
	f.Fuzz(func(t *testing.T, src []byte, response bool) {
		p, err := DecodeProbe(src, response)
		if err != nil {
			return
		}
		var dst [MaxFrame]byte
		n, err := EncodeProbe(dst[:], p, response)
		if err != nil || !bytes.Equal(src, dst[:n]) {
			t.Fatalf("probe round trip: %v", err)
		}
	})
}

func FuzzPath(f *testing.F) {
	v := readVectors(f, "frame")
	fuzzCodec(f, [][]byte{v["path_challenge"][8:]}, 16, false, DecodePath, EncodePath)
}

func FuzzControl(f *testing.F) {
	v := readVectors(f, "payload")
	fuzzCodec(f, [][]byte{v["keepalive"], v["echo_request_short"], v["echo_reply_short"], v["echo_request_full"], v["echo_reply_full"],
		v["route_request"], v["route_reply"]}, MaxPacket, false, DecodeControl, EncodeControl)
}

func FuzzFrameAAD(f *testing.F) {
	v := readVectors(f, "frame")
	f.Add(v["data"])
	f.Add(v["ctrl"])
	f.Add(v["e2e_confirm"])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, src []byte) {
		frame, err := DecodeFrame(src)
		if err != nil {
			return
		}
		if _, err := DecodeProtected(frame.Body, frame.Type); err != nil {
			return
		}
		var aad [FrameAADSize]byte
		CopyFrameAAD(&aad, src)
		if aad[0] != src[0] || !bytes.Equal(aad[1:], src[2:20]) {
			t.Fatal("AAD mismatch")
		}
	})
}
