package wire

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestHeaderConstructionAndAAD(t *testing.T) {
	links, frames := readVectors(t, "link"), readVectors(t, "frame")
	var header [16]byte
	if err := EncodeLinkDataHeader(header[:], testIndex, testCounter); err != nil || !bytes.Equal(header[:], links["data"][:16]) {
		t.Fatalf("link header/AAD: %x, %v", header, err)
	}
	if err := EncodeProtectedHeader(header[:12], testIndex, testCounter); err != nil || !bytes.Equal(header[:12], frames["data"][8:20]) {
		t.Fatalf("protected header: %x, %v", header[:12], err)
	}
	src := bytes.Clone(frames["data"])
	var aad, changed [FrameAADSize]byte
	CopyFrameAAD(&aad, src)
	want := []byte{1, 1, 2, 0, 0, 0, 0, 4, 3, 2, 1, 8, 7, 6, 5, 4, 3, 2, 1}
	if !bytes.Equal(aad[:], want) {
		t.Fatalf("AAD bytes: %x", aad)
	}
	for _, ttl := range []byte{1, 2, 7, MaxTTL} {
		src[1] = ttl
		CopyFrameAAD(&changed, src)
		if aad != changed {
			t.Fatalf("TTL %d changed AAD", ttl)
		}
	}
	// Every byte except TTL contributes to the AAD.
	for at := range FrameHeaderSize + ProtectedHeaderSize {
		if at == 1 {
			continue
		}
		p := bytes.Clone(frames["data"])
		p[at] ^= 0x10
		CopyFrameAAD(&changed, p)
		if changed == aad {
			t.Fatalf("byte %d is missing from AAD", at)
		}
	}
}

func TestBorrowedSlices(t *testing.T) {
	links, frames, payloads := readVectors(t, "link"), readVectors(t, "frame"), readVectors(t, "payload")
	link, _ := DecodeLink(links["data"])
	frame, _ := DecodeFrame(frames["data"])
	protected, _ := DecodeProtected(frame.Body, frame.Type)
	handshake, _ := DecodeHandshake(frames["e2e_init"][8:], false)
	probe, _ := DecodeProbe(frames["probe_mtu"][8:], false)
	control, _ := DecodeControl(payloads["echo_request_short"])
	for _, tc := range []struct {
		name   string
		src    []byte
		offset int
		view   []byte
	}{
		{"link", links["data"], 16, link.Payload},
		{"frame", frames["data"], 8, frame.Body},
		{"protected", frames["data"], 20, protected.Ciphertext},
		{"handshake", frames["e2e_init"], 12, handshake.Noise},
		{"probe", frames["probe_mtu"], 102, probe.Padding},
		{"control", payloads["echo_request_short"], 20, control.Padding},
	} {
		if len(tc.view) == 0 || &tc.view[0] != &tc.src[tc.offset] {
			t.Errorf("%s copied its variable-length field", tc.name)
		}
	}
}

func TestObservedAddressValidation(t *testing.T) {
	for _, address := range []string{
		"0.0.0.0:1", "224.0.0.1:1", "255.255.255.255:1", "198.51.100.7:0",
		"[::]:1", "[ff02::1]:1", "[::ffff:198.51.100.7]:1", "[fe80::1%eth0]:1",
	} {
		p := Probe{ID: 1, Observed: netip.MustParseAddrPort(address)}
		var dst [ProbeHeaderSize]byte
		if _, err := EncodeProbe(dst[:], p, true); err != ErrValue {
			t.Errorf("accepted observed address %s: %v", address, err)
		}
	}
	for _, address := range []string{"0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1", "::ffff:198.51.100.7"} {
		var src [ProbeHeaderSize]byte
		src[0] = 1
		binary.LittleEndian.PutUint16(src[74:76], 1234)
		a := netip.MustParseAddr(address)
		if a.Is4() {
			src[73] = 4
			v4 := a.As4()
			copy(src[76:80], v4[:])
		} else {
			src[73] = 6
			v6 := a.As16()
			copy(src[76:92], v6[:])
		}
		if _, err := DecodeProbe(src[:], true); err != ErrValue {
			t.Errorf("decoded invalid address %s: %v", address, err)
		}
	}
}

func TestEncoderErrorsPreserveOutput(t *testing.T) {
	max := ^uint64(0)
	for _, tc := range []struct {
		name   string
		encode func([]byte) error
	}{
		{"link/type", func(p []byte) error { _, err := EncodeLink(p, LinkMessage{}); return err }},
		{"link/init/size", func(p []byte) error { _, err := EncodeLink(p, LinkMessage{Kind: KindInit}); return err }},
		{"link/init/index", func(p []byte) error {
			_, err := EncodeLink(p, LinkMessage{Kind: KindInit, Payload: make([]byte, NoiseInitSize)})
			return err
		}},
		{"link/resp/size", func(p []byte) error { _, err := EncodeLink(p, LinkMessage{Kind: KindResp}); return err }},
		{"link/resp/index", func(p []byte) error {
			_, err := EncodeLink(p, LinkMessage{Kind: KindResp, Payload: make([]byte, NoiseRespSize)})
			return err
		}},
		{"link/data/size", func(p []byte) error { _, err := EncodeLink(p, LinkMessage{Kind: KindData}); return err }},
		{"link/data/index", func(p []byte) error {
			_, err := EncodeLink(p, LinkMessage{Kind: KindData, Payload: make([]byte, 24)})
			return err
		}},
		{"link/header/short", func(p []byte) error { return EncodeLinkDataHeader(p[:15], 1, 0) }},
		{"link/header/index", func(p []byte) error { return EncodeLinkDataHeader(p, 0, 0) }},
		{"link/header/counter", func(p []byte) error { return EncodeLinkDataHeader(p, 1, max) }},
		{"frame/header/short", func(p []byte) error { return EncodeHeader(p[:7], Header{Type: TypeData, TTL: 8, Src: 1, Dst: 2}) }},
		{"frame/header/type", func(p []byte) error { return EncodeHeader(p, Header{}) }},
		{"frame/type", func(p []byte) error { _, err := EncodeFrame(p, Frame{}); return err }},
		{"frame/body", func(p []byte) error {
			_, err := EncodeFrame(p, Frame{Header: Header{Type: TypeData, TTL: 8, Src: 1, Dst: 2}})
			return err
		}},
		{"protected/type", func(p []byte) error { _, err := EncodeProtected(p, Protected{}, 0); return err }},
		{"protected/index", func(p []byte) error {
			_, err := EncodeProtected(p, Protected{Ciphertext: make([]byte, 17)}, TypeData)
			return err
		}},
		{"protected/header/short", func(p []byte) error { return EncodeProtectedHeader(p[:11], 1, 0) }},
		{"init", func(p []byte) error { _, err := EncodeInitPayload(p, InitPayload{}); return err }},
		{"resp", func(p []byte) error { _, err := EncodeRespPayload(p, RespPayload{}); return err }},
		{"handshake", func(p []byte) error {
			_, err := EncodeHandshake(p, Handshake{Noise: make([]byte, NoiseInitSize)}, false)
			return err
		}},
		{"confirm", func(p []byte) error { _, err := EncodeConfirm(p, 2); return err }},
		{"probe", func(p []byte) error { _, err := EncodeProbe(p, Probe{}, false); return err }},
		{"control/op", func(p []byte) error { _, err := EncodeControl(p, Control{Op: 3}); return err }},
		{"control/keepalive/size", func(p []byte) error { _, err := EncodeControl(p, Control{Padding: []byte{1}}); return err }},
		{"control/request/size", func(p []byte) error { _, err := EncodeControl(p, Control{Op: ControlEchoRequest}); return err }},
		{"control/reply/size", func(p []byte) error {
			_, err := EncodeControl(p, Control{Op: ControlEchoReply, Padding: []byte{1}})
			return err
		}},
		{"control/reply/revision", func(p []byte) error { _, err := EncodeControl(p, Control{Op: ControlEchoReply}); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := bytes.Repeat([]byte{0xb7}, MaxLinkMessage)
			if err := tc.encode(dst); err == nil {
				t.Fatal("invalid value accepted")
			}
			if !bytes.Equal(dst, bytes.Repeat([]byte{0xb7}, MaxLinkMessage)) {
				t.Fatal("failed encoder modified its destination")
			}
		})
	}
}
