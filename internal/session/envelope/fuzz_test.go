package envelope

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"tam/internal/wire"
)

func FuzzDatagramOpen(f *testing.F) {
	codec, err := NewDatagram(Secret{1, 2, 3, 4})
	if err != nil {
		f.Fatal(err)
	}
	var buf [MaxDatagram]byte
	nonce := bytes.Repeat([]byte{0x42}, nonceSize)
	for _, seed := range []struct {
		msg   []byte
		padTo int
	}{
		{[]byte{1, 2, 3, 4}, 0},
		{[]byte{1, 2, 3, 4}, HandshakePadTo},
		{bytes.Repeat([]byte{7}, wire.MaxLinkMessage), 0},
	} {
		rec, err := codec.Seal(buf[:], seed.msg, seed.padTo, bytes.NewReader(nonce))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Clone(rec))
	}
	dataFrame := make([]byte, wire.LinkHeaderSize+wire.FrameHeaderSize+wire.TagSize)
	binary.LittleEndian.PutUint32(dataFrame, uint32(wire.KindData))
	masked, err := codec.MaskData(buf[:], dataFrame, bytes.NewReader(nonce))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(bytes.Clone(masked))
	f.Add([]byte{})
	f.Add(make([]byte, nonceSize+minBody-1))
	f.Add(make([]byte, MaxDatagram+1))

	f.Fuzz(func(t *testing.T, packet []byte) {
		if len(packet) > MaxDatagram+64 {
			return
		}
		before := bytes.Clone(packet)
		var scratch [wire.MaxLinkMessage + sizeField]byte
		plain, err := codec.Open(scratch[:], packet)
		if !bytes.Equal(packet, before) {
			t.Fatal("Datagram.Open modified caller input")
		}
		if len(packet) < nonceSize+minBody || len(packet) > MaxDatagram {
			if !errors.Is(err, ErrSize) {
				t.Fatalf("out-of-range datagram (%d bytes) returned %v, want ErrSize", len(packet), err)
			}
		} else if err == nil {
			if len(plain) < minMessage || len(plain) > wire.MaxLinkMessage {
				t.Fatalf("opened invalid message length %d", len(plain))
			}
			inPlace := bytes.Clone(packet)
			got, err := codec.Open(inPlace[nonceSize:], inPlace)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("in-place Open mismatch: %v", err)
			}
		}

		candidate := bytes.Clone(packet)
		unmasked, ok := codec.UnmaskData(candidate)
		if !ok {
			if !bytes.Equal(candidate, packet) {
				t.Fatal("UnmaskData modified input on marker miss")
			}
			return
		}
		if len(unmasked) < wire.LinkHeaderSize+wire.FrameHeaderSize+wire.TagSize || len(unmasked) > wire.MaxLinkMessage {
			t.Fatalf("unmasked invalid DATA length %d", len(unmasked))
		}
		if wire.Kind(binary.LittleEndian.Uint32(unmasked)) != wire.KindData {
			t.Fatal("unmasked non-DATA kind")
		}
	})
}

func FuzzStreamOpen(f *testing.F) {
	dialer, err := NewStream(Secret{5, 6, 7, 8}, FromDialer)
	if err != nil {
		f.Fatal(err)
	}
	listener, err := NewStream(Secret{5, 6, 7, 8}, FromListener)
	if err != nil {
		f.Fatal(err)
	}
	var buf [MaxStreamRecord]byte
	nonce := bytes.Repeat([]byte{0x24}, nonceSize)
	for _, seed := range []struct {
		codec        *Stream
		fromListener bool
		msg          []byte
		padTo        int
	}{
		{dialer, false, []byte{1, 2, 3, 4}, 0},
		{dialer, false, []byte{1, 2, 3, 4}, HandshakePadTo},
		{dialer, false, bytes.Repeat([]byte{9}, MaxStreamMessage), 0},
		{listener, true, []byte{5, 6, 7, 8}, HandshakePadTo},
	} {
		rec, err := seed.codec.Seal(buf[:], seed.msg, seed.padTo, bytes.NewReader(nonce))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Clone(rec), seed.fromListener)
	}
	f.Add([]byte{}, false)
	f.Add(make([]byte, StreamHeaderSize-1), false)
	f.Add(make([]byte, StreamHeaderSize), true)
	f.Add(make([]byte, MaxStreamRecord+1), false)

	f.Fuzz(func(t *testing.T, raw []byte, fromListener bool) {
		if len(raw) > MaxStreamRecord+64 {
			return
		}
		codec := dialer
		if fromListener {
			codec = listener
		}
		if len(raw) < StreamHeaderSize {
			if _, err := codec.OpenHeader(raw); !errors.Is(err, ErrSize) {
				t.Fatalf("short stream header (%d bytes) returned %v, want ErrSize", len(raw), err)
			}
			return
		}
		hdrBytes := bytes.Clone(raw[:StreamHeaderSize])
		hdr, err := codec.OpenHeader(hdrBytes)
		if !bytes.Equal(hdrBytes, raw[:StreamHeaderSize]) {
			t.Fatal("OpenHeader modified caller input")
		}
		if err != nil {
			return
		}
		if hdr.BodySize() < minBody || hdr.BodySize() > MaxStreamBody {
			t.Fatalf("authenticated out-of-range body size %d", hdr.BodySize())
		}
		body := raw[StreamHeaderSize:]
		beforeBody := bytes.Clone(body)
		var scratch [MaxStreamMessage + sizeField]byte
		plain, err := hdr.Open(scratch[:], body)
		if !bytes.Equal(body, beforeBody) {
			t.Fatal("StreamHeader.Open modified caller input")
		}
		if len(body) != hdr.BodySize() {
			if !errors.Is(err, ErrSize) {
				t.Fatalf("wrong body size %d (want %d) returned %v, want ErrSize", len(body), hdr.BodySize(), err)
			}
			return
		}
		if err != nil {
			return
		}
		if len(plain) < minMessage || len(plain) > MaxStreamMessage {
			t.Fatalf("opened invalid stream message length %d", len(plain))
		}
		inPlace := bytes.Clone(body)
		got, err := hdr.Open(inPlace, inPlace)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("in-place StreamHeader.Open mismatch: %v", err)
		}
	})
}
