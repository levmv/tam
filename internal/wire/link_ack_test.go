package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestLinkAckFrame(t *testing.T) {
	const received = 0x0102030405060708
	var body [LinkAckSize]byte
	if _, err := EncodeLinkAck(body[:], received); err != nil || !bytes.Equal(body[:], []byte{8, 7, 6, 5, 4, 3, 2, 1}) {
		t.Fatalf("LINK_ACK body %x: %v", body, err)
	}
	var raw [FrameHeaderSize + LinkAckSize + 1]byte
	n, err := EncodeFrame(raw[:], Frame{Header: Header{Type: TypeLinkAck, TTL: 1, Src: 2, Dst: 1}, Body: body[:]})
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodeFrame(raw[:n])
	if err != nil || f.Type != TypeLinkAck {
		t.Fatalf("frame header %+v: %v", f.Header, err)
	}
	if ack, err := DecodeLinkAck(f.Body); err != nil || ack != received {
		t.Fatalf("LINK_ACK count %d: %v", ack, err)
	}
	for _, bad := range [][]byte{raw[:n-1], raw[:n+1]} {
		if _, err := DecodeFrame(bad); !errors.Is(err, ErrSize) {
			t.Fatalf("frame length %d: %v", len(bad), err)
		}
		if _, err := DecodeLinkAck(bad[FrameHeaderSize:]); !errors.Is(err, ErrSize) {
			t.Fatalf("body length %d: %v", len(bad)-FrameHeaderSize, err)
		}
	}
}
