package wire

import (
	"fmt"
	"testing"
)

// This exercises codec operations only. No crypto, simulator or I/O is included.
func dataCodecStep(linkBuf, frameBuf, ciphertext []byte, aad *[FrameAADSize]byte) error {
	n, err := EncodeProtected(frameBuf[8:], Protected{KeyID: 1, Counter: 3, Ciphertext: ciphertext}, TypeData)
	if err != nil {
		return err
	}
	n, err = EncodeFrame(frameBuf, Frame{Header: Header{Type: TypeData, TTL: 8, Src: 1, Dst: 2}, Body: frameBuf[8 : 8+n]})
	if err != nil {
		return err
	}
	CopyFrameAAD(aad, frameBuf[:n])
	// A real session seals the frame here. Reserve the link tag in the buffer.
	copy(linkBuf[16:], frameBuf[:n])
	n, err = EncodeLink(linkBuf, LinkMessage{Kind: KindData, ReceiverIndex: 2, Counter: 4, Payload: linkBuf[16 : 16+n+TagSize]})
	if err != nil {
		return err
	}
	link, err := DecodeLink(linkBuf[:n])
	if err != nil {
		return err
	}
	frame, err := DecodeFrame(link.Payload[:len(link.Payload)-TagSize])
	if err != nil {
		return err
	}
	_, err = DecodeProtected(frame.Body, frame.Type)
	return err
}

func BenchmarkDataCodec(b *testing.B) {
	for _, size := range []int{64, 1280} {
		b.Run(fmt.Sprintf("%d", size), func(b *testing.B) {
			ciphertext := make([]byte, size+TagSize)
			var linkBuf [MaxLinkMessage]byte
			var frameBuf [MaxFrame]byte
			var aad [FrameAADSize]byte
			b.SetBytes(int64(size))
			b.ReportAllocs()
			for b.Loop() {
				if err := dataCodecStep(linkBuf[:], frameBuf[:], ciphertext, &aad); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestDataCodecAllocations(t *testing.T) {
	for _, size := range []int{64, 1280} {
		ciphertext := make([]byte, size+TagSize)
		var linkBuf [MaxLinkMessage]byte
		var frameBuf [MaxFrame]byte
		var aad [FrameAADSize]byte
		allocs := testing.AllocsPerRun(1000, func() {
			if err := dataCodecStep(linkBuf[:], frameBuf[:], ciphertext, &aad); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Errorf("%d-byte codecs: %.2f allocations per packet, want zero", size, allocs)
		}
	}
}
