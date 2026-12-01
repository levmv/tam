package wire

import "encoding/binary"

// MaxTTL limits an end-to-end frame to eight link hops.
const MaxTTL = 8

// Header is the 8-byte routing header of an inner frame:
//
//	Type:u8 || TTL:u8 || Src:u8 || Dst:u8 || Flow:u16 || Reserved:u16(0)
//
// Src and Dst identify the endpoints and remain unchanged across relays.
// A forwarding relay decrements TTL.
type Header struct {
	Type Type
	TTL  uint8  // Starts at 8 end to end and at 1 for link-local service frames.
	Src  uint8  // Origin node ID.
	Dst  uint8  // Destination node ID.
	Flow uint16 // Scheduling hint for DATA, not an access right; service frames use zero.
}

// Frame carries an encoded body inside link DATA. Probes, LINK_ACK and roster
// messages are link-local. LSAs also travel link by link, with relays
// redistributing the signed announcement to permitted neighbors. IP data,
// E2E handshakes and diagnostics can cross multiple hops.
// Body borrows the input buffer on decode.
type Frame struct {
	Header
	Body []byte
}

func (h Header) validate() error {
	if !supportedType(h.Type) {
		return ErrType
	}
	if h.TTL == 0 || h.TTL > MaxTTL || !validNode(h.Src) || !validNode(h.Dst) || (h.Type != TypeData && h.Flow != 0) {
		return ErrValue
	}
	return nil
}

// DecodeHeader checks a header prefix. DecodeFrame additionally checks the
// complete frame length and the body length allowed for Type.
func DecodeHeader(src []byte) (Header, error) {
	if len(src) < FrameHeaderSize {
		return Header{}, ErrSize
	}
	if src[6] != 0 || src[7] != 0 {
		return Header{}, ErrReserved
	}
	h := Header{
		Type: Type(src[0]),
		TTL:  src[1],
		Src:  src[2],
		Dst:  src[3],
		Flow: binary.LittleEndian.Uint16(src[4:6]),
	}
	if err := h.validate(); err != nil {
		return Header{}, err
	}
	return h, nil
}

func EncodeHeader(dst []byte, h Header) error {
	if len(dst) < FrameHeaderSize {
		return ErrSize
	}
	if err := h.validate(); err != nil {
		return err
	}
	putHeader(dst, h)
	return nil
}

func putHeader(dst []byte, h Header) {
	dst[0], dst[1], dst[2], dst[3] = byte(h.Type), h.TTL, h.Src, h.Dst
	binary.LittleEndian.PutUint16(dst[4:6], h.Flow)
	clear(dst[6:8])
}

// DecodeFrame checks the routing header and the body length allowed for Type.
// The recipient must decode Body according to Type before using its fields.
func DecodeFrame(src []byte) (Frame, error) {
	if len(src) < FrameHeaderSize || len(src) > MaxFrame {
		return Frame{}, ErrSize
	}
	h, err := DecodeHeader(src)
	if err != nil {
		return Frame{}, err
	}
	if err := frameBodySize(h.Type, len(src)-FrameHeaderSize); err != nil {
		return Frame{}, err
	}
	return Frame{Header: h, Body: src[FrameHeaderSize:]}, nil
}

// EncodeFrame wraps an already encoded body. It validates the routing header
// and body length, leaving field validation to the body's own codec.
func EncodeFrame(dst []byte, f Frame) (int, error) {
	if len(f.Body) > MaxFrame-FrameHeaderSize || len(dst) < FrameHeaderSize+len(f.Body) {
		return 0, ErrSize
	}
	if err := f.Header.validate(); err != nil {
		return 0, err
	}
	if err := frameBodySize(f.Type, len(f.Body)); err != nil {
		return 0, err
	}
	checkBodyOverlap(dst[:FrameHeaderSize+len(f.Body)], f.Body, FrameHeaderSize)
	putHeader(dst, f.Header)
	copy(dst[FrameHeaderSize:], f.Body)
	return FrameHeaderSize + len(f.Body), nil
}

func frameBodySize(t Type, n int) error {
	switch t {
	case TypeData, TypeControl, TypeE2EConfirm:
		return protectedSize(t, n-ProtectedHeaderSize)
	case TypeE2EInit, TypeE2EResp:
		header, noise := handshakeLayout(t == TypeE2EResp)
		if n != header+noise {
			return ErrSize
		}
	case TypeProbe, TypeProbeReply:
		return probeSize(n)
	case TypeLSA:
		return lsaSize(n)
	case TypeLSASync:
		if n != 0 {
			return ErrSize
		}
	case TypeRoster:
		return rosterSize(n)
	case TypeLinkAck:
		if n != LinkAckSize {
			return ErrSize
		}
	case TypePathChallenge, TypePathResponse:
		if n != 16 {
			return ErrSize
		}
	default:
		return ErrType
	}
	return nil
}

// Protected is the E2E-encrypted body of DATA, CTRL and E2E_CONFIRM frames:
//
//	KeyID:u32 || Counter:u64 || Ciphertext (including its 16-byte AEAD tag)
//
// DATA plaintext is one nonempty IP packet of at most MaxPacket bytes. The
// session layer checks IP validity after decryption and before delivery to TUN.
// The AAD authenticates both headers while allowing relays to change TTL.
type Protected struct {
	KeyID      uint32 // Destination's receive index, independent of the link index.
	Counter    uint64 // Shared by all protected types in this E2E send direction.
	Ciphertext []byte // Refers to the encrypted body and tag in src on decode.
}

func protectedSize(t Type, n int) error {
	switch t {
	case TypeData:
		if n < 1+TagSize || n > MaxPacket+TagSize {
			return ErrSize
		}
	case TypeControl:
		if n < 4+TagSize || n > MaxPacket+TagSize {
			return ErrSize
		}
	case TypeE2EConfirm:
		if n != 4+TagSize {
			return ErrSize
		}
	default:
		return ErrType
	}
	return nil
}

func DecodeProtected(src []byte, t Type) (Protected, error) {
	if len(src) < ProtectedHeaderSize {
		return Protected{}, ErrSize
	}
	if err := protectedSize(t, len(src)-ProtectedHeaderSize); err != nil {
		return Protected{}, err
	}
	p := Protected{
		KeyID:      binary.LittleEndian.Uint32(src[:4]),
		Counter:    binary.LittleEndian.Uint64(src[4:12]),
		Ciphertext: src[12:],
	}
	if p.KeyID == 0 || !validCounter(p.Counter) {
		return Protected{}, ErrValue
	}
	return p, nil
}

func EncodeProtected(dst []byte, p Protected, t Type) (int, error) {
	if err := protectedSize(t, len(p.Ciphertext)); err != nil {
		return 0, err
	}
	n := ProtectedHeaderSize + len(p.Ciphertext)
	if len(dst) < n {
		return 0, ErrSize
	}
	checkBodyOverlap(dst[:n], p.Ciphertext, ProtectedHeaderSize)
	if err := EncodeProtectedHeader(dst, p.KeyID, p.Counter); err != nil {
		return 0, err
	}
	copy(dst[12:n], p.Ciphertext)
	return n, nil
}

func EncodeProtectedHeader(dst []byte, keyID uint32, counter uint64) error {
	if len(dst) < ProtectedHeaderSize {
		return ErrSize
	}
	if keyID == 0 || !validCounter(counter) {
		return ErrValue
	}
	binary.LittleEndian.PutUint32(dst[:4], keyID)
	binary.LittleEndian.PutUint64(dst[4:12], counter)
	return nil
}

// CopyFrameAAD copies the routing and Protected headers, omitting the mutable
// TTL byte. The caller must have encoded or checked both headers.
func CopyFrameAAD(dst *[FrameAADSize]byte, frame []byte) {
	headers := (*[FrameHeaderSize + ProtectedHeaderSize]byte)(frame)
	dst[0] = headers[0]
	copy(dst[1:], headers[2:])
}
