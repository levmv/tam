package wire

import "encoding/binary"

// LinkMessage is an outer link-layer message with one of these wire layouts:
//
//	INIT (124 bytes): Kind:u32 || SenderIndex:u32 || Noise[116]
//	RESP  (80 bytes): Kind:u32 || SenderIndex:u32 || ReceiverIndex:u32 || Noise[68]
//	DATA (40..1348 bytes): Kind:u32 || ReceiverIndex:u32 || Counter:u64 || Ciphertext[24..1332]
//
// DATA encrypts one inner frame and uses its entire 16-byte cleartext header as
// AEAD additional data. For INIT and RESP, the session layer must check that the
// cleartext indices match the authenticated InitPayload or RespPayload.
type LinkMessage struct {
	Kind          Kind
	SenderIndex   uint32 // INIT/RESP: index allocated by the sender for packets it will receive.
	ReceiverIndex uint32 // RESP/DATA: peer's receive index; RESP echoes INIT's SenderIndex.
	Counter       uint64 // DATA: explicit per-direction AEAD nonce counter; all-ones is reserved.
	Payload       []byte // Noise message or DATA ciphertext including its tag; refers to src on decode.
}

func DecodeLink(src []byte) (LinkMessage, error) {
	if len(src) < 4 || len(src) > MaxLinkMessage {
		return LinkMessage{}, ErrSize
	}
	m := LinkMessage{Kind: Kind(binary.LittleEndian.Uint32(src))}
	switch m.Kind {
	case KindInit:
		if len(src) != 8+NoiseInitSize {
			return LinkMessage{}, ErrSize
		}
		m.SenderIndex = binary.LittleEndian.Uint32(src[4:8])
		m.Payload = src[8:]
	case KindResp:
		if len(src) != 12+NoiseRespSize {
			return LinkMessage{}, ErrSize
		}
		m.SenderIndex = binary.LittleEndian.Uint32(src[4:8])
		m.ReceiverIndex = binary.LittleEndian.Uint32(src[8:12])
		m.Payload = src[12:]
	case KindData:
		if len(src) < LinkHeaderSize+FrameHeaderSize+TagSize {
			return LinkMessage{}, ErrSize
		}
		m.ReceiverIndex = binary.LittleEndian.Uint32(src[4:8])
		m.Counter = binary.LittleEndian.Uint64(src[8:16])
		m.Payload = src[16:]
	default:
		return LinkMessage{}, ErrType
	}
	if _, err := m.size(); err != nil {
		return LinkMessage{}, err
	}
	return m, nil
}

func (m LinkMessage) size() (int, error) {
	switch m.Kind {
	case KindInit:
		if len(m.Payload) != NoiseInitSize {
			return 0, ErrSize
		}
		if m.SenderIndex == 0 {
			return 0, ErrValue
		}
		return 8 + NoiseInitSize, nil
	case KindResp:
		if len(m.Payload) != NoiseRespSize {
			return 0, ErrSize
		}
		if m.SenderIndex == 0 || m.ReceiverIndex == 0 {
			return 0, ErrValue
		}
		return 12 + NoiseRespSize, nil
	case KindData:
		if len(m.Payload) < FrameHeaderSize+TagSize || len(m.Payload) > MaxLinkMessage-LinkHeaderSize {
			return 0, ErrSize
		}
		if m.ReceiverIndex == 0 || !validCounter(m.Counter) {
			return 0, ErrValue
		}
		return LinkHeaderSize + len(m.Payload), nil
	default:
		return 0, ErrType
	}
}

// EncodeLink writes the envelope and payload using the package buffer rules.
func EncodeLink(dst []byte, m LinkMessage) (int, error) {
	n, err := m.size()
	if err != nil {
		return 0, err
	}
	if len(dst) < n {
		return 0, ErrSize
	}
	checkBodyOverlap(dst[:n], m.Payload, n-len(m.Payload))
	binary.LittleEndian.PutUint32(dst[:4], uint32(m.Kind))
	switch m.Kind {
	case KindInit:
		binary.LittleEndian.PutUint32(dst[4:8], m.SenderIndex)
		copy(dst[8:n], m.Payload)
	case KindResp:
		binary.LittleEndian.PutUint32(dst[4:8], m.SenderIndex)
		binary.LittleEndian.PutUint32(dst[8:12], m.ReceiverIndex)
		copy(dst[12:n], m.Payload)
	case KindData:
		putLinkDataHeader(dst, m.ReceiverIndex, m.Counter)
		copy(dst[16:n], m.Payload)
	}
	return n, nil
}

// EncodeLinkDataHeader writes the 16-byte DATA header used as AEAD additional
// data. Call it before sealing the inner frame into dst[LinkHeaderSize:].
func EncodeLinkDataHeader(dst []byte, receiverIndex uint32, counter uint64) error {
	if len(dst) < LinkHeaderSize {
		return ErrSize
	}
	if receiverIndex == 0 || !validCounter(counter) {
		return ErrValue
	}
	putLinkDataHeader(dst, receiverIndex, counter)
	return nil
}

func putLinkDataHeader(dst []byte, index uint32, counter uint64) {
	binary.LittleEndian.PutUint32(dst[:4], uint32(KindData))
	binary.LittleEndian.PutUint32(dst[4:8], index)
	binary.LittleEndian.PutUint64(dst[8:16], counter)
}
