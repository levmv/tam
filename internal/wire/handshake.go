package wire

import "encoding/binary"

// InitPayload is the 20-byte plaintext in the first Noise IK message on both
// the link and E2E layers:
//
//	MinVersion:u16 || MaxVersion:u16 || SenderIndex:u32 || BootEpoch:u64 || InitSeq:u32
//
// The responder selects the highest shared version in [MinVersion, MaxVersion].
// The session layer checks SenderIndex against LinkMessage or Handshake before
// accepting the attempt.
type InitPayload struct {
	MinVersion  uint16
	MaxVersion  uint16
	SenderIndex uint32
	BootEpoch   uint64 // Nonzero process epoch, durably advanced before any handshake.
	InitSeq     uint32 // Increasing nonzero attempt number within this epoch, peer and layer.
}

func (p InitPayload) valid() bool {
	return p.MinVersion != 0 && p.MaxVersion >= p.MinVersion && p.SenderIndex != 0 && p.BootEpoch != 0 && p.InitSeq != 0
}

func DecodeInitPayload(src []byte) (InitPayload, error) {
	if len(src) != InitPayloadSize {
		return InitPayload{}, ErrSize
	}
	p := InitPayload{
		MinVersion:  binary.LittleEndian.Uint16(src[:2]),
		MaxVersion:  binary.LittleEndian.Uint16(src[2:4]),
		SenderIndex: binary.LittleEndian.Uint32(src[4:8]),
		BootEpoch:   binary.LittleEndian.Uint64(src[8:16]),
		InitSeq:     binary.LittleEndian.Uint32(src[16:20]),
	}
	if !p.valid() {
		return InitPayload{}, ErrValue
	}
	return p, nil
}

func EncodeInitPayload(dst []byte, p InitPayload) (int, error) {
	if len(dst) < InitPayloadSize {
		return 0, ErrSize
	}
	if !p.valid() {
		return 0, ErrValue
	}
	binary.LittleEndian.PutUint16(dst[:2], p.MinVersion)
	binary.LittleEndian.PutUint16(dst[2:4], p.MaxVersion)
	binary.LittleEndian.PutUint32(dst[4:8], p.SenderIndex)
	binary.LittleEndian.PutUint64(dst[8:16], p.BootEpoch)
	binary.LittleEndian.PutUint32(dst[16:20], p.InitSeq)
	return InitPayloadSize, nil
}

// RespPayload is the 20-byte plaintext in the second Noise IK message on both
// the link and E2E layers:
//
//	SelectedVersion:u16 || Reserved:u16(0) || SenderIndex:u32 || ReceiverIndex:u32 || BootEpoch:u64
//
// The initiator's session layer checks that the selected version was offered
// and both indices match the cleartext envelope. The codec checks field ranges
// and reserved bytes.
type RespPayload struct {
	SelectedVersion uint16
	SenderIndex     uint32 // Responder's receive index.
	ReceiverIndex   uint32 // Initiator's SenderIndex from InitPayload.
	BootEpoch       uint64 // Responder's durable process epoch.
}

func (p RespPayload) valid() bool {
	return p.SelectedVersion != 0 && p.SenderIndex != 0 && p.ReceiverIndex != 0 && p.BootEpoch != 0
}

func DecodeRespPayload(src []byte) (RespPayload, error) {
	if len(src) != RespPayloadSize {
		return RespPayload{}, ErrSize
	}
	if src[2] != 0 || src[3] != 0 {
		return RespPayload{}, ErrReserved
	}
	p := RespPayload{
		SelectedVersion: binary.LittleEndian.Uint16(src[:2]),
		SenderIndex:     binary.LittleEndian.Uint32(src[4:8]),
		ReceiverIndex:   binary.LittleEndian.Uint32(src[8:12]),
		BootEpoch:       binary.LittleEndian.Uint64(src[12:20]),
	}
	if !p.valid() {
		return RespPayload{}, ErrValue
	}
	return p, nil
}

func EncodeRespPayload(dst []byte, p RespPayload) (int, error) {
	if len(dst) < RespPayloadSize {
		return 0, ErrSize
	}
	if !p.valid() {
		return 0, ErrValue
	}
	binary.LittleEndian.PutUint16(dst[:2], p.SelectedVersion)
	clear(dst[2:4])
	binary.LittleEndian.PutUint32(dst[4:8], p.SenderIndex)
	binary.LittleEndian.PutUint32(dst[8:12], p.ReceiverIndex)
	binary.LittleEndian.PutUint64(dst[12:20], p.BootEpoch)
	return RespPayloadSize, nil
}

// Handshake wraps a Noise IK message in an E2E_INIT or E2E_RESP frame:
//
//	E2E_INIT (120 bytes): SenderIndex:u32 || Noise[116]
//	E2E_RESP  (76 bytes): SenderIndex:u32 || ReceiverIndex:u32 || Noise[68]
//
// SenderIndex is allocated by the sender for incoming E2E packets. A response
// echoes the initiator's index in ReceiverIndex. Noise refers to src on decode;
// the session layer checks the indices against the authenticated payload.
type Handshake struct {
	SenderIndex   uint32
	ReceiverIndex uint32
	Noise         []byte
}

func handshakeLayout(response bool) (header, noise int) {
	if response {
		return 8, NoiseRespSize
	}
	return 4, NoiseInitSize
}

func DecodeHandshake(src []byte, response bool) (Handshake, error) {
	header, noise := handshakeLayout(response)
	if len(src) != header+noise {
		return Handshake{}, ErrSize
	}
	h := Handshake{SenderIndex: binary.LittleEndian.Uint32(src[:4]), Noise: src[header:]}
	if response {
		h.ReceiverIndex = binary.LittleEndian.Uint32(src[4:8])
	}
	if h.SenderIndex == 0 || (response && h.ReceiverIndex == 0) {
		return Handshake{}, ErrValue
	}
	return h, nil
}

func EncodeHandshake(dst []byte, h Handshake, response bool) (int, error) {
	header, noise := handshakeLayout(response)
	if len(h.Noise) != noise || len(dst) < header+noise {
		return 0, ErrSize
	}
	if h.SenderIndex == 0 || (response && h.ReceiverIndex == 0) {
		return 0, ErrValue
	}
	checkBodyOverlap(dst[:header+noise], h.Noise, header)
	binary.LittleEndian.PutUint32(dst[:4], h.SenderIndex)
	if response {
		binary.LittleEndian.PutUint32(dst[4:8], h.ReceiverIndex)
	}
	copy(dst[header:], h.Noise)
	return header + noise, nil
}

// Confirm is the 4-byte plaintext of an E2E_CONFIRM Protected body:
//
//	Op:u8 || Reserved[3] (all zero)
//
// After E2E_RESP, the initiator sends ConfirmRequest under the new E2E keys;
// the responder replies with ConfirmReply to confirm the generation.
type Confirm uint8

const (
	ConfirmRequest Confirm = 0 // Noise initiator confirms the pending generation.
	ConfirmReply   Confirm = 1 // Noise responder acknowledges it; no further reply.
)

func DecodeConfirm(src []byte) (Confirm, error) {
	if len(src) != 4 {
		return 0, ErrSize
	}
	if src[0] > byte(ConfirmReply) {
		return 0, ErrValue
	}
	if src[1] != 0 || src[2] != 0 || src[3] != 0 {
		return 0, ErrReserved
	}
	return Confirm(src[0]), nil
}

func EncodeConfirm(dst []byte, op Confirm) (int, error) {
	if len(dst) < 4 {
		return 0, ErrSize
	}
	if op > ConfirmReply {
		return 0, ErrValue
	}
	dst[0] = byte(op)
	clear(dst[1:4])
	return 4, nil
}
