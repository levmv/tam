package wire

import "errors"

const (
	Version = 1

	// UDP size budget: one IP packet at the IPv6 minimum MTU, enclosed in an
	// E2E-protected frame, then a link DATA message with its own AEAD tag.
	MaxPacket           = 1280
	MaxFrame            = 1316 // MaxPacket + FrameHeaderSize + ProtectedHeaderSize + TagSize.
	MaxLinkMessage      = 1348 // MaxFrame + LinkHeaderSize + TagSize.
	TagSize             = 16   // Link and E2E AEAD tag.
	FrameHeaderSize     = 8
	LinkHeaderSize      = 16 // Cleartext DATA header, used as link AEAD additional data.
	ProtectedHeaderSize = 12 // KeyID (4) + Counter (8).
	FrameAADSize        = 19 // FrameHeaderSize - TTL (1) + ProtectedHeaderSize.
	InitPayloadSize     = 20
	RespPayloadSize     = 20
	NoiseInitSize       = 116 // IK: ephemeral (32) + static key (32) + payload (20) + two tags (32).
	NoiseRespSize       = 68  // IK: ephemeral (32) + payload (20) + one tag (16).
)

// ProtectedPayloadOffset locates the payload of a protected frame inside a link DATA message.
const ProtectedPayloadOffset = LinkHeaderSize + FrameHeaderSize + ProtectedHeaderSize

var (
	ErrSize     = errors.New("wire: invalid size")
	ErrType     = errors.New("wire: unsupported type")
	ErrValue    = errors.New("wire: invalid field value")
	ErrReserved = errors.New("wire: nonzero reserved field")
)

// Kind identifies a link envelope. After the IK exchange, all inner frames
// travel in KindData, including service traffic.
type Kind uint32

const (
	KindInit Kind = 1
	KindResp Kind = 2
	KindData Kind = 3
)

// Type identifies an inner frame and its scheduling class.
type Type uint8

const (
	TypeData          Type = 0x01
	TypeE2EInit       Type = 0x02
	TypeE2EResp       Type = 0x03
	TypeControl       Type = 0x04
	TypeProbe         Type = 0x05
	TypeProbeReply    Type = 0x06
	TypeLSA           Type = 0x07
	TypeRoster        Type = 0x08
	TypeLinkAck       Type = 0x09
	TypePathChallenge Type = 0x0a
	TypePathResponse  Type = 0x0b
	TypeE2EConfirm    Type = 0x0c
	TypeLSASync       Type = 0x0d
)

func validNode(id uint8) bool          { return id != 0 && id != 255 }
func validCounter(counter uint64) bool { return counter != ^uint64(0) }

func supportedType(t Type) bool {
	switch t {
	case TypeData, TypeE2EInit, TypeE2EResp, TypeControl, TypeProbe,
		TypeProbeReply, TypeLSA, TypeRoster, TypeLinkAck, TypePathChallenge, TypePathResponse, TypeE2EConfirm, TypeLSASync:
		return true
	}
	return false
}

func validRevision(version uint64, hash [32]byte) bool {
	return (version == 0) == (hash == [32]byte{})
}
