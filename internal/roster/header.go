package roster

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"tam/internal/keys"
)

// Revision identifies a signed header, not just its sequence number. Hash is
// SHA-256(Header||Signature); equal versions on different branches stay distinct.
type Revision struct {
	Version uint64
	Hash    Key
}

// Header describes a roster revision with this little-endian wire layout:
//
//	Format:u16 || Version:u64 || ParentCount:u16 ||
//	Parents[(Version:u64, Hash[32])] || BodyLength:u32 || BodyHash[32]
//
// Parents are unique and sorted by (Version, Hash). A parentless header has
// Version 1; otherwise Version is one greater than the highest parent version.
// BodyHash covers the original body bytes.
type Header struct {
	Format     uint16
	Version    uint64
	Parents    []Revision
	BodyLength uint32
	BodyHash   Key
}

// SignedHeader appends an Ed25519 signature over
// "tam/roster\x00"||NetID[16]||Header. Old bodies are not needed to verify history.
type SignedHeader struct {
	Header
	Signature [SignatureSize]byte
}

func (h Header) Validate(limits Limits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if h.Format != FormatVersion {
		return ErrVersion
	}
	if h.Version == 0 || h.BodyHash == (Key{}) {
		return ErrValue
	}
	if h.BodyLength == 0 || uint64(h.BodyLength) > uint64(limits.Body) || len(h.Parents) > MaxParents {
		return ErrSize
	}
	return ValidateParents(h.Version, h.Parents)
}

// ValidateParents checks version numbering and canonical parent references
// before a body exists. Proving descent requires authenticated history as well.
func ValidateParents(version uint64, parents []Revision) error {
	if version == 0 {
		return ErrValue
	}
	if len(parents) > MaxParents {
		return ErrSize
	}
	if len(parents) == 0 {
		if version != 1 {
			return ErrHistory
		}
		return nil
	}
	var last Revision
	for i, parent := range parents {
		if parent.Version == 0 || parent.Hash == (Key{}) || parent.Version >= version {
			return ErrHistory
		}
		if i != 0 && (parent.Version < last.Version || parent.Version == last.Version && bytes.Compare(parent.Hash[:], last.Hash[:]) <= 0) {
			return ErrHistory
		}
		last = parent
	}
	if last.Version == ^uint64(0) || version != last.Version+1 {
		return ErrHistory
	}
	return nil
}

func (h Header) encode() []byte {
	b := make([]byte, 48+40*len(h.Parents))
	binary.LittleEndian.PutUint16(b[:2], h.Format)
	binary.LittleEndian.PutUint64(b[2:10], h.Version)
	binary.LittleEndian.PutUint16(b[10:12], uint16(len(h.Parents)))
	offset := 12
	for _, parent := range h.Parents {
		binary.LittleEndian.PutUint64(b[offset:offset+8], parent.Version)
		copy(b[offset+8:offset+40], parent.Hash[:])
		offset += 40
	}
	binary.LittleEndian.PutUint32(b[offset:offset+4], h.BodyLength)
	copy(b[offset+4:], h.BodyHash[:])
	return b
}

func signatureMessage(public Key, header []byte) []byte {
	b := make([]byte, 0, 11+16+len(header))
	b = append(b, "tam/roster\x00"...)
	id := keys.NetID([32]byte(public))
	b = append(b, id[:]...)
	return append(b, header...)
}

func (h SignedHeader) Bytes() []byte      { return append(h.Header.encode(), h.Signature[:]...) }
func (h SignedHeader) Revision() Revision { return Revision{h.Version, Key(sha256.Sum256(h.Bytes()))} }

// ParseSignedHeader authenticates an exact header+signature without its body.
func ParseSignedHeader(src []byte, public Key, limits Limits) (SignedHeader, error) {
	if err := limits.Validate(); err != nil {
		return SignedHeader{}, err
	}
	if len(src) < 48+SignatureSize || len(src) > MaxHeaderBytes+SignatureSize {
		return SignedHeader{}, ErrSize
	}
	count := int(binary.LittleEndian.Uint16(src[10:12]))
	if count > MaxParents || len(src) != 48+40*count+SignatureSize {
		return SignedHeader{}, ErrSize
	}
	h := Header{Format: binary.LittleEndian.Uint16(src[:2]), Version: binary.LittleEndian.Uint64(src[2:10]), Parents: make([]Revision, count)}
	offset := 12
	for i := range h.Parents {
		h.Parents[i] = Revision{binary.LittleEndian.Uint64(src[offset : offset+8]), Key(src[offset+8 : offset+40])}
		offset += 40
	}
	h.BodyLength, h.BodyHash = binary.LittleEndian.Uint32(src[offset:offset+4]), Key(src[offset+4:offset+36])
	if err := h.Validate(limits); err != nil {
		return SignedHeader{}, err
	}
	if public == (Key{}) || !ed25519.Verify(ed25519.PublicKey(public[:]), signatureMessage(public, src[:offset+36]), src[offset+36:]) {
		return SignedHeader{}, ErrSignature
	}
	return SignedHeader{Header: h, Signature: [64]byte(src[offset+36:])}, nil
}

// Chain verifies a linear sequence of signed headers from a trusted revision.
// Each Advance verifies one signature, allowing the caller to yield between
// checks. After genesis, each header must name the current tip as its only
// parent. Multi-parent merges require separate validation against branch tips.
type Chain struct {
	public Key
	limits Limits
	tip    Revision
}

// NewChain starts at an already trusted installed/anchor revision; zero starts
// from genesis. It does not authenticate the supplied anchor itself.
func NewChain(public Key, anchor Revision, limits Limits) (*Chain, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if public == (Key{}) || (anchor.Version == 0) != (anchor.Hash == (Key{})) {
		return nil, ErrHistory
	}
	return &Chain{public: public, limits: limits, tip: anchor}, nil
}
func (c *Chain) Tip() Revision { return c.tip }
func (c *Chain) Advance(src []byte) error {
	h, err := ParseSignedHeader(src, c.public, c.limits)
	if err != nil {
		return err
	}
	if c.tip.Version == 0 {
		if h.Version != 1 || len(h.Parents) != 0 {
			return ErrHistory
		}
	} else if len(h.Parents) != 1 || h.Parents[0] != c.tip {
		return ErrHistory
	}
	c.tip = h.Revision()
	return nil
}
