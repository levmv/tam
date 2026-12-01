package wire

import "encoding/binary"

const (
	RosterAnnounce uint8 = iota + 1
	RosterRequest
	RosterPart
)

const (
	RosterDocument uint8 = iota + 1
	RosterHeader
	RosterChunkBytes = 1024
	RosterWindow     = 64
	RosterPrefixSize = 52
)

// Roster exchanges original signed bytes between direct, authenticated peers.
// Its little-endian prefix is:
//
//	Kind:u8 || Object:u8 || Count:u8 || Reserved:u8 || Version:u64 ||
//	Hash[32] || Total:u32 || Offset:u32 || Data
//
// Announce names an accepted document and has no size or data. Request asks for
// Count consecutive chunks starting at Offset; Total is zero. Part carries one
// aligned chunk, with the last chunk shortened to Total. A request identifies
// one immutable object; retries may ask for missing chunks without extending
// the receiver's object deadline. Header and document hashes both identify the
// signed header, not the transferred bytes' hash.
type Roster struct {
	Kind, Object, Count uint8
	Version             uint64
	Hash                [32]byte
	Total, Offset       uint32
	Data                []byte
}

func (r Roster) validate() error {
	if r.Version == 0 || r.Hash == ([32]byte{}) || r.Object != RosterDocument && r.Object != RosterHeader {
		return ErrValue
	}
	switch r.Kind {
	case RosterAnnounce:
		if r.Object != RosterDocument || r.Count != 0 || r.Total != 0 || r.Offset != 0 || len(r.Data) != 0 {
			return ErrValue
		}
	case RosterRequest:
		if r.Count == 0 || r.Count > RosterWindow || r.Total != 0 || r.Offset%RosterChunkBytes != 0 || len(r.Data) != 0 {
			return ErrValue
		}
	case RosterPart:
		if r.Count != 0 || r.Total == 0 || r.Offset >= r.Total || r.Offset%RosterChunkBytes != 0 || len(r.Data) != min(RosterChunkBytes, int(r.Total-r.Offset)) {
			return ErrSize
		}
	default:
		return ErrType
	}
	return nil
}

func rosterSize(n int) error {
	if n < RosterPrefixSize || n > RosterPrefixSize+RosterChunkBytes {
		return ErrSize
	}
	return nil
}

func DecodeRoster(src []byte) (Roster, error) {
	if err := rosterSize(len(src)); err != nil {
		return Roster{}, err
	}
	if src[3] != 0 {
		return Roster{}, ErrReserved
	}
	r := Roster{Kind: src[0], Object: src[1], Count: src[2], Version: binary.LittleEndian.Uint64(src[4:12]), Hash: [32]byte(src[12:44]), Total: binary.LittleEndian.Uint32(src[44:48]), Offset: binary.LittleEndian.Uint32(src[48:52]), Data: src[52:]}
	if err := r.validate(); err != nil {
		return Roster{}, err
	}
	return r, nil
}

func EncodeRoster(dst []byte, r Roster) (int, error) {
	if err := r.validate(); err != nil {
		return 0, err
	}
	n := RosterPrefixSize + len(r.Data)
	if len(dst) < n {
		return 0, ErrSize
	}
	checkBodyOverlap(dst[:n], r.Data, RosterPrefixSize)
	dst[0], dst[1], dst[2], dst[3] = r.Kind, r.Object, r.Count, 0
	binary.LittleEndian.PutUint64(dst[4:12], r.Version)
	copy(dst[12:44], r.Hash[:])
	binary.LittleEndian.PutUint32(dst[44:48], r.Total)
	binary.LittleEndian.PutUint32(dst[48:52], r.Offset)
	copy(dst[52:n], r.Data)
	return n, nil
}
