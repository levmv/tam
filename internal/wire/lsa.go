package wire

import "encoding/binary"

const (
	lsaHeaderSize    = 58
	lsaNeighborSize  = 3
	LSASignatureSize = 64
	MaxLSANeighbors  = 253
	MaxLSASize       = lsaHeaderSize + MaxLSANeighbors*lsaNeighborSize + LSASignatureSize

	// LSACostUnavailable withdraws a direction. Finite costs are 1..65534 ms.
	LSACostUnavailable uint16 = 65535
)

// LSANeighbor describes the cost from the author to one neighbor.
type LSANeighbor struct {
	NodeID uint8
	CostMS uint16
}

// LSA is the body of a link-state announcement. It uses this little-endian layout:
//
//	Origin:u8 || RosterVersion:u64 || RosterHash[32] || BootEpoch:u64 ||
//	Sequence:u64 || Count:u8 || Count × (NodeID:u8, CostMS:u16) || Signature[64]
//
// The revision identifies an installed roster. BootEpoch is the author's saved
// startup epoch, and Sequence increases within that epoch. Neighbors are sorted
// by NodeID, with no duplicates or entry for Origin. Signature covers the body
// up to the signature with a network-specific prefix. The link header is separate.
type LSA struct {
	Origin        uint8
	RosterVersion uint64
	RosterHash    [32]byte
	BootEpoch     uint64
	Sequence      uint64
	Neighbors     []LSANeighbor
	Signature     [LSASignatureSize]byte
}

func (l LSA) validHeader() bool {
	return validNode(l.Origin) && l.RosterVersion != 0 && validRevision(l.RosterVersion, l.RosterHash) && l.BootEpoch != 0
}

func (n LSANeighbor) valid(origin, previous uint8) bool {
	return validNode(n.NodeID) && n.NodeID != origin && n.NodeID > previous && n.CostMS != 0
}

func lsaSize(n int) error {
	neighbors := n - lsaHeaderSize - LSASignatureSize
	if neighbors < 0 || n > MaxLSASize || neighbors%lsaNeighborSize != 0 {
		return ErrSize
	}
	return nil
}

// DecodeLSA checks the wire format and returns an owned copy of the fields.
// Authenticating the signature and checking the author's admission are separate.
func DecodeLSA(src []byte) (LSA, error) {
	if err := lsaSize(len(src)); err != nil {
		return LSA{}, err
	}
	count := int(src[57])
	end := lsaHeaderSize + count*lsaNeighborSize
	if len(src) != end+LSASignatureSize {
		return LSA{}, ErrSize
	}
	l := LSA{
		Origin:        src[0],
		RosterVersion: binary.LittleEndian.Uint64(src[1:9]),
		RosterHash:    [32]byte(src[9:41]),
		BootEpoch:     binary.LittleEndian.Uint64(src[41:49]),
		Sequence:      binary.LittleEndian.Uint64(src[49:57]),
		Signature:     [LSASignatureSize]byte(src[end:]),
	}
	if !l.validHeader() {
		return LSA{}, ErrValue
	}
	if count > 0 {
		l.Neighbors = make([]LSANeighbor, count)
	}
	var previous uint8
	for i, offset := 0, lsaHeaderSize; offset < end; i, offset = i+1, offset+lsaNeighborSize {
		n := LSANeighbor{NodeID: src[offset], CostMS: binary.LittleEndian.Uint16(src[offset+1 : offset+lsaNeighborSize])}
		if !n.valid(l.Origin, previous) {
			return LSA{}, ErrValue
		}
		l.Neighbors[i] = n
		previous = n.NodeID
	}
	return l, nil
}

// EncodeLSA writes a canonical body with the supplied signature.
func EncodeLSA(dst []byte, l LSA) (int, error) {
	if len(l.Neighbors) > MaxLSANeighbors {
		return 0, ErrSize
	}
	end := lsaHeaderSize + len(l.Neighbors)*lsaNeighborSize
	if len(dst) < end+LSASignatureSize {
		return 0, ErrSize
	}
	if !l.validHeader() {
		return 0, ErrValue
	}
	var previous uint8
	for _, n := range l.Neighbors {
		if !n.valid(l.Origin, previous) {
			return 0, ErrValue
		}
		previous = n.NodeID
	}
	dst[0] = l.Origin
	binary.LittleEndian.PutUint64(dst[1:9], l.RosterVersion)
	copy(dst[9:41], l.RosterHash[:])
	binary.LittleEndian.PutUint64(dst[41:49], l.BootEpoch)
	binary.LittleEndian.PutUint64(dst[49:57], l.Sequence)
	dst[57] = byte(len(l.Neighbors))
	for i, n := range l.Neighbors {
		offset := lsaHeaderSize + i*lsaNeighborSize
		dst[offset] = n.NodeID
		binary.LittleEndian.PutUint16(dst[offset+1:offset+lsaNeighborSize], n.CostMS)
	}
	copy(dst[end:end+LSASignatureSize], l.Signature[:])
	return end + LSASignatureSize, nil
}
