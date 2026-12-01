package wire

import "encoding/binary"

const LinkAckSize = 8

// DecodeLinkAck reads the cumulative byte count from one direction of a
// stream. It covers acknowledged inner frames, including their routing
// headers, across all link key generations on that connection.
func DecodeLinkAck(src []byte) (uint64, error) {
	if len(src) != LinkAckSize {
		return 0, ErrSize
	}
	return binary.LittleEndian.Uint64(src), nil
}

func EncodeLinkAck(dst []byte, received uint64) (int, error) {
	if len(dst) < LinkAckSize {
		return 0, ErrSize
	}
	binary.LittleEndian.PutUint64(dst, received)
	return LinkAckSize, nil
}
