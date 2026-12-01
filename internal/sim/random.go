// Package sim runs node engines against deterministic, bounded in-memory I/O.
// It never opens sockets or changes the host's network or filesystem state.
package sim

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
)

// stream is simulation-only. A new instance gets a new domain, rather than
// rewinding a per-layer reader and accidentally reusing ephemeral inputs.
type stream struct {
	seed      uint64
	host      uint32
	instance  uint32
	domain    byte
	block     uint64
	data      [32]byte
	used      int
	exhausted bool
}

func newStream(seed uint64, host, instance uint32, domain byte) *stream {
	return &stream{seed: seed, host: host, instance: instance, domain: domain, used: 32}
}

func (s *stream) Read(dst []byte) (int, error) {
	written := 0
	for len(dst) != 0 {
		if s.used == len(s.data) {
			if s.exhausted {
				return written, io.EOF
			}
			var input [48]byte
			copy(input[:], "tam/sim/random/v1\x00")
			binary.LittleEndian.PutUint64(input[18:26], s.seed)
			binary.LittleEndian.PutUint32(input[26:30], s.host)
			binary.LittleEndian.PutUint32(input[30:34], s.instance)
			input[34] = s.domain
			binary.LittleEndian.PutUint64(input[35:43], s.block)
			s.data = sha256.Sum256(input[:])
			s.exhausted = s.block == ^uint64(0)
			s.block++
			s.used = 0
		}
		n := copy(dst, s.data[s.used:])
		s.used += n
		written += n
		dst = dst[n:]
	}
	return written, nil
}

func (s *stream) draw(bound uint64) uint64 {
	if bound == 0 {
		return 0
	}
	var value [8]byte
	if _, err := s.Read(value[:]); err != nil {
		panic("sim: random stream exhausted")
	}
	return binary.LittleEndian.Uint64(value[:]) % bound
}
