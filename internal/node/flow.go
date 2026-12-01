package node

import (
	"encoding/binary"
	"math/bits"

	"tam/internal/ipcheck"
	"tam/internal/keys"
)

// The engine precomputes the keyed SipHash-2-4 state once. Only the 16-bit
// label leaves the source, as a scheduling hint.
type flowLabeler struct {
	initial     sipState
	initialized bool
}

func newFlowLabeler(identity *keys.Node) (flowLabeler, error) {
	key, err := identity.FlowKey()
	if err != nil {
		return flowLabeler{}, err
	}
	defer clear(key[:])
	return flowLabeler{initial: newSipState(&key), initialized: true}, nil
}

func (f *flowLabeler) label(key *ipcheck.FlowKey) uint16 {
	return uint16(f.initial.sum(key))
}

type sipState struct{ a, b, c, d uint64 }

// SipHash-2-4 uses a 128-bit key, two rounds per word and four final rounds.
// See https://github.com/veorq/SipHash for the specification and vectors.
func newSipState(key *[16]byte) sipState {
	lo, hi := binary.LittleEndian.Uint64(key[:8]), binary.LittleEndian.Uint64(key[8:])
	return sipState{lo ^ 0x736f6d6570736575, hi ^ 0x646f72616e646f6d,
		lo ^ 0x6c7967656e657261, hi ^ 0x7465646279746573}
}

func (s *sipState) round() {
	a, b, c, d := s.a+s.b, s.b, s.c+s.d, s.d
	b, d = bits.RotateLeft64(b, 13)^a, bits.RotateLeft64(d, 16)^c
	a = bits.RotateLeft64(a, 32)
	a, c = a+d, c+b
	d, b = bits.RotateLeft64(d, 21)^a, bits.RotateLeft64(b, 17)^c
	*s = sipState{a, b, bits.RotateLeft64(c, 32), d}
}

func (s *sipState) absorb(word uint64) {
	s.d ^= word
	s.round()
	s.round()
	s.a ^= word
}

func (s sipState) sum(key *ipcheck.FlowKey) uint64 {
	end := len(key) / 8 * 8
	for offset := 0; offset < end; offset += 8 {
		s.absorb(binary.LittleEndian.Uint64(key[offset:]))
	}
	last := uint64(len(key)) << 56
	for i, b := range key[end:] {
		last |= uint64(b) << (8 * i)
	}
	s.absorb(last)
	s.c ^= 0xff
	for range 4 {
		s.round()
	}
	return s.a ^ s.b ^ s.c ^ s.d
}
