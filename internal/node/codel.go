package node

import (
	"math"

	"tam/internal/wire"
)

const (
	codelTarget   = 5 * Second / 1000
	codelInterval = 100 * Second / 1000
)

// Each DATA flow has its own delay estimator. It uses the original arrival
// time and the remaining link backlog at a dequeue opportunity.
type codelState struct {
	aboveUntil Time
	nextDrop   Time
	count      uint32
	lastCount  uint32
	dropping   bool
}

// CoDel control law from RFC 8289, applied to DATA on a writable link.
func (s *codelState) drop(now, arrival Time, remaining int) bool {
	if now-arrival < codelTarget || remaining <= wire.MaxLinkMessage {
		s.aboveUntil, s.dropping = 0, false
		return false
	}
	if s.aboveUntil == 0 {
		s.aboveUntil = After(now, codelInterval)
		return false
	}
	if now < s.aboveUntil {
		return false
	}
	if s.dropping {
		if now < s.nextDrop {
			return false
		}
		if s.count != math.MaxUint32 {
			s.count++
		}
		s.nextDrop = After(s.nextDrop, s.interval())
		return true
	}
	delta := s.count - s.lastCount
	s.count = 1
	if delta > 1 && now < After(s.nextDrop, 16*codelInterval) {
		s.count = delta
	}
	s.dropping, s.lastCount = true, s.count
	s.nextDrop = After(now, s.interval())
	return true
}

func (s *codelState) interval() Time {
	return Time(float64(codelInterval) / math.Sqrt(float64(s.count)))
}
