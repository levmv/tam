// Package session provides single-owner session primitives for the node engine.
package session

import "errors"

const (
	InitWindow = 64
	LinkWindow = 1024
	E2EWindow  = 16384
)

var (
	ErrWindow    = errors.New("session: invalid replay window size")
	ErrDuplicate = errors.New("session: duplicate counter")
	ErrTooOld    = errors.New("session: counter is outside the replay window")
)

// Window tracks accepted counters up to W-1 positions behind the highest
// accepted value, where W is 64, 1024 or 16384. A circular bitmap uses
// counter & (W-1) as the bit position; advancing the window clears positions
// that now represent new values.
//
// Once in use, a Window must not be copied or used concurrently. The owner calls
// Check, authenticates the packet, then calls Accept without interleaving another
// packet. Counter zero is valid; handshake codecs reject InitSeq zero separately.
type Window struct {
	width   uint64
	highest uint64
	seen    bool
	bits    []uint64
}

func NewWindow(size int) (*Window, error) {
	switch size {
	case InitWindow, LinkWindow, E2EWindow:
		return &Window{width: uint64(size), bits: make([]uint64, size/64)}, nil
	default:
		return nil, ErrWindow
	}
}

func (w *Window) Highest() (uint64, bool) { return w.highest, w.seen }

// Check never changes the window, including for arbitrarily large counters.
func (w *Window) Check(counter uint64) error {
	if w.width == 0 {
		return ErrWindow
	}
	if !w.seen || counter > w.highest {
		return nil
	}
	if w.highest-counter >= w.width {
		return ErrTooOld
	}
	position := counter & (w.width - 1)
	if w.bits[position/64]&(uint64(1)<<(position%64)) != 0 {
		return ErrDuplicate
	}
	return nil
}

// Accept marks counter as seen, advancing the window when needed. Call it only
// after the packet passes authentication and the caller's admission checks.
func (w *Window) Accept(counter uint64) error {
	if err := w.Check(counter); err != nil {
		return err
	}
	if !w.seen {
		w.seen = true
		w.highest = counter
	} else if counter > w.highest {
		distance := counter - w.highest
		if distance >= w.width {
			clear(w.bits)
		} else {
			// Clear only newly exposed positions in the circular bitmap. Clearing
			// a whole word at a partial boundary would lose valid older bits.
			position := (w.highest + 1) & (w.width - 1)
			for distance != 0 {
				shift := position % 64
				count := min(distance, 64-shift)
				mask := (^uint64(0) >> (64 - count)) << shift
				w.bits[position/64] &^= mask
				distance -= count
				position = (position + count) & (w.width - 1)
			}
		}
		w.highest = counter
	}
	position := counter & (w.width - 1)
	w.bits[position/64] |= uint64(1) << (position % 64)
	return nil
}

func (w *Window) Reset() {
	clear(w.bits)
	w.highest, w.seen = 0, false
}
