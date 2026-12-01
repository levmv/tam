package session

import "errors"

var (
	ErrInitEpoch = errors.New("session: stale or zero boot epoch")
	ErrInitSeq   = errors.New("session: invalid or exhausted initiation sequence")
)

// InitReplay remembers the last 64 authenticated initiation numbers for one
// peer, network and layer. Listener and address candidates share this window.
// Check is read-only; Accept follows authentication, policy and budget checks
// in the same single-owner event. A rejected attempt never moves the window.
type InitReplay struct {
	epoch uint64
	high  uint32
	seen  uint64 // Bit zero represents high.
}

func (w *InitReplay) Check(epoch uint64, sequence uint32) error {
	if epoch == 0 || epoch < w.epoch {
		return ErrInitEpoch
	}
	if sequence == 0 {
		return ErrInitSeq
	}
	if epoch > w.epoch || sequence > w.high {
		return nil
	}
	distance := w.high - sequence
	if distance >= InitWindow {
		return ErrTooOld
	}
	if w.seen&(uint64(1)<<distance) != 0 {
		return ErrDuplicate
	}
	return nil
}

func (w *InitReplay) Accept(epoch uint64, sequence uint32) error {
	if err := w.Check(epoch, sequence); err != nil {
		return err
	}
	if epoch > w.epoch {
		w.epoch, w.high, w.seen = epoch, sequence, 1
	} else if sequence > w.high {
		// A jump by 64 or more clears every old position in the bitmap.
		w.seen = w.seen<<(sequence-w.high) | 1
		w.high = sequence
	} else {
		w.seen |= uint64(1) << (w.high - sequence)
	}
	return nil
}

func (w *InitReplay) Highest() (epoch uint64, sequence uint32) { return w.epoch, w.high }

// InitIssuer owns the high-water mark across all local per-peer/layer counters
// in one boot epoch. The caller retains each counter while its peer is admitted.
// Passing zero starts a newly created counter above every number ever issued,
// including numbers belonging to peers since removed. Existing counters advance
// independently. Once an increment cannot be issued, all new attempts stop.
type InitIssuer struct {
	high      uint32
	exhausted bool
}

func (i *InitIssuer) Next(previous uint32) (uint32, error) {
	if i.exhausted {
		return 0, ErrInitSeq
	}
	base := previous
	if base == 0 {
		base = i.high
	}
	if base == ^uint32(0) {
		i.exhausted = true
		return 0, ErrInitSeq
	}
	next := base + 1
	i.high = max(i.high, next)
	return next, nil
}
