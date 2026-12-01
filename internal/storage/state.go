package storage

import (
	"encoding/binary"
	"errors"
	"io/fs"
	"os"

	"tam/internal/roster"
)

const (
	stateBytes    = 56
	revisionBytes = 40
	maxStateBytes = stateBytes + roster.MaxBranchHeads*revisionBytes
)

// State atomically pairs a target document with its recovery marker.
// The document must be durable before Save; PolicyPending stays set until
// kernel policy application completes. BootEpoch never decreases.
type State struct {
	BootEpoch     uint64
	Target        roster.Revision
	PolicyPending bool
	Branches      *roster.Branches
}

func (st State) retains(rev roster.Revision) bool {
	return st.Target == rev || st.Branches.Contains(rev)
}

func readState(files FS) (State, error) {
	f, err := files.Open("state", os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, ErrUninitialized
	}
	if err != nil {
		return State{}, err
	}
	state, err := decodeState(f)
	return state, errors.Join(err, f.Close())
}

// HasRosterTarget reports whether startup has a saved roster to recover.
func HasRosterTarget(files FS) (bool, error) {
	state, err := readState(files)
	if errors.Is(err, ErrUninitialized) {
		return false, nil
	}
	return err == nil && state.Target != (roster.Revision{}), err
}

func validState(st State) bool {
	if (st.Target.Version == 0) != (st.Target.Hash == (roster.Key{})) || st.Target.Version == 0 && (st.PolicyPending || st.Branches != nil) {
		return false
	}
	b := st.Branches
	if b == nil {
		return true
	}
	if len(b.Tips) == 0 || len(b.Tips) >= roster.MaxBranchHeads ||
		(b.Overflow.Version == 0) != (b.Overflow.Hash == (roster.Key{})) ||
		b.Overflow.Version != 0 && (len(b.Tips) != roster.MaxBranchHeads-1 || b.Overflow == st.Target) {
		return false
	}
	var prev roster.Revision
	for _, tip := range b.Tips {
		if tip.Version == 0 || tip.Hash == (roster.Key{}) || tip == st.Target || tip == b.Overflow || roster.CompareRevision(prev, tip) >= 0 {
			return false
		}
		prev = tip
	}
	return true
}

// State payload: BootEpoch:u64, target Version:u64, Hash[32], pending:u8,
// branch tip count:u8, overflow flag:u8, five zero bytes, then the tips.
// If present, the overflow revision follows the tips. The old fixed-size
// payload has zeroes in both flags and remains valid.
func replaceState(files FS, st State) (err error) {
	f, err := files.Open(".state.tmp", os.O_RDWR|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	var b [maxStateBytes]byte
	binary.LittleEndian.PutUint64(b[:8], st.BootEpoch)
	encodeRevision(b[8:], st.Target)
	if st.PolicyPending {
		b[48] = 1
	}
	end := stateBytes
	if branches := st.Branches; branches != nil {
		b[49] = byte(len(branches.Tips))
		for _, tip := range branches.Tips {
			encodeRevision(b[end:], tip)
			end += revisionBytes
		}
		if branches.Overflow.Version != 0 {
			b[50] = 1
			encodeRevision(b[end:], branches.Overflow)
			end += revisionBytes
		}
	}
	h := encodeRecord(stateRecord, int64(end), checksumBytes(b[:end]))
	if err = writeAt(f, h[:], 0); err != nil {
		return err
	}
	if err = writeAt(f, b[:end], recordHeader); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = files.Rename(".state.tmp", "state"); err != nil {
		return err
	}
	return files.SyncDir()
}

func decodeState(f File) (State, error) {
	end, err := f.Size()
	if err != nil {
		return State{}, err
	}
	n, torn, err := inspect(f, 0, end, maxStateBytes, stateRecord)
	if err != nil {
		return State{}, err
	}
	if torn || n < stateBytes || end != recordHeader+n {
		return State{}, ErrCorrupt
	}
	var b [maxStateBytes]byte
	if err := readAt(f, b[:n], recordHeader); err != nil {
		return State{}, err
	}
	for _, v := range b[51:stateBytes] {
		if v != 0 {
			return State{}, ErrCorrupt
		}
	}
	st := State{
		BootEpoch:     binary.LittleEndian.Uint64(b[:8]),
		Target:        decodeRevision(b[8:]),
		PolicyPending: b[48] == 1,
	}
	count, overflow := int(b[49]), int(b[50])
	if b[48] > 1 || overflow > 1 || count >= roster.MaxBranchHeads || int(n) != stateBytes+revisionBytes*(count+overflow) {
		return State{}, ErrCorrupt
	}
	if count+overflow != 0 {
		branches := &roster.Branches{Tips: make([]roster.Revision, count)}
		for i := range branches.Tips {
			branches.Tips[i] = decodeRevision(b[stateBytes+i*revisionBytes:])
		}
		if overflow != 0 {
			branches.Overflow = decodeRevision(b[stateBytes+count*revisionBytes:])
			if branches.Overflow.Version == 0 {
				return State{}, ErrCorrupt
			}
		}
		st.Branches = branches
	}
	if !validState(st) {
		return State{}, ErrCorrupt
	}
	return st, nil
}

func encodeRevision(b []byte, rev roster.Revision) {
	binary.LittleEndian.PutUint64(b[:8], rev.Version)
	copy(b[8:40], rev.Hash[:])
}

func decodeRevision(b []byte) roster.Revision {
	return roster.Revision{Version: binary.LittleEndian.Uint64(b[:8]), Hash: roster.Key(b[8:40])}
}
