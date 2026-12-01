package session

import (
	"encoding/binary"
	"fmt"
	"testing"
)

func TestWindowBoundaries(t *testing.T) {
	for _, size := range []int{InitWindow, LinkWindow, E2EWindow} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			w, err := NewWindow(size)
			if err != nil {
				t.Fatal(err)
			}
			for i := uint64(0); i < uint64(size)*3; i++ {
				if err := w.Accept(i); err != nil {
					t.Fatal(i, err)
				}
				low := uint64(0)
				if i >= uint64(size) {
					low = i - uint64(size) + 1
				}
				for _, old := range []uint64{low, i} {
					if err := w.Check(old); err != ErrDuplicate {
						t.Fatalf("H=%d, counter=%d: %v", i, old, err)
					}
				}
				if low > 0 && w.Check(low-1) != ErrTooOld {
					t.Fatalf("accepted counter below window at H=%d", i)
				}
			}
			w.Reset()
			if _, ok := w.Highest(); ok {
				t.Fatal("reset retained the high watermark")
			}
			for _, counter := range []uint64{uint64(size) - 1, 0, uint64(size) - 2} {
				if err := w.Accept(counter); err != nil {
					t.Fatalf("reordered counter %d: %v", counter, err)
				}
			}
			if err := w.Accept(uint64(size)*2 - 1); err != nil {
				t.Fatal(err)
			}
			if err := w.Check(uint64(size) - 1); err != ErrTooOld {
				t.Fatal("jump by exactly one window retained old counters")
			}
			if err := w.Accept(^uint64(0)); err != nil {
				t.Fatal(err)
			}
			if err := w.Accept(^uint64(0) - uint64(size) + 1); err != nil {
				t.Fatal(err)
			}
			if err := w.Check(^uint64(0) - uint64(size)); err != ErrTooOld {
				t.Fatal("unsigned boundary admitted an old counter")
			}
		})
	}
	for _, size := range []int{-1, 0, 1, 63, 65, 1023, 1025, 16383, 16385} {
		if w, err := NewWindow(size); err != ErrWindow || w != nil {
			t.Fatalf("invalid window size %d: %v", size, err)
		}
	}
	var zero Window
	if zero.Check(0) != ErrWindow || zero.Accept(0) != ErrWindow {
		t.Fatal("unconfigured window accepted a counter")
	}
}

// The oracle keeps a set of full counters, independently of bitmap positions.
type replayModel struct {
	width   uint64
	highest uint64
	seen    bool
	values  map[uint64]bool
}

func (m *replayModel) check(counter uint64) error {
	if m.seen && counter <= m.highest && m.highest-counter >= m.width {
		return ErrTooOld
	}
	if m.values[counter] {
		return ErrDuplicate
	}
	return nil
}

func compareReplay(t testing.TB, size int, operations []byte) {
	t.Helper()
	w, err := NewWindow(size)
	if err != nil {
		t.Fatal(err)
	}
	m := replayModel{width: uint64(size), values: make(map[uint64]bool)}
	for len(operations) >= 9 {
		op, counter := operations[0]%3, binary.LittleEndian.Uint64(operations[1:9])
		operations = operations[9:]
		if op == 2 {
			w.Reset()
			m = replayModel{width: uint64(size), values: make(map[uint64]bool)}
		} else {
			want := m.check(counter)
			got := w.Check(counter)
			if op == 1 {
				got = w.Accept(counter)
				if want == nil {
					if !m.seen || counter > m.highest {
						m.highest, m.seen = counter, true
					}
					m.values[counter] = true
					for old := range m.values {
						if m.highest-old >= m.width {
							delete(m.values, old)
						}
					}
				}
			}
			if got != want {
				t.Fatalf("size=%d op=%d counter=%d: got %v, want %v", size, op, counter, got, want)
			}
		}
		if highest, seen := w.Highest(); highest != m.highest || seen != m.seen {
			t.Fatal("check/accept changed the wrong high watermark")
		}
	}
}

func TestWindowAgainstSetModel(t *testing.T) {
	for _, size := range []int{InitWindow, LinkWindow, E2EWindow} {
		var ops []byte
		for i := uint64(0); i < uint64(size)*3; i += 7 {
			for _, counter := range []uint64{i, i / 2, i, i + uint64(size) - 1} {
				ops = append(ops, 1)
				ops = binary.LittleEndian.AppendUint64(ops, counter)
			}
		}
		compareReplay(t, size, ops)
	}
}

func FuzzReplayWindow(f *testing.F) {
	var seed []byte
	for _, counter := range []uint64{0, 63, 1, 64, 0, 65, 1023, 1024, 16383, 16384, ^uint64(0)} {
		seed = append(seed, 1)
		seed = binary.LittleEndian.AppendUint64(seed, counter)
	}
	for _, size := range []uint8{0, 1, 2} {
		f.Add(seed, size)
	}
	f.Fuzz(func(t *testing.T, ops []byte, selector uint8) {
		if len(ops) > 4096 {
			return
		}
		size := []int{InitWindow, LinkWindow, E2EWindow}[selector%3]
		compareReplay(t, size, ops)
	})
}
