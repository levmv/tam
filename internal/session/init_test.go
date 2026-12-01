package session

import (
	"encoding/binary"
	"testing"
)

func TestInitReplayBoundariesAndEpochs(t *testing.T) {
	var w InitReplay
	if w.Check(1, 100) != nil || w != (InitReplay{}) {
		t.Fatal("checking a fresh request changed state")
	}
	if err := w.Accept(1, 100); err != nil {
		t.Fatal(err)
	}
	for _, sequence := range []uint32{37, 99, 101} {
		if err := w.Accept(1, sequence); err != nil {
			t.Fatal(sequence, err)
		}
	}
	for _, test := range []struct {
		epoch uint64
		seq   uint32
		want  error
	}{
		{0, 102, ErrInitEpoch}, {1, 0, ErrInitSeq}, {1, 100, ErrDuplicate},
		{1, 37, ErrTooOld}, {1, 38, nil}, {2, 1, nil},
	} {
		before := w
		if err := w.Check(test.epoch, test.seq); err != test.want {
			t.Fatal(test, err)
		}
		if w != before {
			t.Fatal("check moved the replay window")
		}
	}
	if err := w.Accept(2, 1); err != nil {
		t.Fatal(err)
	}
	if err := w.Accept(1, ^uint32(0)); err != ErrInitEpoch {
		t.Fatal("old epoch returned", err)
	}
	if epoch, seq := w.Highest(); epoch != 2 || seq != 1 {
		t.Fatal("epoch replacement failed")
	}
	if err := w.Accept(2, 65); err != nil || w.seen != 1 {
		t.Fatal("64-position jump retained bits", err)
	}
	if err := w.Accept(2, ^uint32(0)); err != nil || w.seen != 1 {
		t.Fatal("large jump retained bits", err)
	}
}

func TestInitIssuerIndependentCountersAndReadmission(t *testing.T) {
	var issuer InitIssuer
	var counters [3][2]uint32
	next := func(peer, layer int, want uint32) {
		t.Helper()
		n, err := issuer.Next(counters[peer][layer])
		if err != nil || n != want {
			t.Fatalf("peer %d layer %d: %d %v", peer, layer, n, err)
		}
		counters[peer][layer] = n
	}
	next(0, 0, 1)
	next(1, 0, 2)
	next(2, 1, 3)
	next(0, 0, 2)
	next(1, 0, 3)
	for i := uint32(4); i <= 100; i++ {
		next(2, 1, i)
	}
	next(0, 0, 3)
	counters[0][0] = 0
	next(0, 0, 101)
	issuer.high = ^uint32(0)
	if _, err := issuer.Next(0); err != ErrInitSeq {
		t.Fatal("sequence wrapped")
	}
	if _, err := issuer.Next(1); err != ErrInitSeq {
		t.Fatal("exhaustion did not stop new attempts")
	}
}

func FuzzInitReplay(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0})
	f.Add(make([]byte, 24))
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > 8192 {
			return
		}
		var w InitReplay
		var epoch uint64
		var high uint32
		accepted := make(map[uint32]bool)
		for len(src) >= 12 {
			nextEpoch := binary.LittleEndian.Uint64(src[:8])
			seq := binary.LittleEndian.Uint32(src[8:12])
			src = src[12:]
			valid := nextEpoch != 0 && nextEpoch >= epoch && seq != 0
			if valid && nextEpoch == epoch {
				valid = !(high >= seq && high-seq >= 64) && !accepted[seq]
			}
			before := w
			if err := w.Check(nextEpoch, seq); (err == nil) != valid || w != before {
				t.Fatal("check diverged from set oracle")
			}
			err := w.Accept(nextEpoch, seq)
			if (err == nil) != valid {
				t.Fatal("accept diverged from set oracle")
			}
			if !valid {
				if w != before {
					t.Fatal("rejected sequence moved the window")
				}
				continue
			}
			if nextEpoch != epoch {
				clear(accepted)
				high = 0
			}
			epoch = nextEpoch
			high = max(high, seq)
			accepted[seq] = true
			for old := range accepted {
				if high-old >= 64 {
					delete(accepted, old)
				}
			}
			for back := uint32(0); back < 64 && back < high; back++ {
				candidate := high - back
				if err := w.Check(epoch, candidate); (err == nil) == accepted[candidate] {
					t.Fatal("window bitmap differs from accepted set")
				}
			}
		}
	})
}
