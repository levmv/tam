package buffer

import (
	"bytes"
	"math"
	"runtime"
	"sync"
	"testing"
)

const testCapacity = 1348

func mustPanic(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("expected panic")
		}
	}()
	fn()
}

func TestBoundedLeases(t *testing.T) {
	p, err := NewPool(1, testCapacity)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := p.Acquire()
	if !ok {
		t.Fatal("empty new pool")
	}
	b = b.Window(testCapacity-3, 3)
	copy(b.Bytes(), []byte{1, 2, 3})
	if b.Len() != 3 || p.InUse() != 1 {
		t.Fatal("invalid lease accounting")
	}
	if _, ok := p.Acquire(); ok {
		t.Fatal("pool grew beyond its budget")
	}
	mustPanic(t, func() { b.Window(testCapacity, 1) })
	mustPanic(t, func() { b.Window(-1, 0) })
	mustPanic(t, func() { b.Window(0, -1) })
	b.Release()
	mustPanic(t, b.Release)
	next, ok := p.Acquire()
	if !ok {
		t.Fatal("returned slot was not reused")
	}
	mustPanic(t, b.Release) // An old lease must not release a reused slot.
	if p.InUse() != 1 {
		t.Fatal("stale release damaged the current lease")
	}
	next.Release()
	if p.InUse() != 0 {
		t.Fatal("leaked lease")
	}
	var empty Buffer
	if empty.Bytes() != nil || !empty.IsZero() {
		t.Fatal("invalid empty buffer")
	}
	empty.Release()
	mustPanic(t, func() { empty.Window(0, 0) })
}

func TestInvalidPoolBudgets(t *testing.T) {
	for _, tc := range []struct{ count, size int }{
		{-1, 1}, {0, 1}, {MaxBuffers + 1, 1}, {math.MaxInt, 1},
		{1, -1}, {1, 0}, {0, 0},
		{2, math.MaxInt/2 + 1},
		{3, math.MaxInt/3 + 1},
		{MaxBuffers, math.MaxInt/MaxBuffers + 1},
	} {
		if p, err := NewPool(tc.count, tc.size); p != nil || err != ErrSize {
			t.Errorf("NewPool(%d, %d) = (%v, %v), want (nil, ErrSize)", tc.count, tc.size, p, err)
		}
	}
}

func TestSlotBoundaries(t *testing.T) {
	for _, size := range []int{1, 17, testCapacity, 4096} {
		p, err := NewPool(3, size)
		if err != nil {
			t.Fatal(err)
		}
		var leases [3]Buffer
		for i := range leases {
			b, ok := p.Acquire()
			if !ok {
				t.Fatal("new pool had fewer slots than requested")
			}
			if b.Len() != 0 || len(b.Bytes()) != 0 || cap(b.Bytes()) != size {
				t.Fatalf("new lease did not expose an empty view of capacity %d", size)
			}
			leases[i] = b.Window(0, size)
			copy(leases[i].Bytes(), bytes.Repeat([]byte{byte(i + 1)}, size))
		}
		for _, b := range leases {
			for _, offset := range []int{0, size / 2, size} {
				view := b.Window(offset, size-offset).Bytes()
				if len(view) != size-offset || cap(view) != size-offset {
					t.Fatalf("size %d offset %d exposed bytes outside its slot", size, offset)
				}
				mustPanic(t, func() { _ = view[:len(view)+1] })
				grown := append(view, 0xee)
				grown[0] ^= 0xff
				for i, other := range leases {
					if !bytes.Equal(other.Bytes(), bytes.Repeat([]byte{byte(i + 1)}, size)) {
						t.Fatalf("append escaped a slot of size %d", size)
					}
				}
			}
			mustPanic(t, func() { b.Window(size, 1) })
			mustPanic(t, func() { b.Window(size+1, 0) })
			mustPanic(t, func() { b.Window(math.MaxInt, 1) })
			mustPanic(t, func() { b.Window(1, math.MaxInt) })
		}
		for _, b := range leases {
			b.Release()
		}
		if p.InUse() != 0 {
			t.Fatal("boundary checks leaked leases")
		}
	}
}

func TestPoolsHaveIndependentSlotSizes(t *testing.T) {
	small, _ := NewPool(1, 1)
	large, _ := NewPool(1, 4096)
	a, _ := small.Acquire()
	b, _ := large.Acquire()
	defer a.Release()
	defer b.Release()
	mustPanic(t, func() { a.Window(0, 2) })
	if view := b.Window(4095, 1).Bytes(); len(view) != 1 || cap(view) != 1 {
		t.Fatal("another pool changed the slot size")
	}
}

func TestPoolConcurrentAdapters(t *testing.T) {
	p, _ := NewPool(16, testCapacity)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				for {
					b, ok := p.Acquire()
					if !ok {
						runtime.Gosched()
						continue
					}
					b = b.Window(0, 1)
					b.Bytes()[0] = 42
					b.Release()
					break
				}
			}
		})
	}
	wg.Wait()
	if p.InUse() != 0 {
		t.Fatal("concurrent adapters leaked buffers")
	}
}

func TestWindowUsesStorageOffset(t *testing.T) {
	p, _ := NewPool(1, testCapacity)
	b, _ := p.Acquire()
	defer b.Release()
	full := b.Window(0, testCapacity).Bytes()
	view := b.Window(16, 100).Window(8, 92)
	view.Bytes()[0] = 42
	if len(view.Bytes()) != 92 || &view.Bytes()[0] != &full[8] || full[8] != 42 {
		t.Fatal("window offset was not relative to the underlying storage")
	}
}

func TestPoolSteadyStateAllocations(t *testing.T) {
	for _, size := range []int{17, testCapacity, 4096} {
		p, _ := NewPool(2, size)
		if got := testing.AllocsPerRun(1000, func() {
			b, ok := p.Acquire()
			if !ok {
				t.Fatal("unexpected pool exhaustion")
			}
			b = b.Window(size/3, size-size/3)
			b.Bytes()[0] = 1
			b.Release()
		}); got != 0 {
			t.Fatalf("size %d: %.2f allocations per lease, want zero", size, got)
		}
	}
}
