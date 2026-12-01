// Package buffer provides bounded packet storage with generation-checked leases.
package buffer

import (
	"errors"
	"math"
	"sync"
	"sync/atomic"
)

const MaxBuffers = 4096

var ErrSize = errors.New("buffer: invalid pool size")

type slot struct {
	pool *Pool
	// Debug access checks read lease metadata without taking the pool mutex.
	generation atomic.Uint64
	used       atomic.Bool
	data       []byte
}

// Pool allocates a fixed number of packet slots at creation. Acquire and Release
// are safe for concurrent callers. Acquire returns false when all slots are
// leased; it neither grows the pool nor waits for a slot to be returned.
type Pool struct {
	mu    sync.Mutex
	slots []slot
	free  []*slot
}

// Buffer is a value handle for one leased pool slot. Its current owner may read
// or change Bytes without synchronization. Once an event or action accepts the
// Buffer, ownership transfers: the previous owner must stop using all handles
// and byte slices for that lease. Release returns the slot and ends the lease.
type Buffer struct {
	slot       *slot
	generation uint64
	offset     int
	length     int
}

// NewPool allocates count slots of size bytes from one backing array. Both
// arguments must be positive, count must not exceed MaxBuffers, and their
// product must fit in an int. Each slot's slice capacity is limited to size.
func NewPool(count, size int) (*Pool, error) {
	if count < 1 || count > MaxBuffers || size < 1 || size > math.MaxInt/count {
		return nil, ErrSize
	}
	data := make([]byte, count*size)
	poison(data)
	p := &Pool{slots: make([]slot, count), free: make([]*slot, count)}
	for i := range p.slots {
		p.slots[i].pool = p
		start, end := i*size, (i+1)*size
		p.slots[i].data = data[start:end:end]
		p.free[i] = &p.slots[i]
	}
	return p, nil
}

func (p *Pool) Acquire() (Buffer, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.free) == 0 {
		return Buffer{}, false
	}
	s := p.free[len(p.free)-1]
	p.free = p.free[:len(p.free)-1]
	generation := s.generation.Add(1)
	if generation == 0 {
		panic("buffer: lease generation exhausted")
	}
	s.used.Store(true)
	return Buffer{slot: s, generation: generation}, true
}

func (p *Pool) InUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.slots) - len(p.free)
}

// Capacity is the fixed number of packet slots.
func (p *Pool) Capacity() int { return len(p.slots) }

// BufferSize is the fixed byte capacity of every slot in this pool.
func (p *Pool) BufferSize() int {
	if len(p.slots) == 0 {
		return 0
	}
	return len(p.slots[0].data)
}

func (b Buffer) IsZero() bool { return b.slot == nil }
func (b Buffer) Len() int     { return b.length }

// Offset is the start of the current window within its slot.
func (b Buffer) Offset() int { return b.offset }

// Window returns a handle for the same lease covering [offset:offset+length].
// Offset is measured from the start of the pool slot, regardless of the current
// window. All handles share one lease; transferring or releasing any handle
// invalidates the previous owner's access through every handle and byte slice.
func (b Buffer) Window(offset, length int) Buffer {
	if b.IsZero() {
		panic("buffer: view of an empty lease")
	}
	b.check()
	capacity := len(b.slot.data)
	if offset < 0 || length < 0 || offset > capacity || length > capacity-offset {
		panic("buffer: view exceeds packet capacity")
	}
	b.offset, b.length = offset, length
	return b
}

func (b Buffer) Bytes() []byte {
	if b.IsZero() {
		return nil
	}
	b.check()
	return b.slot.data[b.offset : b.offset+b.length]
}

func (b Buffer) Release() {
	if b.IsZero() {
		return
	}
	p := b.slot.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if b.slot.generation.Load() != b.generation || !b.slot.used.Load() {
		panic("buffer: stale lease or double release")
	}
	poison(b.slot.data)
	b.slot.used.Store(false)
	p.free = append(p.free, b.slot)
}
