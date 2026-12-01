//go:build tamdebug

package buffer

import "testing"

func TestDebugPoisonAndStaleAccess(t *testing.T) {
	for _, size := range []int{1, 17, testCapacity, 4096} {
		p, _ := NewPool(1, size)
		b, _ := p.Acquire()
		b = b.Window(0, size)
		view := b.Bytes()
		for _, v := range view {
			if v != 0xa5 {
				t.Fatal("new buffer was not poisoned")
			}
		}
		clear(view)
		b = b.Window(0, min(size, 8))
		b.Release()
		for _, v := range view {
			if v != 0xa5 {
				t.Fatal("returned buffer was not poisoned")
			}
		}
		mustPanic(t, func() { b.Bytes() })
		mustPanic(t, func() { b.Window(0, 1) })

		next, _ := p.Acquire()
		mustPanic(t, func() { b.Bytes() })
		next.Release()
	}
}
