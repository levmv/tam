//go:build tamdebug

package buffer

func (b Buffer) check() {
	if b.IsZero() || !b.slot.used.Load() || b.slot.generation.Load() != b.generation {
		panic("buffer: access through an invalid lease")
	}
}

func poison(data []byte) {
	for i := range data {
		data[i] = 0xa5
	}
}
