//go:build !tamdebug

package buffer

func (b Buffer) check()  {}
func poison(data []byte) {}
