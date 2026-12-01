//go:build !tamdebug

package wire

func checkBodyOverlap(dst, body []byte, offset int) {}
