//go:build tamdebug

package wire

// checkBodyOverlap permits an in-place body only at its final output position.
// For overlapping byte ranges, at least one range contains the other's start.
func checkBodyOverlap(dst, body []byte, offset int) {
	if len(body) == 0 || &dst[offset] == &body[0] {
		return
	}
	for i := range dst {
		if &dst[i] == &body[0] {
			panic("wire: unsupported body overlap")
		}
	}
	for i := range body {
		if &body[i] == &dst[0] {
			panic("wire: unsupported body overlap")
		}
	}
}
