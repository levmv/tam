package wire

import "testing"

func TestProbeAbsentAddressReservedBytes(t *testing.T) {
	var encoded [ProbeHeaderSize]byte
	if _, err := EncodeProbe(encoded[:], Probe{ID: 1}, false); err != nil {
		t.Fatal(err)
	}
	for offset := 74; offset < 92; offset++ {
		bad := encoded
		bad[offset] = 1
		if _, err := DecodeProbe(bad[:], false); err != ErrReserved {
			t.Errorf("unused address byte %d: got %v, want ErrReserved", offset, err)
		}
	}
}
