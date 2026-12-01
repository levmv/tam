package main

import (
	"encoding/hex"
	"testing"
)

// Upstream vector: flynn/noise v1.1.0 vectors.txt, first unmodified
// Noise_IK_25519_AESGCM_BLAKE2s transcript (empty prologue and payloads).
func TestReferenceAgainstPublishedVector(t *testing.T) {
	r := referenceIK(seq(0, 32), seq(1, 32), seq(32, 32), seq(65, 32), nil, nil, nil)
	for _, tc := range []struct {
		got  []byte
		want string
	}{
		{r.Init, "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254bd4f4131b33d738f4a2a299ee097f618811345c8fa0eb3de9fe75154b23f79e215fc093d990c4fa35c77f418515fe85be7f82ea4475e5b11703a89b904e605aa"},
		{r.Resp, "64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d4846616d4da51a337934aee3e82bab0b7b1f3"},
		{seal(r.ForwardKey, 0, nil, []byte("yellowsubmarine")), "b57093f3d1261319399a1150d5a937f3ef1a27415d2f9581d3bc0143eedefe"},
		{seal(r.ReverseKey, 0, nil, []byte("submarineyellow")), "fe045568d1f521838b2eb348e07f26cd10332485732fb821ff8841ccc3b9d1"},
	} {
		if got := hex.EncodeToString(tc.got); got != tc.want {
			t.Fatalf("reference mismatch: got %s, want %s", got, tc.want)
		}
	}
}
