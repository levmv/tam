package routing

import (
	"bytes"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"testing"

	"tam/internal/keys"
	"tam/internal/wire"
)

func unhex(t *testing.T, input string) []byte {
	t.Helper()
	p, err := hex.DecodeString(input)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSignedLSAVectors(t *testing.T) {
	src, err := os.ReadFile("../../testdata/vectors/lsa.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Version int    `json:"version"`
		Secret  string `json:"node_secret"`
		NetID   string `json:"net_id"`
		Public  string `json:"sign_public"`
		Vectors []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(src, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.Version != 1 || len(fixture.Vectors) != 3 {
		t.Fatal("unexpected LSA fixture format")
	}
	network := [16]byte(unhex(t, fixture.NetID))
	public := [32]byte(unhex(t, fixture.Public))
	key := keys.DeriveNode([32]byte(unhex(t, fixture.Secret)))
	defer key.Close()
	if key.SignPublic() != public {
		t.Fatal("incorrect public key")
	}
	keyFor := func(origin uint8) ([32]byte, bool) { return public, origin == 7 }
	for _, vector := range fixture.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			raw := unhex(t, vector.Hex)
			lsa, err := VerifyLSA(raw, network, keyFor)
			if err != nil {
				t.Fatal(err)
			}
			lsa.Signature = [wire.LSASignatureSize]byte{}
			var out [wire.MaxLSASize]byte
			n, err := SignLSA(out[:], lsa, network, key)
			if err != nil || !bytes.Equal(out[:n], raw) {
				t.Fatalf("signature differs from OpenSSL vector: %v", err)
			}
			wrongNetwork := network
			wrongNetwork[15] ^= 1
			if _, err = VerifyLSA(raw, wrongNetwork, keyFor); err != ErrSignature {
				t.Fatalf("accepted another network: %v", err)
			}
			wrongPublic := public
			wrongPublic[31] ^= 1
			if _, err = VerifyLSA(raw, network, func(origin uint8) ([32]byte, bool) { return wrongPublic, origin == 7 }); err != ErrSignature {
				t.Fatalf("accepted a different author key: %v", err)
			}
			if _, err = VerifyLSA(raw, network, func(uint8) ([32]byte, bool) { return public, false }); err != ErrLSAAuthor {
				t.Fatalf("accepted a denied author with a valid signature: %v", err)
			}
			if vector.Name == "neighbors" {
				changed := bytes.Clone(raw)
				for i := range changed {
					changed[i] ^= 1
					if _, err = VerifyLSA(changed, network, keyFor); err == nil {
						t.Fatalf("accepted mutation at offset %d", i)
					}
					changed[i] ^= 1
				}
			}
		})
	}
}

func TestSignLSALeavesOutputOnFailure(t *testing.T) {
	lsa := wire.LSA{Origin: 1, RosterVersion: 1, RosterHash: [32]byte{1}, BootEpoch: 1}
	key := keys.DeriveNode([32]byte{1})
	before := bytes.Repeat([]byte{0xab}, wire.MaxLSASize)
	dst := bytes.Clone(before)
	if n, err := SignLSA(dst[:1], lsa, [16]byte{}, key); n != 0 || err != wire.ErrSize || !bytes.Equal(dst, before) {
		t.Fatalf("short buffer: n=%d err=%v changed=%t", n, err, !bytes.Equal(dst, before))
	}
	key.Close()
	if n, err := SignLSA(dst, lsa, [16]byte{}, key); n != 0 || !errors.Is(err, keys.ErrClosed) || !bytes.Equal(dst, before) {
		t.Fatalf("closed key: n=%d err=%v changed=%t", n, err, !bytes.Equal(dst, before))
	}
}
