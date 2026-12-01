package admin

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"os"
	"testing"

	"tam/internal/keys"
)

func TestKeyEnvelopeVector(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/vectors/admin-key.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector map[string]string
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	decode := func(field string) []byte {
		t.Helper()
		raw, err := hex.DecodeString(vector[field])
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	secret := [32]byte(decode("net_secret"))
	password := decode("password_utf8")
	entropy := append(decode("salt"), decode("nonce")...)
	want := decode("envelope")
	key := keys.DeriveNetwork(secret)
	defer key.Close()
	pins := networkPins(key, netip.MustParsePrefix(vector["ipv4"]), netip.MustParsePrefix(vector["ipv6"]))
	got, err := Seal(secret, pins, password, bytes.NewReader(entropy))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("envelope differs from independent vector: %v", err)
	}
	unlocked, gotPins, err := Unlock(want, password, UnlockMemory)
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	if gotPins.NetID != pins.NetID || gotPins.NetPublic != pins.NetPublic || gotPins.AdminPublic != pins.AdminPublic ||
		gotPins.IPv4 != pins.IPv4 || gotPins.IPv6 != pins.IPv6 {
		t.Fatal("unlocked the wrong network")
	}
	expectError := func(raw, password []byte, want error) {
		t.Helper()
		key, _, err := Unlock(raw, password, UnlockMemory)
		if key != nil {
			key.Close()
		}
		if key != nil || !errors.Is(err, want) {
			t.Fatalf("unlock: got %v, want %v", err, want)
		}
	}
	expectError(want[:len(want)-1], password, ErrFormat)
	expectError(want, []byte{0xff}, ErrPassword)
	bad := bytes.Clone(want)
	bad[20] = 0
	expectError(bad, password, ErrFormat)
	bad[20] = want[20]
	binary.LittleEndian.PutUint32(bad[12:16], maxMemory)
	expectError(bad, password, ErrMemory)
	copy(bad, want)
	bad[22] ^= 1 // A different valid /24 must fail authentication.
	expectError(bad, password, ErrAuthentication)
	normalized := bytes.Replace(password, []byte("e\u0301"), []byte("\u00e9"), 1)
	expectError(want, normalized, ErrAuthentication)
}
