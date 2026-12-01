package roster

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"os"
	"testing"

	"tam/internal/session/noise"
)

type sectionVector struct {
	Name           string `json:"name"`
	Recipient      uint8  `json:"recipient"`
	Type           uint8  `json:"section_type"`
	PayloadVersion uint16 `json:"payload_version"`
	Version        uint64 `json:"roster_version"`
	PlainLength    uint32 `json:"plain_length"`
	Private        string `json:"private"`
	Public         string `json:"public"`
	NetID          string `json:"net_id"`
	KeyHash        string `json:"key_hash"`
	SectionKey     string `json:"section_key"`
	Ephemeral      string `json:"ephemeral"`
	Context        string `json:"context"`
	WrappedKey     string `json:"wrapped_key"`
	CipherHash     string `json:"cipher_hash"`
	Ciphertext     string `json:"ciphertext"`
}

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cryptoVectors(t testing.TB) []sectionVector {
	t.Helper()
	data, err := os.ReadFile("../../testdata/vectors/roster-crypto.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version  int             `json:"version"`
		Sections []sectionVector `json:"sections"`
	}
	if err := json.Unmarshal(data, &file); err != nil || file.Version != 1 || len(file.Sections) != 4 {
		t.Fatalf("invalid section vectors: %v", err)
	}
	return file.Sections
}

func vectorContext(t testing.TB, v sectionVector) Context {
	return Context{NetID: NetID(unhex(t, v.NetID)), Format: FormatVersion, Version: v.Version,
		Descriptor: Descriptor{Recipient: v.Recipient, KeyHash: Key(unhex(t, v.KeyHash)), Type: v.Type, PayloadVersion: v.PayloadVersion, PlainLength: v.PlainLength}}
}

func patterned(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*17 + 3)
	}
	return b
}

func TestIndependentSectionVectors(t *testing.T) {
	keys, ephemerals := make(map[string]bool), make(map[string]bool)
	for _, v := range cryptoVectors(t) {
		if keys[v.SectionKey] || ephemerals[v.Ephemeral] {
			t.Fatal("section vectors reused one-use key material")
		}
		keys[v.SectionKey], ephemerals[v.Ephemeral] = true, true
		t.Run(v.Name, func(t *testing.T) {
			context := vectorContext(t, v)
			limits := DefaultLimits()
			limits.View = MaxViewBytes // Exercise the container ceiling independently of the default own-view budget.
			aad, err := context.Bytes(limits)
			if err != nil || !bytes.Equal(aad[:], unhex(t, v.Context)) {
				t.Fatal("context bytes differ from independent layout")
			}
			random := bytes.NewReader(append(unhex(t, v.SectionKey), unhex(t, v.Ephemeral)...))
			plain := patterned(int(v.PlainLength))
			section, err := SealSection(context, Key(unhex(t, v.Public)), plain, random, limits)
			if err != nil {
				t.Fatal(err)
			}
			if random.Len() != 0 || section.WrappedKey != WrappedKey(unhex(t, v.WrappedKey)) {
				t.Fatal("Noise N output or entropy consumption mismatch")
			}
			hash := sha256.Sum256(section.Ciphertext)
			if hex.EncodeToString(hash[:]) != v.CipherHash || v.Ciphertext != "" && !bytes.Equal(section.Ciphertext, unhex(t, v.Ciphertext)) {
				t.Fatal("section ciphertext differs from independent reference")
			}
			opened, err := OpenSection(context, section, [32]byte(unhex(t, v.Private)), limits)
			if err != nil || !bytes.Equal(opened, plain) {
				t.Fatalf("section open failed: %v", err)
			}
		})
	}
}

func smallSection(t testing.TB) (Context, Section, [32]byte) {
	t.Helper()
	v := cryptoVectors(t)[0]
	context := vectorContext(t, v)
	return context, Section{Descriptor: context.Descriptor, WrappedKey: WrappedKey(unhex(t, v.WrappedKey)), Ciphertext: Ciphertext(unhex(t, v.Ciphertext))}, [32]byte(unhex(t, v.Private))
}

func TestEverySectionContextByteIsAuthenticated(t *testing.T) {
	context, section, private := smallSection(t)
	aad, _ := context.Bytes(DefaultLimits())
	for at := range aad {
		mutated := aad
		mutated[at] ^= 1
		if _, err := noise.UnwrapKey(private, mutated[:], section.WrappedKey[:]); err == nil {
			t.Fatalf("unbound context byte %d", at)
		}
	}
}

func TestSectionCorruptionAndLimits(t *testing.T) {
	context, section, private := smallSection(t)
	limits := DefaultLimits()
	for _, mutate := range []func(*Section){
		func(s *Section) { s.WrappedKey[0] ^= 1 },
		func(s *Section) { s.WrappedKey[79] ^= 1 },
		func(s *Section) { s.Ciphertext = bytes.Clone(s.Ciphertext); s.Ciphertext[0] ^= 1 },
		func(s *Section) { s.Ciphertext = s.Ciphertext[:len(s.Ciphertext)-1] },
		func(s *Section) { s.Ciphertext = append(bytes.Clone(s.Ciphertext), 0) },
	} {
		bad := section
		mutate(&bad)
		if _, err := OpenSection(context, bad, private, limits); err == nil {
			t.Fatal("corrupt section opened")
		}
	}
	wrong := private
	wrong[1] ^= 1
	if _, err := OpenSection(context, section, wrong, limits); err == nil {
		t.Fatal("wrong recipient opened section")
	}
	for _, length := range []uint32{0, MaxViewBytes + 1, ^uint32(0)} {
		bad := context
		bad.PlainLength = length
		if _, err := OpenSection(bad, section, private, limits); err != ErrSize {
			t.Fatalf("invalid plaintext length accepted: %d, %v", length, err)
		}
	}
	for _, size := range []int{0, 31, 32, 63} {
		if _, err := SealSection(context, Key(unhex(t, cryptoVectors(t)[0].Public)), []byte{3}, bytes.NewReader(make([]byte, size)), limits); err == nil {
			t.Fatal("insufficient randomness accepted")
		}
	}
	if _, err := SealSection(context, Key(unhex(t, cryptoVectors(t)[0].Public)), []byte{3}, nil, limits); err != ErrRandom {
		t.Fatal("nil randomness accepted")
	}
	for _, size := range []int{0, 79, 81} {
		if _, err := noise.UnwrapKey(private, nil, make([]byte, size)); err == nil {
			t.Fatal("invalid WrappedKey length accepted")
		}
	}
}

func TestSectionVersionAndBodyAADBinding(t *testing.T) {
	context, section, private := smallSection(t)
	vector := cryptoVectors(t)[0]
	context.Version++
	section.Descriptor = context.Descriptor
	if _, err := OpenSection(context, section, private, DefaultLimits()); err == nil {
		t.Fatal("section from an old revision opened")
	}
	// Rewrap the same public test key under the new context. The old body tag
	// must still fail, proving that body AAD is bound independently of Noise N.
	aad, _ := context.Bytes(DefaultLimits())
	wrapped, err := noise.WrapKey(bytes.NewReader(unhex(t, vector.Ephemeral)), [32]byte(unhex(t, vector.Public)), aad[:], [32]byte(unhex(t, vector.SectionKey)))
	if err != nil {
		t.Fatal(err)
	}
	section.WrappedKey = WrappedKey(wrapped)
	if _, err := OpenSection(context, section, private, DefaultLimits()); err == nil {
		t.Fatal("body AAD ignored the revision")
	}
}
