// Command vectors_roster generates public test fixtures without importing the
// production keys/roster packages or flynn/noise. Primitives remain library code.
package main

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"os"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

func sequence(start, count int) []byte {
	b := make([]byte, count)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}
func public(private []byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}
func hkdf(newHash func() hash.Hash, secret, salt, info []byte) ([]byte, []byte) {
	mac := hmac.New(newHash, salt)
	mac.Write(secret)
	prk := mac.Sum(nil)
	mac = hmac.New(newHash, prk)
	mac.Write(info)
	mac.Write([]byte{1})
	first := mac.Sum(nil)
	mac = hmac.New(newHash, prk)
	mac.Write(first)
	mac.Write(info)
	mac.Write([]byte{2})
	return first, mac.Sum(nil)
}
func derive(secret []byte, label string) []byte {
	key, _ := hkdf(sha256.New, secret, nil, []byte(label))
	return key
}
func hashBytes(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
func hashB2(b []byte) []byte    { h := blake2s.Sum256(b); return h[:] }
func seal(key, aad, plain []byte) []byte {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return aead.Seal(nil, make([]byte, 12), plain, aad)
}

// referenceN follows the N premessage and e/es tokens, rather than delegating
// to the handshake implementation under test.
func referenceN(private, ephemeral, context, sectionKey []byte) []byte {
	name := []byte("Noise_N_25519_ChaChaPoly_BLAKE2s")
	h := make([]byte, 32)
	if len(name) > len(h) {
		h = hashB2(name)
	} else {
		copy(h, name)
	}
	ck := append([]byte(nil), h...)
	mixHash := func(b []byte) { h = hashB2(append(append([]byte(nil), h...), b...)) }
	remote := public(private)
	mixHash(context)
	mixHash(remote)
	e := public(ephemeral)
	mixHash(e)
	local, _ := ecdh.X25519().NewPrivateKey(ephemeral)
	peer, _ := ecdh.X25519().NewPublicKey(remote)
	shared, err := local.ECDH(peer)
	if err != nil {
		panic(err)
	}
	newHash := func() hash.Hash { h, _ := blake2s.New256(nil); return h }
	_, key := hkdf(newHash, shared, ck, nil)
	return append(e, seal(key, h, sectionKey)...)
}

type keyVector struct {
	NodeSecret     string `json:"node_secret"`
	NetSecret      string `json:"net_secret"`
	NodeDHPrivate  string `json:"node_dh_private"`
	NodeDHPublic   string `json:"node_dh_public"`
	NodeSignSeed   string `json:"node_sign_seed"`
	NodeSignPublic string `json:"node_sign_public"`
	NetSignSeed    string `json:"net_sign_seed"`
	NetPublic      string `json:"net_public"`
	AdminPrivate   string `json:"admin_private"`
	AdminPublic    string `json:"admin_public"`
	NetID          string `json:"net_id"`
}

func makeKeys(seed int) keyVector {
	node, network := sequence(seed, 32), sequence(seed+32, 32)
	dh, sign := derive(node, "tam/node/x25519/v1"), derive(node, "tam/node/ed25519/v1")
	netSign, admin := derive(network, "tam/net/ed25519/v1"), derive(network, "tam/net/admin-x25519/v1")
	netPublic := ed25519.NewKeyFromSeed(netSign)[32:]
	id := hashBytes(append([]byte("tam/netid\x00"), netPublic...))[:16]
	h := hex.EncodeToString
	return keyVector{h(node), h(network), h(dh), h(public(dh)), h(sign), h(ed25519.NewKeyFromSeed(sign)[32:]), h(netSign), h(netPublic), h(admin), h(public(admin)), h(id)}
}

type sectionVector struct {
	Name           string `json:"name"`
	Recipient      uint8  `json:"recipient"`
	Type           uint8  `json:"section_type"`
	PayloadVersion uint16 `json:"payload_version"`
	RosterVersion  uint64 `json:"roster_version"`
	PlainLength    int    `json:"plain_length"`
	Private        string `json:"private"`
	Public         string `json:"public"`
	NetID          string `json:"net_id"`
	KeyHash        string `json:"key_hash"`
	SectionKey     string `json:"section_key"`
	Ephemeral      string `json:"ephemeral"`
	Context        string `json:"context"`
	WrappedKey     string `json:"wrapped_key"`
	CipherHash     string `json:"cipher_hash"`
	Ciphertext     string `json:"ciphertext,omitempty"`
}

func sectionContext(netID []byte, version uint64, recipient uint8, public []byte, typ uint8, payload uint16, length uint32) []byte {
	b := append([]byte("tam/roster-sec\x00"), netID...)
	b = binary.LittleEndian.AppendUint16(b, 2)
	b = binary.LittleEndian.AppendUint64(b, version)
	b = append(b, recipient)
	b = append(b, hashBytes(public)...)
	b = append(b, typ)
	b = binary.LittleEndian.AppendUint16(b, payload)
	return binary.LittleEndian.AppendUint32(b, length)
}

// Seed identifies the fixture, not the section type: multiple views still need
// distinct one-use keys and ephemeral inputs, even with different contexts.
func makeSection(name string, recipient, typ uint8, count, seed int) sectionVector {
	private, ephemeral, key := sequence(71+seed, 32), sequence(111+seed, 32), sequence(151+seed, 32)
	pub, id := public(private), sequence(191, 16)
	context := sectionContext(id, 7, recipient, pub, typ, 1, uint32(count))
	plain := make([]byte, count)
	for i := range plain {
		plain[i] = byte(i*17 + 3)
	}
	wrapped := referenceN(private, ephemeral, context, key)
	ciphertext := seal(key, context, plain)
	h := hex.EncodeToString
	v := sectionVector{Name: name, Recipient: recipient, Type: typ, PayloadVersion: 1, RosterVersion: 7, PlainLength: count,
		Private: h(private), Public: h(pub), NetID: h(id), KeyHash: h(hashBytes(pub)), SectionKey: h(key), Ephemeral: h(ephemeral), Context: h(context), WrappedKey: h(wrapped), CipherHash: h(hashBytes(ciphertext))}
	if count < 1024 {
		v.Ciphertext = h(ciphertext)
	}
	return v
}

func main() {
	file := struct {
		Version     int             `json:"version"`
		Description string          `json:"description"`
		Keys        []keyVector     `json:"keys"`
		Sections    []sectionVector `json:"sections"`
	}{Version: 1, Description: "Public deterministic test secrets only; independent HKDF and Noise N transcript."}
	for _, seed := range []int{0, 17} {
		file.Keys = append(file.Keys, makeKeys(seed))
	}
	file.Sections = []sectionVector{makeSection("view-one-byte", 1, 1, 1, 1), makeSection("source-over-noise-limit", 0, 3, 65537, 3), makeSection("optional-module", 2, 2, 97, 2), makeSection("view-maximum", 3, 1, 32<<20, 4)}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(file); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
