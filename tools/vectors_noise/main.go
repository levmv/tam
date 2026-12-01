// Command vectors_noise generates test-only IK fixtures independently of flynn/noise.
// It uses library primitives and the IK transcript from the Noise specification.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"os"

	"golang.org/x/crypto/blake2s"
)

type transcript struct {
	Init, Resp, Hash, ForwardKey, ReverseKey []byte
}

func hash256(data []byte) []byte {
	h := blake2s.Sum256(data)
	return h[:]
}

func hkdf(ck, input []byte) ([]byte, []byte) {
	newHash := func() hash.Hash { h, _ := blake2s.New256(nil); return h }
	mac := hmac.New(newHash, ck)
	mac.Write(input)
	temp := mac.Sum(nil)
	mac = hmac.New(newHash, temp)
	mac.Write([]byte{1})
	first := mac.Sum(nil)
	mac = hmac.New(newHash, temp)
	mac.Write(first)
	mac.Write([]byte{2})
	return first, mac.Sum(nil)
}

func public(private []byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}

func dh(private, peer []byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		panic(err)
	}
	p, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		panic(err)
	}
	shared, err := k.ECDH(p)
	if err != nil {
		panic(err)
	}
	return shared
}

func seal(key []byte, counter uint64, aad, plain []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], counter)
	return a.Seal(nil, nonce[:], plain, aad)
}

func referenceIK(si, sr, ei, er, prologue, initPayload, respPayload []byte) transcript {
	const name = "Noise_IK_25519_AESGCM_BLAKE2s"
	h := make([]byte, 32)
	if len(name) > len(h) {
		h = hash256([]byte(name))
	} else {
		copy(h, name)
	}
	ck := append([]byte(nil), h...)
	mixHash := func(data []byte) { h = hash256(append(append([]byte(nil), h...), data...)) }
	var key []byte
	var nonce uint64
	mixKey := func(data []byte) { ck, key = hkdf(ck, data); nonce = 0 }
	encrypt := func(data []byte) []byte {
		out := seal(key, nonce, h, data)
		nonce++
		mixHash(out)
		return out
	}
	mixHash(prologue)
	mixHash(public(sr))
	first := append([]byte(nil), public(ei)...)
	mixHash(first)
	mixKey(dh(ei, public(sr)))
	first = append(first, encrypt(public(si))...)
	mixKey(dh(si, public(sr)))
	first = append(first, encrypt(initPayload)...)
	second := append([]byte(nil), public(er)...)
	mixHash(second)
	mixKey(dh(er, public(ei)))
	mixKey(dh(er, public(si)))
	second = append(second, encrypt(respPayload)...)
	forward, reverse := hkdf(ck, nil)
	return transcript{first, second, h, forward, reverse}
}

type transport struct {
	Direction  string `json:"direction"`
	Counter    uint64 `json:"counter"`
	AAD        string `json:"aad"`
	Plaintext  string `json:"plaintext"`
	Ciphertext string `json:"ciphertext"`
}

type vector struct {
	Name               string      `json:"name"`
	Layer              uint8       `json:"layer"`
	InitiatorID        uint8       `json:"initiator_id"`
	ResponderID        uint8       `json:"responder_id"`
	NetID              string      `json:"net_id"`
	InitiatorPrivate   string      `json:"initiator_private"`
	ResponderPrivate   string      `json:"responder_private"`
	InitiatorPublic    string      `json:"initiator_public"`
	ResponderPublic    string      `json:"responder_public"`
	InitiatorEphemeral string      `json:"initiator_ephemeral"`
	ResponderEphemeral string      `json:"responder_ephemeral"`
	Prologue           string      `json:"prologue"`
	InitPayload        string      `json:"init_payload"`
	RespPayload        string      `json:"resp_payload"`
	InitMessage        string      `json:"init_message"`
	RespMessage        string      `json:"resp_message"`
	HandshakeHash      string      `json:"handshake_hash"`
	ForwardKey         string      `json:"forward_key"`
	ReverseKey         string      `json:"reverse_key"`
	Transport          []transport `json:"transport"`
}

func seq(start, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(start + i)
	}
	return b
}

func makeVector(seed int, layer uint8) vector {
	si, sr := seq(seed, 32), seq(seed+32, 32)
	// Share static keys across layer fixtures, but give each layer fresh
	// ephemeral keys, as separate handshake attempts require.
	ephemeralStart := seed + 64
	if layer == 2 {
		ephemeralStart += 64
	}
	ei, er := seq(ephemeralStart, 32), seq(ephemeralStart+32, 32)
	netID := seq(seed, 16)
	prologue := append(append([]byte("tam\x00"), netID...), layer)
	initiator, responder := uint8(0), uint8(0)
	if layer == 2 {
		initiator, responder = 3, 4
		prologue = append(prologue, initiator, responder)
	}
	initPayload, respPayload := make([]byte, 20), make([]byte, 20)
	binary.LittleEndian.PutUint16(initPayload, 1)
	binary.LittleEndian.PutUint16(initPayload[2:], 1)
	binary.LittleEndian.PutUint32(initPayload[4:], 0x01020304)
	binary.LittleEndian.PutUint64(initPayload[8:], 7)
	binary.LittleEndian.PutUint32(initPayload[16:], 9)
	binary.LittleEndian.PutUint16(respPayload, 1)
	binary.LittleEndian.PutUint32(respPayload[4:], 0x05060708)
	binary.LittleEndian.PutUint32(respPayload[8:], 0x01020304)
	binary.LittleEndian.PutUint64(respPayload[12:], 11)
	r := referenceIK(si, sr, ei, er, prologue, initPayload, respPayload)
	h := hex.EncodeToString
	v := vector{
		Name: fmt.Sprintf("layer-%d-seed-%d", layer, seed), Layer: layer, InitiatorID: initiator, ResponderID: responder,
		NetID: h(netID), InitiatorPrivate: h(si), ResponderPrivate: h(sr), InitiatorPublic: h(public(si)), ResponderPublic: h(public(sr)),
		InitiatorEphemeral: h(ei), ResponderEphemeral: h(er), Prologue: h(prologue), InitPayload: h(initPayload), RespPayload: h(respPayload),
		InitMessage: h(r.Init), RespMessage: h(r.Resp), HandshakeHash: h(r.Hash), ForwardKey: h(r.ForwardKey), ReverseKey: h(r.ReverseKey),
	}
	for _, direction := range []string{"forward", "reverse"} {
		key := r.ForwardKey
		if direction == "reverse" {
			key = r.ReverseKey
		}
		for _, counter := range []uint64{0, 1, 9, 1<<28 - 1} {
			aad, plain := []byte("tam vector AAD"), seq(11, 64)
			v.Transport = append(v.Transport, transport{direction, counter, h(aad), h(plain), h(seal(key, counter, aad, plain))})
		}
	}
	return v
}

func main() {
	file := struct {
		Version     int      `json:"version"`
		Description string   `json:"description"`
		Vectors     []vector `json:"vectors"`
	}{Version: 1, Description: "Public deterministic test keys only; generated independently of flynn/noise."}
	for _, seed := range []int{0, 17} {
		for _, layer := range []uint8{1, 2} {
			file.Vectors = append(file.Vectors, makeVector(seed, layer))
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
