package noise

import (
	"bytes"
	"crypto/ecdh"
	"io"

	flynn "github.com/flynn/noise"
)

const WrappedKeySize = 80

var rosterSuite = flynn.NewCipherSuite(flynn.DH25519, flynn.CipherChaChaPoly, flynn.HashBLAKE2s)

// WrapKey encrypts a single 32-byte section key with Noise N. The environment
// supplies fresh ephemeral entropy; the resulting Split states are discarded.
func WrapKey(random io.Reader, peer [32]byte, prologue []byte, key [32]byte) ([WrappedKeySize]byte, error) {
	defer clear(key[:])
	if random == nil {
		return [WrappedKeySize]byte{}, ErrRandom
	}
	state, err := flynn.NewHandshakeState(flynn.Config{
		CipherSuite: rosterSuite,
		Pattern:     flynn.HandshakeN,
		Initiator:   true,
		Random:      random,
		PeerStatic:  peer[:],
		Prologue:    prologue,
	})
	if err != nil {
		return [WrappedKeySize]byte{}, err
	}
	var out [WrappedKeySize]byte
	message, _, _, err := state.WriteMessage(out[:0], key[:])
	if err != nil {
		return [WrappedKeySize]byte{}, err
	}
	if len(message) != len(out) {
		return [WrappedKeySize]byte{}, ErrSize
	}
	return out, nil
}

// UnwrapKey opens an 80-byte Noise N message using the recipient's X25519
// private key and the expected section prologue. An error returns a zero key.
func UnwrapKey(private [32]byte, prologue, message []byte) ([32]byte, error) {
	// The library's StaticKeypair.Private slice refers to this local array.
	defer clear(private[:])
	if len(message) != WrappedKeySize {
		return [32]byte{}, ErrSize
	}
	key, _ := ecdh.X25519().NewPrivateKey(private[:]) // Fixed length cannot fail.
	state, err := flynn.NewHandshakeState(flynn.Config{
		CipherSuite:   rosterSuite,
		Pattern:       flynn.HandshakeN,
		Random:        bytes.NewReader(nil),
		Prologue:      prologue,
		StaticKeypair: flynn.DHKey{Private: private[:], Public: key.PublicKey().Bytes()},
	})
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	plain, _, _, err := state.ReadMessage(out[:0], message)
	if err != nil {
		clear(out[:])
		return [32]byte{}, err
	}
	if len(plain) != len(out) {
		clear(out[:])
		return [32]byte{}, ErrSize
	}
	return out, nil
}
