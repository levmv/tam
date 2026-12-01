package noise

import (
	"bytes"
	"crypto/ecdh"
	"fmt"
	"io"

	flynn "github.com/flynn/noise"

	"tam/internal/wire"
)

var ikSuite = flynn.NewCipherSuite(flynn.DH25519, flynn.CipherAESGCM, flynn.HashBLAKE2s)

// Config supplies the identity and randomness for one Noise IK attempt.
// Random must yield fresh ephemeral bytes for every attempt, including across
// layers: reusing those bytes with the same static keys can repeat transport
// keys. The prologue binds the transcript but does not change Noise's chaining key.
type Config struct {
	Context      Context
	Initiator    bool
	LocalPrivate [32]byte  // X25519 private key, not a NodeSecret seed.
	PeerPublic   [32]byte  // Required only for the initiator; zero for the responder.
	Random       io.Reader // Required; New rejects nil instead of using library randomness.
}

// Handshake runs the two IK messages. It authenticates the peer's static key and
// payload; the node engine checks membership, indices, epochs and policy before
// activating the resulting Keys. Session keys are not persisted across restart.
// The owner must Abort an attempt it abandons before completion.
type Handshake struct {
	noCopy       noCopy
	config       Config
	localPublic  [32]byte
	prologue     []byte
	state        *flynn.HandshakeState
	ephemeral    [32]byte
	firstPayload [20]byte
	peer         [32]byte
	peerSeen     bool
	binding      [32]byte
	phase        uint8
	failed       bool
}

func New(config Config) (*Handshake, error) {
	defer clear(config.LocalPrivate[:])
	if config.Random == nil {
		return nil, ErrRandom
	}
	p, err := config.Context.prologue()
	if err != nil {
		return nil, err
	}
	if (config.Initiator && config.PeerPublic == [32]byte{}) || (!config.Initiator && config.PeerPublic != [32]byte{}) {
		return nil, ErrPeer
	}
	private, err := ecdh.X25519().NewPrivateKey(config.LocalPrivate[:])
	if err != nil {
		return nil, err
	}
	h := &Handshake{config: config, prologue: p}
	copy(h.localPublic[:], private.PublicKey().Bytes())
	return h, nil
}

// restore initializes h.state or rebuilds it after a failed read. flynn/noise
// can change handshake state before detecting an invalid incoming message, so
// Read discards that state on error. Rebuilding lets a later valid message use
// the original transcript. For an initiator awaiting RESP, this replays INIT
// with the saved ephemeral bytes and payload without reading Config.Random.
func (h *Handshake) restore() error {
	if h.state != nil {
		return nil
	}
	config := flynn.Config{
		CipherSuite:   ikSuite,
		Pattern:       flynn.HandshakeIK,
		Initiator:     h.config.Initiator,
		Random:        bytes.NewReader(h.ephemeral[:]),
		Prologue:      h.prologue,
		StaticKeypair: flynn.DHKey{Private: h.config.LocalPrivate[:], Public: h.localPublic[:]},
	}
	if h.config.Initiator {
		config.PeerStatic = h.config.PeerPublic[:]
	}
	state, err := flynn.NewHandshakeState(config)
	if err != nil {
		return err
	}
	if h.config.Initiator && h.phase == 1 {
		var first [wire.NoiseInitSize]byte
		if _, _, _, err := state.WriteMessage(first[:0], h.firstPayload[:]); err != nil {
			return err
		}
	}
	h.state = state
	return nil
}

// Write appends the peer's outgoing IK message to out: INIT for an initiator,
// RESP for a responder. Payload must contain exactly 20 bytes; the node/wire
// layer validates its fields and envelope indices.
//
// Each peer writes one message per attempt. Retransmissions resend the saved
// message. Payload length and output capacity errors leave the attempt unchanged.
// Otherwise Write reads 32 random bytes for the ephemeral key; any entropy or
// encryption error ends the attempt, even if only part of the entropy was read.
func (h *Handshake) Write(out, payload []byte) ([]byte, *Keys, error) {
	if h.failed || h.phase > 1 || (h.config.Initiator != (h.phase == 0)) {
		return nil, nil, ErrState
	}
	size := wire.NoiseInitSize
	if !h.config.Initiator {
		size = wire.NoiseRespSize
	}
	if len(payload) != 20 {
		return nil, nil, ErrSize
	}
	if cap(out)-len(out) < size {
		return nil, nil, ErrBuffer
	}
	var plain [20]byte
	copy(plain[:], payload)
	if _, err := io.ReadFull(h.config.Random, h.ephemeral[:]); err != nil {
		h.Abort()
		return nil, nil, fmt.Errorf("%w: ephemeral key: %w", ErrRandom, err)
	}
	if err := h.restore(); err != nil {
		h.Abort()
		return nil, nil, err
	}
	message, first, second, err := h.state.WriteMessage(out, plain[:])
	if err != nil {
		h.Abort()
		return nil, nil, err
	}
	if h.phase == 0 {
		h.firstPayload = plain
	}
	h.phase++
	if h.phase == 2 {
		return message, h.finish(first, second), nil
	}
	return message, nil, nil
}

// Read authenticates the next incoming IK message. A rejected message does not
// advance the attempt; a later candidate is checked against the original
// transcript. Read never consumes Config.Random, including when rebuilding state.
func (h *Handshake) Read(message []byte) ([20]byte, *Keys, error) {
	return h.ReadChecked(message, nil)
}

// ReadChecked additionally validates authenticated fields before committing the
// transcript or returning transport keys. check receives owned value copies and
// must not mutate the handshake. Rejection preserves the expected step, allowing
// a later valid envelope to carry the same Noise message without new entropy.
func (h *Handshake) ReadChecked(message []byte, check func([20]byte, [32]byte) error) ([20]byte, *Keys, error) {
	if h.failed || h.phase > 1 || (h.config.Initiator != (h.phase == 1)) {
		return [20]byte{}, nil, ErrState
	}
	size := wire.NoiseRespSize
	if !h.config.Initiator {
		size = wire.NoiseInitSize
	}
	if len(message) != size {
		return [20]byte{}, nil, ErrSize
	}
	if err := h.restore(); err != nil {
		return [20]byte{}, nil, err
	}
	var plain [20]byte
	payload, first, second, err := h.state.ReadMessage(plain[:0], message)
	if err != nil {
		h.state = nil
		return [20]byte{}, nil, err
	}
	if len(payload) != len(plain) {
		h.state = nil
		return [20]byte{}, nil, ErrSize
	}
	var peer [32]byte
	copy(peer[:], h.state.PeerStatic())
	if check != nil {
		if err := check(plain, peer); err != nil {
			h.state = nil
			return [20]byte{}, nil, err
		}
	}
	h.peer = peer
	h.peerSeen = true
	h.phase++
	if h.phase == 2 {
		return plain, h.finish(first, second), nil
	}
	return plain, nil, nil
}

func (h *Handshake) finish(first, second *flynn.CipherState) *Keys {
	copy(h.binding[:], h.state.ChannelBinding())
	keys := makeKeys(first, second, h.config.Context.Layer, h.config.Initiator)
	h.discardSecrets()
	return keys
}

// Abort ends an attempt and clears its owned private arrays. It is idempotent;
// later Read and Write calls return ErrState. Keys already returned by a
// completed handshake have independent ownership and remain usable.
func (h *Handshake) Abort() {
	h.failed = true
	h.discardSecrets()
}

func (h *Handshake) discardSecrets() {
	h.state, h.config.Random = nil, nil
	clear(h.ephemeral[:])
	clear(h.config.LocalPrivate[:])
	clear(h.firstPayload[:])
}

func (h *Handshake) PeerStatic() ([32]byte, bool) { return h.peer, h.peerSeen }

func (h *Handshake) Binding() ([32]byte, bool) {
	return h.binding, h.phase == 2 && !h.failed
}
