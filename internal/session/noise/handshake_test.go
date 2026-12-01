package noise

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"io"
	"os"
	"testing"

	flynn "github.com/flynn/noise"
)

type transportVector struct {
	Direction  string `json:"direction"`
	Counter    uint64 `json:"counter"`
	AAD        string `json:"aad"`
	Plaintext  string `json:"plaintext"`
	Ciphertext string `json:"ciphertext"`
}

type ikVector struct {
	Name               string            `json:"name"`
	Layer              Layer             `json:"layer"`
	InitiatorID        uint8             `json:"initiator_id"`
	ResponderID        uint8             `json:"responder_id"`
	NetID              string            `json:"net_id"`
	InitiatorPrivate   string            `json:"initiator_private"`
	ResponderPrivate   string            `json:"responder_private"`
	InitiatorPublic    string            `json:"initiator_public"`
	ResponderPublic    string            `json:"responder_public"`
	InitiatorEphemeral string            `json:"initiator_ephemeral"`
	ResponderEphemeral string            `json:"responder_ephemeral"`
	Prologue           string            `json:"prologue"`
	InitPayload        string            `json:"init_payload"`
	RespPayload        string            `json:"resp_payload"`
	InitMessage        string            `json:"init_message"`
	RespMessage        string            `json:"resp_message"`
	HandshakeHash      string            `json:"handshake_hash"`
	ForwardKey         string            `json:"forward_key"`
	ReverseKey         string            `json:"reverse_key"`
	Transport          []transportVector `json:"transport"`
}

func hexBytes(t testing.TB, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vectors(t testing.TB) []ikVector {
	t.Helper()
	data, err := os.ReadFile("../../../testdata/vectors/noise-ik.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version int        `json:"version"`
		Vectors []ikVector `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil || file.Version != 1 || len(file.Vectors) != 4 {
		t.Fatalf("invalid IK vectors: %v", err)
	}
	return file.Vectors
}

func contextFor(t testing.TB, v ikVector) Context {
	return Context{NetID: [16]byte(hexBytes(t, v.NetID)), Layer: v.Layer, InitiatorID: v.InitiatorID, ResponderID: v.ResponderID}
}

func configFor(t testing.TB, v ikVector, initiator bool) Config {
	t.Helper()
	c := Config{Context: contextFor(t, v), Initiator: initiator}
	if initiator {
		c.LocalPrivate = [32]byte(hexBytes(t, v.InitiatorPrivate))
		c.PeerPublic = [32]byte(hexBytes(t, v.ResponderPublic))
		c.Random = bytes.NewReader(hexBytes(t, v.InitiatorEphemeral))
	} else {
		c.LocalPrivate = [32]byte(hexBytes(t, v.ResponderPrivate))
		c.Random = bytes.NewReader(hexBytes(t, v.ResponderEphemeral))
	}
	return c
}

func mustNew(t testing.TB, c Config) *Handshake {
	t.Helper()
	h, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func exchange(t testing.TB, v ikVector) (*Keys, *Keys) {
	t.Helper()
	i, r := mustNew(t, configFor(t, v, true)), mustNew(t, configFor(t, v, false))
	first, keys, err := i.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload))
	if err != nil || keys != nil || !bytes.Equal(first, hexBytes(t, v.InitMessage)) {
		t.Fatalf("INIT mismatch: %x, %v", first, err)
	}
	initPayload, keys, err := r.Read(first)
	if err != nil || keys != nil || !bytes.Equal(initPayload[:], hexBytes(t, v.InitPayload)) {
		t.Fatalf("INIT payload mismatch: %v", err)
	}
	if peer, ok := r.PeerStatic(); !ok || peer != [32]byte(hexBytes(t, v.InitiatorPublic)) {
		t.Fatal("responder did not authenticate the initiator's static key")
	}
	if _, ready := r.Binding(); ready {
		t.Fatal("responder completed before sending RESP")
	}
	second, kr, err := r.Write(make([]byte, 0, 68), hexBytes(t, v.RespPayload))
	if err != nil || kr == nil || !bytes.Equal(second, hexBytes(t, v.RespMessage)) {
		t.Fatalf("RESP mismatch: %x, %v", second, err)
	}
	respPayload, ki, err := i.Read(second)
	if err != nil || ki == nil || !bytes.Equal(respPayload[:], hexBytes(t, v.RespPayload)) {
		t.Fatalf("RESP payload mismatch: %v", err)
	}
	if peer, ok := i.PeerStatic(); !ok || peer != [32]byte(hexBytes(t, v.ResponderPublic)) {
		t.Fatal("initiator authenticated the wrong responder")
	}
	for _, h := range []*Handshake{i, r} {
		if binding, ok := h.Binding(); !ok || binding != [32]byte(hexBytes(t, v.HandshakeHash)) {
			t.Fatal("handshake hash mismatch")
		}
		if _, _, err := h.Write(make([]byte, 0, 116), make([]byte, 20)); err != ErrState {
			t.Fatal("completed handshake accepted another write")
		}
		if _, _, err := h.Read(first); err != ErrState {
			t.Fatal("completed handshake accepted another read")
		}
	}
	return ki, kr
}

func TestIKVectors(t *testing.T) {
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			p, err := contextFor(t, v).prologue()
			if err != nil || !bytes.Equal(p, hexBytes(t, v.Prologue)) {
				t.Fatal("prologue mismatch")
			}
			// Repeating the same seed must reproduce the complete transcript.
			for range 2 {
				i, r := exchange(t, v)
				for _, tv := range v.Transport {
					sender, receiver := i.Send, r.Receive
					if tv.Direction == "reverse" {
						sender, receiver = r.Send, i.Receive
					}
					// Jump directly to each vector's counter, including the last allowed one.
					sender.next = tv.Counter
					plain, aad := hexBytes(t, tv.Plaintext), hexBytes(t, tv.AAD)
					ct, err := sender.Seal(make([]byte, 0, len(plain)+16), tv.Counter, aad, plain)
					if err != nil || !bytes.Equal(ct, hexBytes(t, tv.Ciphertext)) {
						t.Fatalf("%s counter=%d ciphertext mismatch: %v", tv.Direction, tv.Counter, err)
					}
					got, err := receiver.Open(make([]byte, 0, len(plain)), tv.Counter, aad, ct)
					if err != nil || !bytes.Equal(got, plain) {
						t.Fatalf("transport plaintext mismatch: %v", err)
					}
				}
			}
		})
	}
}

func TestEveryPrologueByteIsBound(t *testing.T) {
	for _, v := range vectors(t)[:2] {
		p := hexBytes(t, v.Prologue)
		private := hexBytes(t, v.ResponderPrivate)
		key, err := ecdh.X25519().NewPrivateKey(private)
		if err != nil {
			t.Fatal(err)
		}
		for at := range p {
			mutated := bytes.Clone(p)
			mutated[at] ^= 1
			peer, err := flynn.NewHandshakeState(flynn.Config{
				CipherSuite: ikSuite, Pattern: flynn.HandshakeIK, Prologue: mutated,
				Random:        bytes.NewReader(hexBytes(t, v.ResponderEphemeral)),
				StaticKeypair: flynn.DHKey{Private: private, Public: key.PublicKey().Bytes()},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := peer.ReadMessage(nil, hexBytes(t, v.InitMessage)); err == nil {
				t.Fatalf("layer %d accepted modified prologue byte %d", v.Layer, at)
			}
		}
	}
}

func TestBadMessagesPreserveAttempt(t *testing.T) {
	v := vectors(t)[0]
	for _, initiator := range []bool{false, true} {
		for _, corruption := range []string{"short", "long", "ephemeral", "ciphertext", "tag"} {
			t.Run(corruption+map[bool]string{true: "/initiator", false: "/responder"}[initiator], func(t *testing.T) {
				c := configFor(t, v, initiator)
				rng := c.Random.(*bytes.Reader)
				h := mustNew(t, c)
				valid := hexBytes(t, v.InitMessage)
				if initiator {
					if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != nil {
						t.Fatal(err)
					}
					valid = hexBytes(t, v.RespMessage)
				}
				bad := bytes.Clone(valid)
				switch corruption {
				case "short":
					bad = bad[:len(bad)-1]
				case "long":
					bad = append(bad, 0)
				case "ephemeral":
					clear(bad[:32])
				case "ciphertext":
					bad[32] ^= 1
				case "tag":
					bad[len(bad)-1] ^= 1
				}
				remaining := rng.Len()
				if _, keys, err := h.Read(bad); err == nil || keys != nil {
					t.Fatal("accepted corrupt handshake")
				}
				if _, keys, err := h.Read(valid); err != nil || (keys != nil) != initiator {
					t.Fatalf("valid handshake after corruption: %v", err)
				}
				if rng.Len() != remaining {
					t.Fatal("incoming message consumed randomness")
				}
			})
		}
	}
}

func TestHandshakeConfigurationAndRandomness(t *testing.T) {
	v := vectors(t)[0]
	for _, mutate := range []func(*Config){
		func(c *Config) { c.Random = nil },
		func(c *Config) { c.PeerPublic = [32]byte{} },
		func(c *Config) { c.Context.Layer = 0 },
		func(c *Config) { c.Context.InitiatorID = 1 },
		func(c *Config) { c.Context = Context{Layer: E2E, InitiatorID: 0, ResponderID: 1} },
		func(c *Config) { c.Context = Context{Layer: E2E, InitiatorID: 1, ResponderID: 255} },
		func(c *Config) { c.Initiator = false },
	} {
		c := configFor(t, v, true)
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
	c := configFor(t, v, true)
	c.Random = bytes.NewReader(bytes.Repeat([]byte{0x5a}, 17))
	h := mustNew(t, c)
	if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); !errors.Is(err, io.ErrUnexpectedEOF) || !errors.Is(err, ErrRandom) {
		t.Fatalf("missing randomness error: %v", err)
	}
	checkDiscardedHandshake(t, h)
	if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != ErrState {
		t.Fatal("randomness failure did not terminate the attempt")
	}
	c = configFor(t, v, true)
	rng := c.Random.(*bytes.Reader)
	h = mustNew(t, c)
	if _, _, err := h.Write(make([]byte, 0, 115), hexBytes(t, v.InitPayload)); err != ErrBuffer || rng.Len() != 32 {
		t.Fatal("short buffer consumed randomness")
	}
	if _, _, err := h.Write(make([]byte, 0, 116), make([]byte, 19)); err != ErrSize || rng.Len() != 32 {
		t.Fatal("bad payload length consumed randomness")
	}
	if _, _, err := h.Read(hexBytes(t, v.RespMessage)); err != ErrState {
		t.Fatal("initiator accepted RESP before sending INIT")
	}
	if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != nil || rng.Len() != 0 {
		t.Fatal("write did not consume exactly 32 random bytes")
	}
	if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != ErrState {
		t.Fatal("retransmission generated another ephemeral key")
	}
}

func TestHandshakeAppendAndWriteFailure(t *testing.T) {
	v := vectors(t)[0]
	for _, initiator := range []bool{true, false} {
		c := configFor(t, v, initiator)
		h := mustNew(t, c)
		want, payload := hexBytes(t, v.InitMessage), hexBytes(t, v.InitPayload)
		if _, seen := h.PeerStatic(); seen {
			t.Fatal("peer was reported authenticated before any incoming message")
		}
		if !initiator {
			if _, _, err := h.Read(hexBytes(t, v.InitMessage)); err != nil {
				t.Fatal(err)
			}
			want, payload = hexBytes(t, v.RespMessage), hexBytes(t, v.RespPayload)
		}
		buf := bytes.Repeat([]byte{0xa5}, len(want)+8)
		if _, _, err := h.Write(buf[:8:len(buf)-1], payload); err != ErrBuffer {
			t.Fatal("short append buffer was accepted")
		}
		if c.Random.(*bytes.Reader).Len() != 32 {
			t.Fatal("short append buffer consumed randomness")
		}
		out, _, err := h.Write(buf[:8], payload)
		if err != nil || !bytes.Equal(out[8:], want) || !bytes.Equal(out[:8], bytes.Repeat([]byte{0xa5}, 8)) {
			t.Fatalf("handshake append changed the prefix or transcript: %v", err)
		}
	}
	c := configFor(t, v, true)
	c.PeerPublic = [32]byte{1} // A low-order X25519 point, rejected during DH.
	h := mustNew(t, c)
	if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err == nil {
		t.Fatal("accepted a low-order peer key")
	} else if errors.Is(err, ErrRandom) {
		t.Fatal("DH failure was classified as an entropy failure")
	}
	checkDiscardedHandshake(t, h)
	if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != ErrState {
		t.Fatal("failed write allowed a second use of its ephemeral key")
	}
}

func checkDiscardedHandshake(t *testing.T, h *Handshake) {
	t.Helper()
	if h.ephemeral != [32]byte{} || h.config.LocalPrivate != [32]byte{} || h.firstPayload != [20]byte{} || h.state != nil || h.config.Random != nil {
		t.Fatal("discarded handshake retained private material or dependency state")
	}
}

func TestHandshakeAbort(t *testing.T) {
	v := vectors(t)[0]
	for _, initiator := range []bool{false, true} {
		for _, progressed := range []bool{false, true} {
			c := configFor(t, v, initiator)
			private := c.LocalPrivate
			h := mustNew(t, c)
			if progressed {
				if initiator {
					if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != nil {
						t.Fatal(err)
					}
				} else if _, _, err := h.Read(hexBytes(t, v.InitMessage)); err != nil {
					t.Fatal(err)
				}
			}
			h.Abort()
			h.Abort()
			checkDiscardedHandshake(t, h)
			if c.LocalPrivate != private {
				t.Fatal("abort changed the caller's identity")
			}
			if _, ready := h.Binding(); ready {
				t.Fatal("aborted attempt returned a binding")
			}
			if _, _, err := h.Read(hexBytes(t, v.InitMessage)); err != ErrState {
				t.Fatal("aborted attempt accepted a read")
			}
			if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != ErrState {
				t.Fatal("aborted attempt accepted a write")
			}
		}
	}
}

func TestAbortLeavesReturnedKeysUsable(t *testing.T) {
	v := vectors(t)[0]
	i := mustNew(t, configFor(t, v, true))
	if _, _, err := i.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != nil {
		t.Fatal(err)
	}
	_, keys, err := i.Read(hexBytes(t, v.RespMessage))
	if err != nil {
		t.Fatal(err)
	}
	i.Abort()
	checkDiscardedHandshake(t, i)
	tv := v.Transport[0]
	ct, err := keys.Send.Seal(make([]byte, 0, 128), tv.Counter, hexBytes(t, tv.AAD), hexBytes(t, tv.Plaintext))
	if err != nil || !bytes.Equal(ct, hexBytes(t, tv.Ciphertext)) {
		t.Fatalf("abort invalidated returned keys: %v", err)
	}
}

func TestReadCheckedPreservesTranscriptOnPayloadRejection(t *testing.T) {
	for _, v := range vectors(t) {
		h, err := New(configFor(t, v, true))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(h.Abort)
		if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != nil {
			t.Fatal(err)
		}
		rejected := errors.New("rejected envelope")
		called := false
		_, keys, err := h.ReadChecked(hexBytes(t, v.RespMessage), func(plain [20]byte, peer [32]byte) error {
			called = true
			if !bytes.Equal(plain[:], hexBytes(t, v.RespPayload)) || !bytes.Equal(peer[:], hexBytes(t, v.ResponderPublic)) {
				t.Fatal("validator received incorrect authenticated fields")
			}
			return rejected
		})
		if err != rejected || keys != nil || !called || h.phase != 1 {
			t.Fatal("rejection committed handshake state")
		}
		plain, keys, err := h.Read(hexBytes(t, v.RespMessage))
		if err != nil || keys == nil || !bytes.Equal(plain[:], hexBytes(t, v.RespPayload)) {
			t.Fatal("valid retry failed", err)
		}
	}
}
