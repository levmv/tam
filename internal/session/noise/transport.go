package noise

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	flynn "github.com/flynn/noise"

	"tam/internal/session"
	"tam/internal/wire"
)

const (
	// RFC 9001, Appendix B.1 bounds AES-GCM to 2^28 encryptions per key
	// for records up to 2048 bytes. Link and E2E fit with their wire AAD.
	MaxCounter     = 1<<28 - 1
	rekeyMessages  = (MaxCounter + 1) / 2
	maxFailedOpens = 1 << 52
)

// Keys are available after Split, but remain pending until node confirmation.
type Keys struct {
	Send    *Sender
	Receive *Receiver
}

// Sender owns one direction's key and increasing nonce counter. Its reusable
// nonce is four zero bytes followed by the counter in big-endian order.
type Sender struct {
	noCopy noCopy
	aead   cipher.AEAD
	nonce  [12]byte
	next   uint64
	limit  int
}

// Receiver owns the opposite direction's key and replay window. It accepts
// reordered counters inside the window, updating it only after authentication.
type Receiver struct {
	noCopy      noCopy
	aead        cipher.AEAD
	nonce       [12]byte
	window      session.Window
	limit       int
	failedOpens uint64 // Failed tag checks. Rejected headers and replays do not count.
}

// transportAEAD uses the Split key directly so each direction can reuse its
// nonce buffer. The Noise library's Cipher builds a new nonce for each packet.
func transportAEAD(key [32]byte) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return aead
}

// Split returns initiator-to-responder first, then the reverse direction.
// makeKeys maps those directions to this peer's send/receive ownership.
// Link plaintext is limited to the UDP frame budget.
func makeKeys(first, second *flynn.CipherState, layer Layer, initiator bool) *Keys {
	limit, width := wire.MaxFrame, session.LinkWindow
	if layer == E2E {
		limit, width = wire.MaxPacket, session.E2EWindow
	}
	window, _ := session.NewWindow(width)
	forward, reverse := transportAEAD(first.UnsafeKey()), transportAEAD(second.UnsafeKey())
	if !initiator {
		forward, reverse = reverse, forward
	}
	return &Keys{
		Send:    &Sender{aead: forward, limit: limit},
		Receive: &Receiver{aead: reverse, limit: limit, window: *window},
	}
}

// NeedsRekey leaves half the GCM budget for traffic while new keys are
// negotiated. Either peer can start, even if most traffic goes one way.
func (k *Keys) NeedsRekey() bool {
	highest, _ := k.Receive.Highest()
	return k.Send.next >= rekeyMessages || highest >= rekeyMessages-1 ||
		k.Receive.failedOpens >= maxFailedOpens/2
}

// NextCounter previews the counter for the header/AAD. Seal requires that exact
// counter and consumes it before encryption. A later I/O failure cannot undo it.
func (s *Sender) NextCounter() (uint64, error) {
	if s.next > MaxCounter {
		return 0, ErrCounter
	}
	return s.next, nil
}

func (s *Sender) Seal(out []byte, counter uint64, aad, plain []byte) ([]byte, error) {
	if counter > MaxCounter || counter != s.next {
		return nil, ErrCounter
	}
	if len(plain) > s.limit {
		return nil, ErrSize
	}
	if cap(out)-len(out) < len(plain)+wire.TagSize {
		return nil, ErrBuffer
	}
	s.next++
	binary.BigEndian.PutUint64(s.nonce[4:], counter)
	return s.aead.Seal(out, s.nonce[:], plain, aad), nil
}

func (r *Receiver) Open(out []byte, counter uint64, aad, ciphertext []byte) ([]byte, error) {
	if counter > MaxCounter {
		return nil, ErrCounter
	}
	if len(ciphertext) < wire.TagSize || len(ciphertext) > r.limit+wire.TagSize {
		return nil, ErrSize
	}
	if err := r.window.Check(counter); err != nil {
		return nil, err
	}
	if cap(out)-len(out) < len(ciphertext)-wire.TagSize {
		return nil, ErrBuffer
	}
	if r.failedOpens >= maxFailedOpens {
		return nil, ErrUsage
	}
	binary.BigEndian.PutUint64(r.nonce[4:], counter)
	plain, err := r.aead.Open(out, r.nonce[:], ciphertext, aad)
	if err != nil {
		r.failedOpens++
		return nil, err
	}
	// A single owner prevents interleaving between Check and Accept.
	if err := r.window.Accept(counter); err != nil {
		return nil, err
	}
	return plain, nil
}

func (r *Receiver) Highest() (uint64, bool) { return r.window.Highest() }
