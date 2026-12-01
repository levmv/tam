package noise

import (
	"bytes"
	"testing"

	"tam/internal/session"
	"tam/internal/wire"
)

func FuzzHandshakeRead(f *testing.F) {
	v := vectors(f)[0]
	first, second := hexBytes(f, v.InitMessage), hexBytes(f, v.RespMessage)
	f.Add(first, false)
	f.Add(second, true)
	f.Add(make([]byte, len(first)), false)
	f.Add(make([]byte, len(second)), true)
	f.Add([]byte{}, false)
	f.Fuzz(func(t *testing.T, message []byte, initiator bool) {
		c := configFor(t, v, initiator)
		h := mustNew(t, c)
		valid := first
		if initiator {
			if _, _, err := h.Write(make([]byte, 0, 116), hexBytes(t, v.InitPayload)); err != nil {
				t.Fatal(err)
			}
			valid = second
		}
		remaining := c.Random.(*bytes.Reader).Len()
		before := bytes.Clone(message)
		_, _, err := h.Read(message)
		if !bytes.Equal(message, before) {
			t.Fatal("handshake modified its input")
		}
		if err != nil {
			if _, ready := h.Binding(); ready {
				t.Fatal("failed handshake returned a binding")
			}
			if _, _, err := h.Read(valid); err != nil {
				t.Fatalf("bad message poisoned the attempt: %v", err)
			}
		}
		if c.Random.(*bytes.Reader).Len() != remaining {
			t.Fatal("incoming candidate consumed randomness")
		}
	})
}

func FuzzTransportOpen(f *testing.F) {
	v := vectors(f)[0]
	aead := transportAEAD([32]byte(hexBytes(f, v.ForwardKey)))
	for _, tv := range v.Transport {
		if tv.Direction == "forward" {
			f.Add(tv.Counter, hexBytes(f, tv.AAD), hexBytes(f, tv.Ciphertext))
		}
	}
	f.Add(^uint64(0), []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, counter uint64, aad, ciphertext []byte) {
		window, _ := session.NewWindow(session.LinkWindow)
		r := &Receiver{aead: aead, window: *window, limit: wire.MaxFrame}
		var out [wire.MaxFrame]byte
		_, err := r.Open(out[:0], counter, aad, ciphertext)
		if err != nil {
			if _, seen := r.Highest(); seen {
				t.Fatal("failed decrypt changed the replay window")
			}
			return
		}
		if highest, seen := r.Highest(); !seen || highest != counter {
			t.Fatal("authenticated counter was not committed")
		}
		if _, err := r.Open(out[:0], counter, aad, ciphertext); err != session.ErrDuplicate {
			t.Fatal("accepted duplicate authenticated ciphertext")
		}
	})
}

func FuzzUnwrapKey(f *testing.F) {
	v := vectors(f)[0]
	private := hexBytes(f, v.ResponderPrivate)
	prologue := []byte("public unwrap fuzz context")
	wrapped, err := WrapKey(bytes.NewReader(hexBytes(f, v.InitiatorEphemeral)), [32]byte(hexBytes(f, v.ResponderPublic)), prologue, [32]byte{1, 2, 3})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(private, prologue, wrapped[:])
	f.Add(private, []byte{}, make([]byte, WrappedKeySize))
	f.Add(private, prologue, []byte{})
	f.Fuzz(func(t *testing.T, private, prologue, message []byte) {
		if len(private) != 32 || len(prologue) > 4096 || len(message) > 4096 {
			return
		}
		beforePrivate, beforePrologue, beforeMessage := bytes.Clone(private), bytes.Clone(prologue), bytes.Clone(message)
		key, err := UnwrapKey([32]byte(private), prologue, message)
		if !bytes.Equal(private, beforePrivate) || !bytes.Equal(prologue, beforePrologue) || !bytes.Equal(message, beforeMessage) {
			t.Fatal("unwrap modified caller-owned input")
		}
		if err != nil && key != [32]byte{} {
			t.Fatal("failed unwrap returned key material")
		}
		if len(message) != WrappedKeySize && err != ErrSize {
			t.Fatal("invalid wrapped length did not return ErrSize")
		}
	})
}
