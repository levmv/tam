package noise

import (
	"bytes"
	"testing"
)

func TestNWrapHasExplicitEntropyAndRecipient(t *testing.T) {
	v := vectors(t)[0]
	peer := [32]byte(hexBytes(t, v.ResponderPublic))
	private := [32]byte(hexBytes(t, v.ResponderPrivate))
	key := [32]byte{1, 2, 3}
	context := []byte("public section test context")
	if _, err := WrapKey(nil, peer, context, key); err != ErrRandom {
		t.Fatal("nil random source allowed a library fallback")
	}
	if _, err := WrapKey(bytes.NewReader(make([]byte, 17)), peer, context, key); err == nil {
		t.Fatal("short ephemeral entropy accepted")
	}
	random := bytes.NewReader(hexBytes(t, v.InitiatorEphemeral))
	wrapped, err := WrapKey(random, peer, context, key)
	if err != nil || random.Len() != 0 {
		t.Fatalf("wrap entropy consumption failed: %v", err)
	}
	opened, err := UnwrapKey(private, context, wrapped[:])
	if err != nil || opened != key {
		t.Fatalf("wrapped key mismatch: %v", err)
	}
	if _, err := UnwrapKey(private, []byte("different context"), wrapped[:]); err == nil {
		t.Fatal("wrong prologue opened key")
	}
	for _, length := range []int{0, 79, 81} {
		if _, err := UnwrapKey(private, context, make([]byte, length)); err != ErrSize {
			t.Fatal("invalid wrapped message length accepted")
		}
	}
}
