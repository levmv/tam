package noise

import (
	"bytes"
	"fmt"
	"testing"

	"tam/internal/session"
	"tam/internal/wire"
)

func TestTransportReplayAndAuthentication(t *testing.T) {
	for _, v := range vectors(t)[:2] {
		t.Run(v.Name, func(t *testing.T) {
			i, r := exchange(t, v)
			var cipherBuf [wire.MaxLinkMessage]byte
			var plainBuf [wire.MaxFrame]byte
			ciphertexts := make([][]byte, 4)
			for counter := range uint64(4) {
				ct, err := i.Send.Seal(cipherBuf[:0], counter, []byte("AAD"), []byte{byte(counter)})
				if err != nil {
					t.Fatal(err)
				}
				ciphertexts[counter] = bytes.Clone(ct)
			}
			if _, err := i.Send.Seal(cipherBuf[:0], 3, []byte("AAD"), []byte{3}); err != ErrCounter {
				t.Fatal("sender reused a counter")
			}
			if next, err := i.Send.NextCounter(); err != nil || next != 4 {
				t.Fatal("sender lost a used counter")
			}
			if _, err := r.Receive.Open(plainBuf[:0], 3, []byte("wrong AAD"), ciphertexts[3]); err == nil {
				t.Fatal("accepted wrong AAD")
			}
			if _, err := r.Receive.Open(plainBuf[:0], MaxCounter, []byte("AAD"), ciphertexts[3]); err == nil {
				t.Fatal("accepted spoofed large counter")
			}
			if _, seen := r.Receive.Highest(); seen {
				t.Fatal("failed authentication changed the replay window")
			}
			for _, counter := range []uint64{3, 0, 2, 1} {
				plain, err := r.Receive.Open(plainBuf[:0], counter, []byte("AAD"), ciphertexts[counter])
				if err != nil || !bytes.Equal(plain, []byte{byte(counter)}) {
					t.Fatalf("reordered counter %d: %v", counter, err)
				}
				if _, err := r.Receive.Open(plainBuf[:0], counter, []byte("AAD"), ciphertexts[counter]); err != session.ErrDuplicate {
					t.Fatal("accepted duplicate")
				}
			}
			ct4, err := i.Send.Seal(cipherBuf[:0], 4, []byte("AAD"), []byte{4})
			if err != nil {
				t.Fatal(err)
			}
			ct4 = bytes.Clone(ct4)
			width := session.LinkWindow
			if v.Layer == E2E {
				width = session.E2EWindow
			}
			jump := uint64(width) + 3
			i.Send.next = jump
			ct, err := i.Send.Seal(cipherBuf[:0], jump, []byte("AAD"), []byte{5})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Receive.Open(plainBuf[:0], jump, []byte("AAD"), ct); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Receive.Open(plainBuf[:0], 3, []byte("AAD"), ciphertexts[3]); err != session.ErrTooOld {
				t.Fatal("accepted a counter one below the window")
			}
			if _, err := r.Receive.Open(plainBuf[:0], 4, []byte("AAD"), ct4); err != nil {
				t.Fatalf("rejected the lower window boundary: %v", err)
			}
		})
	}
}

func TestTransportSizeAndCounterBounds(t *testing.T) {
	for _, v := range vectors(t)[:2] {
		t.Run(v.Name, func(t *testing.T) {
			i, r := exchange(t, v)
			var out [wire.MaxLinkMessage]byte
			plain := make([]byte, i.Send.limit+1)
			for _, n := range []int{0, 1, i.Send.limit - 1, i.Send.limit, i.Send.limit + 1} {
				counter, err := i.Send.NextCounter()
				if err != nil {
					t.Fatal(err)
				}
				ct, err := i.Send.Seal(out[:0], counter, nil, plain[:n])
				if n > i.Send.limit {
					if err != ErrSize {
						t.Fatal("accepted oversized plaintext")
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				opened, err := r.Receive.Open(ct[:0], counter, nil, ct)
				if err != nil || !bytes.Equal(opened, plain[:n]) {
					t.Fatalf("in-place open length %d: %v", n, err)
				}
			}
			counter, _ := i.Send.NextCounter()
			if _, err := i.Send.Seal(out[:len(out)-16], counter, nil, []byte{1}); err != ErrBuffer {
				t.Fatal("accepted short ciphertext buffer")
			}
			if next, _ := i.Send.NextCounter(); next != counter {
				t.Fatal("buffer error consumed an unused counter")
			}
			ct, err := i.Send.Seal(out[:0], counter, nil, []byte{1})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Receive.Open(out[:], counter, nil, ct); err != ErrBuffer {
				t.Fatal("accepted short plaintext buffer")
			}
			if _, err := r.Receive.Open(out[:0], counter, nil, ct); err != nil {
				t.Fatal("short-buffer failure changed replay state")
			}
			i.Send.next = MaxCounter
			if _, err := i.Send.Seal(out[:0], MaxCounter, nil, nil); err != nil {
				t.Fatal("last allowed counter was rejected")
			}
			if _, err := i.Send.NextCounter(); err != ErrCounter {
				t.Fatal("exhausted sender did not stop")
			}
			if _, err := i.Send.Seal(out[:0], MaxCounter+1, nil, nil); err != ErrCounter {
				t.Fatal("accepted a counter beyond the send limit")
			}
			if _, err := r.Receive.Open(out[:0], MaxCounter+1, nil, make([]byte, 16)); err != ErrCounter {
				t.Fatal("accepted a counter beyond the receive limit")
			}
			for _, size := range []int{0, 15, r.Receive.limit + 17} {
				if _, err := r.Receive.Open(out[:0], counter+1, nil, make([]byte, size)); err != ErrSize {
					t.Fatalf("accepted ciphertext length %d", size)
				}
			}
		})
	}
}

func TestTransportRekeysBeforeCounterLimit(t *testing.T) {
	i, r := exchange(t, vectors(t)[0])
	var ciphertext [wire.TagSize]byte
	i.Send.next = rekeyMessages - 1
	if i.NeedsRekey() || r.NeedsRekey() {
		t.Fatal("rekey requested before reaching the threshold")
	}
	sealed, err := i.Send.Seal(ciphertext[:0], rekeyMessages-1, nil, nil)
	if err != nil || !i.NeedsRekey() {
		t.Fatal("sending did not reach the rekey threshold", err)
	}
	if _, err := r.Receive.Open(nil, rekeyMessages-1, []byte("wrong AAD"), sealed); err == nil || r.NeedsRekey() {
		t.Fatal("unauthenticated counter triggered rekey")
	}
	if _, err := r.Receive.Open(nil, rekeyMessages-1, nil, sealed); err != nil || !r.NeedsRekey() {
		t.Fatal("authenticated counter did not trigger rekey", err)
	}
}

func TestTransportAuthenticationBudget(t *testing.T) {
	i, r := exchange(t, vectors(t)[0])
	var ciphertext [wire.TagSize]byte
	sealed, err := i.Send.Seal(ciphertext[:0], 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Receive.failedOpens = maxFailedOpens/2 - 1
	if _, err := r.Receive.Open(nil, 0, nil, nil); err != ErrSize || r.Receive.failedOpens != maxFailedOpens/2-1 {
		t.Fatal("a length check used the authentication budget")
	}
	if r.NeedsRekey() {
		t.Fatal("rekey requested before reaching the integrity threshold")
	}
	if _, err := r.Receive.Open(nil, 0, []byte("wrong AAD"), sealed); err == nil || !r.NeedsRekey() {
		t.Fatal("failed authentication did not trigger rekey")
	}
	r.Receive.failedOpens = maxFailedOpens - 1
	if _, err := r.Receive.Open(nil, 0, []byte("wrong AAD"), sealed); err == nil || r.Receive.failedOpens != maxFailedOpens {
		t.Fatal("last failed verification did not reach the integrity limit")
	}
	if _, err := r.Receive.Open(nil, 0, nil, sealed); err != ErrUsage {
		t.Fatal("authentication continued past its limit", err)
	}
}

func TestLayeredInPlacePacket(t *testing.T) {
	v := vectors(t)
	linkI, linkR := exchange(t, v[0])
	e2eI, e2eR := exchange(t, v[1])
	var frame [wire.MaxFrame]byte
	var packet [wire.MaxLinkMessage]byte
	header := wire.Header{Type: wire.TypeData, TTL: 8, Src: 3, Dst: 4}
	if err := wire.EncodeHeader(frame[:], header); err != nil {
		t.Fatal(err)
	}
	if err := wire.EncodeProtectedHeader(frame[8:], 1, 0); err != nil {
		t.Fatal(err)
	}
	var aad [wire.FrameAADSize]byte
	wire.CopyFrameAAD(&aad, frame[:20])
	plain := bytes.Repeat([]byte{0x42}, 1280)
	encoded, err := e2eI.Send.Seal(frame[:20], 0, aad[:], plain)
	if err != nil || len(encoded) != wire.MaxFrame {
		t.Fatal("full E2E frame did not fit its buffer")
	}
	encoded[1]-- // A relay changes TTL without changing E2E authentication.
	if err := wire.EncodeLinkDataHeader(packet[:], 2, 0); err != nil {
		t.Fatal(err)
	}
	sealed, err := linkI.Send.Seal(packet[:16], 0, packet[:16], encoded)
	if err != nil || len(sealed) != wire.MaxLinkMessage {
		t.Fatal("full link packet did not fit its buffer")
	}
	link, err := wire.DecodeLink(sealed)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := linkR.Receive.Open(sealed[:16], link.Counter, sealed[:16], link.Payload)
	if err != nil {
		t.Fatal(err)
	}
	f, err := wire.DecodeFrame(opened[16:])
	if err != nil || f.TTL != 7 {
		t.Fatalf("decoded frame: %v", err)
	}
	protected, err := wire.DecodeProtected(f.Body, f.Type)
	if err != nil {
		t.Fatal(err)
	}
	wire.CopyFrameAAD(&aad, opened[16:])
	got, err := e2eR.Receive.Open(opened[16:36], protected.Counter, aad[:], protected.Ciphertext)
	if err != nil || !bytes.Equal(got[20:], plain) {
		t.Fatalf("layered in-place packet mismatch: %v", err)
	}
}

func TestLayerAndDirectionIsolation(t *testing.T) {
	v := vectors(t)
	for i := 0; i < len(v); i += 2 {
		t.Run(v[i].Name, func(t *testing.T) {
			checkLayerAndDirectionIsolation(t, v[i], v[i+1])
		})
	}
}

func checkLayerAndDirectionIsolation(t *testing.T, link, e2e ikVector) {
	t.Helper()
	if link.InitiatorPublic != e2e.InitiatorPublic || link.ResponderPublic != e2e.ResponderPublic {
		t.Fatal("layer isolation fixture must keep the same node identities")
	}
	linkI, linkR := exchange(t, link)
	e2eI, e2eR := exchange(t, e2e)
	plain, aad := bytes.Repeat([]byte{0x42}, 64), []byte("same AAD across layers")
	var ctBuf [80]byte
	var out [64]byte
	ct, err := linkI.Send.Seal(ctBuf[:0], 0, aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		rx   *Receiver
	}{{"opposite direction", linkI.Receive}, {"other layer", e2eR.Receive}} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.rx.Open(out[:0], 0, aad, ct); err == nil {
				t.Fatal("accepted ciphertext under a different direction or layer")
			}
			if _, seen := tc.rx.Highest(); seen {
				t.Fatal("rejected ciphertext changed replay state")
			}
		})
	}
	if got, err := linkR.Receive.Open(out[:0], 0, aad, ct); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("correct link receiver rejected the packet: %v", err)
	}
	ct, err = e2eI.Send.Seal(ctBuf[:0], 0, aad, plain)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e2eR.Receive.Open(out[:0], 0, aad, ct); err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("rejected cross-layer packet poisoned E2E state: %v", err)
	}
}

func BenchmarkTransport(b *testing.B) {
	for _, v := range vectors(b)[:2] {
		for _, size := range []int{64, 1280} {
			b.Run(fmt.Sprintf("layer-%d/%d", v.Layer, size), func(b *testing.B) {
				i, r := exchange(b, v)
				plain := make([]byte, size)
				var ciphertext [wire.MaxLinkMessage]byte
				var opened [wire.MaxFrame]byte
				b.ReportAllocs()
				b.SetBytes(int64(size))
				for b.Loop() {
					counter, _ := i.Send.NextCounter()
					ct, err := i.Send.Seal(ciphertext[:0], counter, nil, plain)
					if err != nil {
						b.Fatal(err)
					}
					if _, err := r.Receive.Open(opened[:0], counter, nil, ct); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestTransportAllocations(t *testing.T) {
	for _, v := range vectors(t)[:2] {
		for _, size := range []int{64, 1280} {
			i, r := exchange(t, v)
			plain := make([]byte, size)
			var ciphertext [wire.MaxLinkMessage]byte
			var opened [wire.MaxFrame]byte
			if count := testing.AllocsPerRun(1000, func() {
				counter, _ := i.Send.NextCounter()
				ct, err := i.Send.Seal(ciphertext[:0], counter, nil, plain)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.Receive.Open(opened[:0], counter, nil, ct); err != nil {
					t.Fatal(err)
				}
			}); count != 0 {
				t.Fatalf("layer %d, %d bytes: %.2f allocations, want zero", v.Layer, size, count)
			}
		}
	}
}
