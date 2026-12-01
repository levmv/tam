package linuxio

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gobwas/ws"

	"tam/internal/session/envelope"
)

func maskedFrame(t *testing.T, op ws.OpCode, final bool, payload []byte) []byte {
	t.Helper()
	frame := ws.NewFrame(op, final, bytes.Clone(payload))
	frame.Header.Masked = true
	frame.Header.Mask = [4]byte{5, 6, 7, 8}
	ws.Cipher(frame.Payload, frame.Header.Mask, 0)
	raw, err := ws.CompileFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestWSRecordsCombinesFragmentsAndHandlesPing(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := AcceptWSRecords(b, bufio.NewReader(b))
	defer server.Close()
	full := bytes.Repeat([]byte{1, 2, 3, 4}, envelope.MaxStreamMessage/4)
	first := maskedFrame(t, ws.OpBinary, false, full[:726])
	ping := maskedFrame(t, ws.OpPing, true, []byte("hello"))
	last := maskedFrame(t, ws.OpContinuation, true, full[726:])
	next := maskedFrame(t, ws.OpBinary, true, []byte("next record"))
	until := time.Now().Add(2 * time.Second)
	if err := a.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	peer := make(chan error, 1)
	go func() {
		if _, err := a.Write(first[:1]); err != nil {
			peer <- err
			return
		}
		if _, err := a.Write(append(first[1:], ping...)); err != nil {
			peer <- err
			return
		}
		pong, err := ws.ReadHeader(a)
		if err == nil {
			if pong.OpCode != ws.OpPong || pong.Masked || pong.Length != 5 {
				err = errors.New("invalid pong header")
			} else {
				var payload [5]byte
				_, err = io.ReadFull(a, payload[:])
				if err == nil && string(payload[:]) != "hello" {
					err = errors.New("invalid pong payload")
				}
			}
		}
		if err != nil {
			peer <- err
			return
		}
		_, err = a.Write(append(last, next...))
		peer <- err
	}()
	for _, expected := range [][]byte{full, []byte("next record")} {
		got, err := server.Read(until)
		if err != nil || !bytes.Equal(got, expected) {
			t.Fatalf("read got %d bytes, want %d: %v", len(got), len(expected), err)
		}
	}
	if err := <-peer; err != nil {
		t.Fatal(err)
	}
	client := newWSRecords(a, bufio.NewReader(a), ws.StateClientSide)
	go func() { peer <- server.Write(full, 0, until) }()
	result, err := client.Read(until)
	if err != nil || !bytes.Equal(result, full) {
		t.Fatalf("server record got %d bytes: %v", len(result), err)
	}
	if err := <-peer; err != nil {
		t.Fatal(err)
	}
}

func TestWSRecordsReadsPastPingWhileWriterIsBlocked(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	server := AcceptWSRecords(b, bufio.NewReader(b))
	defer server.Close()
	until := time.Now().Add(time.Second)
	if err := a.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	write := make(chan error, 1)
	go func() { write <- server.Write([]byte("outbound"), 0, until) }()
	// No one has read the outbound frame. A ping and another binary record
	// must still be consumed while that write is blocked on the pipe.
	ping := maskedFrame(t, ws.OpPing, true, []byte("hi"))
	message := maskedFrame(t, ws.OpBinary, true, []byte("inbound"))
	peer := make(chan error, 1)
	go func() {
		_, err := a.Write(append(ping, message...))
		peer <- err
	}()
	if got, err := server.Read(until); err != nil || string(got) != "inbound" {
		t.Fatalf("reader blocked behind the writer: %q %v", got, err)
	}
	if err := <-peer; err != nil {
		t.Fatal(err)
	}
	for range 2 {
		h, err := ws.ReadHeader(a)
		if err != nil || h.Length > 8 || h.Length < 2 {
			t.Fatalf("read outbound frame header: %+v %v", h, err)
		}
		if _, err := io.CopyN(io.Discard, a, h.Length); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-write; err != nil {
		t.Fatal(err)
	}
}

func TestWSRecordsRejectsOversizeAndInvalidFraming(t *testing.T) {
	var huge bytes.Buffer
	if err := ws.WriteHeader(&huge, ws.Header{Fin: true, OpCode: ws.OpBinary, Masked: true, Length: envelope.MaxStreamMessage + 1}); err != nil {
		t.Fatal(err)
	}
	fragments := maskedFrame(t, ws.OpBinary, false, nil)
	for range maxWSFragments {
		fragments = append(fragments, maskedFrame(t, ws.OpContinuation, false, nil)...)
	}
	for name, data := range map[string][]byte{
		"size before body": huge.Bytes(),
		"fragment count":   fragments,
		"text":             maskedFrame(t, ws.OpText, true, []byte("text")),
		"unmasked":         ws.MustCompileFrame(ws.NewBinaryFrame([]byte("not masked"))),
		"short Kind":       maskedFrame(t, ws.OpBinary, true, []byte{1, 2, 3}),
		"wide length":      {0x82, 0xfe, 0, 4, 0, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			server := AcceptWSRecords(b, bufio.NewReader(b))
			wrote := make(chan struct{})
			go func() {
				defer close(wrote)
				_, _ = a.Write(data)
			}()
			if _, err := server.Read(time.Now().Add(time.Second)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expected immediate framing error, got %v", err)
			}
			<-wrote
			if _, err := a.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("framing error left a socket open: %v", err)
			}
		})
	}
}

func TestWSRecordsFragmentsShareOneDeadline(t *testing.T) {
	first := maskedFrame(t, ws.OpBinary, false, []byte("start"))
	second := maskedFrame(t, ws.OpContinuation, false, []byte("middle"))
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		server := AcceptWSRecords(b, bufio.NewReader(b))
		done := make(chan error, 1)
		go func() {
			_, err := server.Read(time.Time{})
			done <- err
		}()
		start := time.Now()
		if _, err := a.Write(first); err != nil {
			t.Fatal(err)
		}
		time.Sleep(8 * time.Second)
		if _, err := a.Write(second); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != wsRecordTimeout {
			t.Fatalf("fragmented record timed out after %s: %v", time.Since(start), err)
		}
	})
}

func TestWSRecordsAbandonsFailedWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client := newWSRecords(shortStreamWrite{Conn: a, err: io.ErrShortWrite}, bufio.NewReader(a), ws.StateClientSide)
	result := make(chan error, 1)
	go func() { result <- client.Write([]byte("test record"), 0, time.Now().Add(time.Second)) }()
	raw, err := io.ReadAll(b)
	if err != nil || len(raw) != 11 {
		t.Fatalf("short write delivered %d bytes: %v", len(raw), err)
	}
	if err := <-result; !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("want short write error, got %v", err)
	}
}

func TestWSRecordsFinishesShortWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client := newWSRecords(shortStreamWrite{Conn: a}, bufio.NewReader(a), ws.StateClientSide)
	server := AcceptWSRecords(b, bufio.NewReader(b))
	message := bytes.Repeat([]byte{31}, 1280)
	until := time.Now().Add(time.Second)
	wrote := make(chan error, 1)
	go func() { wrote <- client.Write(message, 0, until) }()
	got, err := server.Read(until)
	if err != nil || !bytes.Equal(got, message) {
		t.Fatalf("got %d bytes from partial writes: %v", len(got), err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
}

func TestEncodeWSHeaderMatchesGobwas(t *testing.T) {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	for _, length := range []int64{0, 1, 125, 126, 1280, 65535, 65536} {
		for _, masked := range []bool{false, true} {
			h := ws.Header{Fin: true, OpCode: ws.OpBinary, Length: length, Masked: masked}
			if masked {
				h.Mask = mask
			}
			var want bytes.Buffer
			if err := ws.WriteHeader(&want, h); err != nil {
				t.Fatalf("ws.WriteHeader(len=%d masked=%t): %v", length, masked, err)
			}
			var got [ws.MaxHeaderSize]byte
			n := encodeWSHeader(got[:], h)
			if !bytes.Equal(got[:n], want.Bytes()) {
				t.Fatalf("len=%d masked=%t: got %x, want %x", length, masked, got[:n], want.Bytes())
			}
		}
	}
}
