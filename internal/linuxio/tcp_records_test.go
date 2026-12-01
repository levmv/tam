package linuxio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"tam/internal/node"
	"tam/internal/session/envelope"
)

func tcpTestKeys(t *testing.T, secret envelope.Secret, dialed bool) TCPKeyPair {
	t.Helper()
	fromDialer, err := envelope.NewStream(secret, envelope.FromDialer)
	if err != nil {
		t.Fatal(err)
	}
	fromListener, err := envelope.NewStream(secret, envelope.FromListener)
	if err != nil {
		t.Fatal(err)
	}
	if dialed {
		return TCPKeyPair{Read: fromListener, Write: fromDialer}
	}
	return TCPKeyPair{Read: fromDialer, Write: fromListener}
}

func TestTCPRecordsSelectsPreviousKeyAndReadsAcrossWrites(t *testing.T) {
	dialConn, listenerConn := net.Pipe()
	t.Cleanup(func() {
		_ = dialConn.Close()
		_ = listenerConn.Close()
	})
	current := tcpTestKeys(t, envelope.Secret{1}, false)
	previous := tcpTestKeys(t, envelope.Secret{2}, false)
	previous.Expires = time.Now().Add(time.Minute)
	listener, err := NewTCPRecords(shortStreamWrite{Conn: listenerConn}, current, previous, false,
		bytes.NewReader(bytes.Repeat([]byte{17}, envelope.DatagramNonceSize)))
	if err != nil {
		t.Fatal(err)
	}
	dialer := tcpTestKeys(t, envelope.Secret{2}, true)
	inputs := [][]byte{[]byte("first record"), []byte("second record")}
	var payload []byte
	for i, message := range inputs {
		record, err := dialer.Write.Seal(make([]byte, envelope.MaxStreamRecord), message, 0,
			bytes.NewReader(bytes.Repeat([]byte{byte(i + 1)}, envelope.DatagramNonceSize)))
		if err != nil {
			t.Fatal(err)
		}
		payload = append(payload, record...)
	}
	wrote := make(chan error, 1)
	go func() {
		if _, err := dialConn.Write(payload[:5]); err != nil {
			wrote <- err
			return
		}
		_, err := dialConn.Write(payload[5:])
		wrote <- err
	}()
	until := time.Now().Add(2 * time.Second)
	for _, want := range inputs {
		message, err := listener.Read(until)
		if err != nil || !bytes.Equal(message, want) {
			t.Fatalf("read got %q, %v", message, err)
		}
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	answer := []byte("using the same endpoint generation")
	go func() { wrote <- listener.Write(answer, 0, until) }()
	dialed, err := NewTCPRecords(dialConn, dialer, TCPKeyPair{}, true, bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := dialed.Read(until)
	if err != nil || !bytes.Equal(reply, answer) {
		t.Fatalf("reply got %q, %v", reply, err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
}

func TestTCPRecordsPartialPrefixTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		keys := tcpTestKeys(t, envelope.Secret{2}, false)
		s, err := NewTCPRecords(b, keys, TCPKeyPair{}, false, bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := s.Read(time.Time{})
			done <- err
		}()
		if _, err := a.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		time.Sleep(8 * time.Second)
		if _, err := a.Write([]byte{2}); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("partial prefix: %v", err)
		}
		if elapsed := time.Since(start); elapsed != tcpRecordTimeout {
			t.Fatalf("later input extended the record deadline: %s", elapsed)
		}
		if _, err := a.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("framing failure left the connection open: %v", err)
		}
	})
}

type shortStreamWrite struct {
	net.Conn
	err error
}

func (c shortStreamWrite) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b[:min(len(b), 11)])
	if err != nil {
		return n, err
	}
	return n, c.err
}

func TestTCPRecordsDoesNotRetryAmbiguousWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	keys := tcpTestKeys(t, envelope.Secret{3}, true)
	s, err := NewTCPRecords(shortStreamWrite{Conn: a, err: io.ErrShortWrite}, keys, TCPKeyPair{}, true,
		bytes.NewReader(bytes.Repeat([]byte{23}, envelope.DatagramNonceSize)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.Write([]byte("one record"), 0, time.Now().Add(time.Second))
	}()
	data, err := io.ReadAll(b)
	if err != nil || len(data) != 11 {
		t.Fatalf("stream carried %d bytes, %v", len(data), err)
	}
	if err := <-done; !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	if err := s.Write([]byte("expired"), 0, time.Now().Add(-time.Second)); !errors.Is(err, node.ErrExpired) {
		t.Fatalf("expired write: %v", err)
	}
}
