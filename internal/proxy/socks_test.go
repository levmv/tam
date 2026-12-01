package proxy

import (
	"bytes"
	"io"
	"testing"
)

func TestSOCKSRejectsCommandsOtherThanConnect(t *testing.T) {
	for _, command := range []byte{2, 3} {
		var reply bytes.Buffer
		request := bytes.NewReader([]byte{5, 1, 0, 5, command, 0, 1, 8, 8, 8, 8, 0, 53})
		conn := struct {
			io.Reader
			io.Writer
		}{request, &reply}
		if _, _, err := readSOCKSConnect(conn, false); err == nil {
			t.Fatalf("accepted SOCKS command %d", command)
		}
		want := []byte{5, 0, 5, BadCommand, 0, 1, 0, 0, 0, 0, 0, 0}
		if !bytes.Equal(reply.Bytes(), want) {
			t.Fatalf("reply = %x, want %x", reply.Bytes(), want)
		}
	}
}
