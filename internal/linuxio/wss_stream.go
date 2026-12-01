package linuxio

import (
	"errors"
	"io"
	"net"
	"sync"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

// WSSStream carries a byte stream in binary messages. Reads may span messages
// and fragments. The one reader shares control-frame writes with the writer.
type WSSStream struct {
	net.Conn
	reader  wsutil.Reader
	reading bool
	writeMu sync.Mutex
}

func AcceptWSSStream(conn net.Conn, buffered io.Reader) *WSSStream {
	s := &WSSStream{Conn: conn}
	s.reader = wsutil.Reader{
		Source: buffered, State: ws.StateServerSide,
		MaxFrameSize: 1 << 20, MaxMessageSize: 1 << 20,
		OnIntermediate: s.controlFrame,
	}
	return s
}

func (s *WSSStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if !s.reading {
			header, err := s.reader.NextFrame()
			if err != nil {
				return 0, err
			}
			if header.OpCode.IsControl() {
				if err := s.controlFrame(header, &s.reader); err != nil {
					return 0, err
				}
				if err := s.reader.Discard(); err != nil {
					return 0, err
				}
				continue
			}
			if header.OpCode != ws.OpBinary {
				return 0, errors.New("expected a binary WebSocket message")
			}
			s.reading = true
		}
		n, err := s.reader.Read(p)
		if err == io.EOF {
			s.reading = false
			if n == 0 {
				continue
			}
			err = nil
		}
		return n, err
	}
}

func (s *WSSStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := wsutil.WriteServerMessage(s.Conn, ws.OpBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *WSSStream) controlFrame(h ws.Header, body io.Reader) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return (wsutil.ControlHandler{
		DisableSrcCiphering: true, Src: body, Dst: s.Conn, State: ws.StateServerSide,
	}).Handle(h)
}
