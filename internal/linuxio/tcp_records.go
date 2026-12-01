package linuxio

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"tam/internal/node"
	"tam/internal/session/envelope"
)

const tcpRecordTimeout = 10 * time.Second

var errTCPKeyPending = errors.New("linuxio: waiting for an authenticated TCP record")

// TCPKeyPair protects the two directions of one connection. An expiration
// bounds use of a former endpoint secret.
type TCPKeyPair struct {
	Read, Write *envelope.Stream
	Expires     time.Time
}

// TCPRecords owns a connection with one reader and one writer. An accepted
// connection chooses its key from the first authenticated record. A dialed
// connection starts with the key used to initiate the exchange.
type TCPRecords struct {
	conn     net.Conn
	random   io.Reader
	keys     [2]TCPKeyPair
	selected atomic.Uint32 // Zero while waiting for a first record; 1 or 2 afterwards.
	expires  atomic.Pointer[time.Time]
	readBuf  [envelope.MaxStreamRecord]byte
	writeBuf [envelope.MaxStreamRecord]byte
}

func NewTCPRecords(conn net.Conn, current, previous TCPKeyPair, dialed bool, random io.Reader) (*TCPRecords, error) {
	if conn == nil || random == nil || current.Read == nil || current.Write == nil ||
		(previous.Read == nil) != (previous.Write == nil) || previous.Read != nil && previous.Expires.IsZero() ||
		dialed && previous.Read != nil {
		return nil, ErrConfig
	}
	s := &TCPRecords{conn: conn, random: random, keys: [2]TCPKeyPair{current, previous}}
	if dialed {
		s.selected.Store(1)
	}
	return s, nil
}

func (s *TCPRecords) Close() error { return s.conn.Close() }

// SelectedKey reports which pair authenticated the first record. Until then,
// an accepted connection can have either of its original two keys.
func (s *TCPRecords) SelectedKey() (previous, selected bool) {
	index := s.selected.Load()
	return index == 2, index != 0
}

// LimitExpiry is called by the listener owner when the bound key is retired.
// The owner also arranges to close a socket blocked in an existing I/O call.
func (s *TCPRecords) LimitExpiry(until time.Time) time.Time {
	if old := s.expires.Load(); old != nil {
		until = firstDeadline(until, *old)
	}
	s.expires.Store(&until)
	return until
}

func (s *TCPRecords) expiry(key uint32) time.Time {
	until := s.keys[key-1].Expires
	if limit := s.expires.Load(); limit != nil {
		until = firstDeadline(until, *limit)
	}
	return until
}

// Read returns one authenticated link message, borrowed until the next call.
// until bounds the wait for the entire record, including its first byte. A
// zero value permits an idle connection. Once a record starts it has one
// fixed deadline. A framing, authentication or I/O error closes the stream.
func (s *TCPRecords) Read(until time.Time) (_ []byte, err error) {
	defer func() {
		if err != nil {
			_ = s.conn.Close()
		}
	}()
	key := s.selected.Load()
	if key != 0 {
		until = firstDeadline(until, s.expiry(key))
	}
	if err := s.conn.SetReadDeadline(until); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(s.conn, s.readBuf[:1]); err != nil {
		return nil, err
	}
	until = firstDeadline(until, time.Now().Add(tcpRecordTimeout))
	if err := s.conn.SetReadDeadline(until); err != nil {
		return nil, err
	}
	prefix := s.readBuf[:envelope.StreamHeaderSize]
	if _, err := io.ReadFull(s.conn, prefix[1:]); err != nil {
		return nil, err
	}
	if key == 0 {
		key = 1
	}
	header, err := s.keys[key-1].Read.OpenHeader(prefix)
	previous := s.keys[1]
	if err == envelope.ErrAuth && s.selected.Load() == 0 && previous.Read != nil && time.Now().Before(previous.Expires) {
		key = 2
		header, err = previous.Read.OpenHeader(prefix)
		if err == nil {
			until = firstDeadline(until, previous.Expires)
			if err := s.conn.SetReadDeadline(until); err != nil {
				return nil, err
			}
		}
	}
	if err != nil {
		return nil, err
	}
	body := s.readBuf[envelope.StreamHeaderSize : envelope.StreamHeaderSize+header.BodySize()]
	if _, err := io.ReadFull(s.conn, body); err != nil {
		return nil, err
	}
	message, err := header.Open(body, body)
	if err != nil {
		return nil, err
	}
	if expiry := s.expiry(key); !expiry.IsZero() && !time.Now().Before(expiry) {
		return nil, node.ErrExpired
	}
	s.selected.Store(key)
	return message, nil
}

// Write seals one record and finishes it under a single deadline. An I/O
// error closes the connection because its peer may have received a prefix.
func (s *TCPRecords) Write(message []byte, padTo int, until time.Time) error {
	key := s.selected.Load()
	if key == 0 {
		return errTCPKeyPending
	}
	pair := s.keys[key-1]
	expiry := s.expiry(key)
	until = firstDeadline(until, expiry)
	if !until.IsZero() && !time.Now().Before(until) {
		if !expiry.IsZero() && !time.Now().Before(expiry) {
			_ = s.conn.Close()
		}
		return node.ErrExpired
	}
	record, err := pair.Write.Seal(s.writeBuf[:], message, padTo, s.random)
	if err != nil {
		return err
	}
	until = firstDeadline(firstDeadline(until, s.expiry(key)), time.Now().Add(tcpRecordTimeout))
	if err := s.conn.SetWriteDeadline(until); err != nil {
		_ = s.conn.Close()
		return err
	}
	if err := writeStreamRecord(s.conn, record); err != nil {
		_ = s.conn.Close()
		return err
	}
	return nil
}

// The writer is exclusive and keeps the original socket deadline. Positive
// progress without an error leaves a known suffix to finish on this socket.
func writeStreamRecord(w io.Writer, record []byte) error {
	for len(record) > 0 {
		n, err := w.Write(record)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(record) {
			return io.ErrShortWrite
		}
		record = record[n:]
	}
	return nil
}

func firstDeadline(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}
