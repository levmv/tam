package linuxio

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/gobwas/ws"
	utls "github.com/refraction-networking/utls"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

const (
	webSocketALPN      = "http/1.1"
	maxUpgradeResponse = 16 << 10
	maxWSFragments     = 64
	wsRecordTimeout    = 10 * time.Second
)

var (
	ErrWSSTLS         = errors.New("linuxio: WSS TLS handshake failed")
	ErrWSSCertificate = errors.New("linuxio: WSS certificate verification failed")
	ErrWSSALPN        = errors.New("linuxio: WSS requires HTTP/1.1 ALPN")
	ErrWSSUpgrade     = errors.New("linuxio: WSS HTTP upgrade failed")
	errWSRecord       = errors.New("linuxio: invalid WebSocket record")
)

// DialWSS verifies the certificate using the system trust store and requires
// HTTP/1.1 before sending the private Upgrade path. The resulting connection
// outlives ctx. The optional observer sees the next stage after TCP connects.
// Errors from Upgrade are redacted because it carries the path.
func DialWSS(ctx context.Context, dialer *net.Dialer, target string, observe func(node.ProbeStage, net.Addr)) (_ *WSRecords, err error) {
	if !roster.ValidWSSURL(target) {
		return nil, ErrConfig
	}
	u, _ := url.Parse(target)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, err
	}
	if observe != nil {
		observe(node.ProbeTLS, raw.RemoteAddr())
	}
	defer func() {
		if err != nil {
			_ = raw.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if until, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(until); err != nil {
			return nil, err
		}
	}
	secure := utls.UClient(raw, &utls.Config{
		ServerName: u.Hostname(), MinVersion: utls.VersionTLS12,
	}, utls.HelloFirefox_Auto)
	if err := secure.BuildHandshakeState(); err != nil {
		return nil, ErrWSSTLS
	}
	for _, extension := range secure.Extensions {
		if alpn, ok := extension.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{webSocketALPN}
			break
		}
	}
	if err := secure.HandshakeContext(ctx); err != nil {
		if _, ok := errors.AsType[*utls.CertificateVerificationError](err); ok {
			return nil, errors.Join(ErrWSSTLS, ErrWSSCertificate)
		}
		return nil, ErrWSSTLS
	}
	if observe != nil {
		observe(node.ProbeALPN, raw.RemoteAddr())
	}
	if secure.ConnectionState().NegotiatedProtocol != webSocketALPN {
		return nil, ErrWSSALPN
	}
	if observe != nil {
		observe(node.ProbeUpgrade, raw.RemoteAddr())
	}
	// Bound the whole HTTP response, including long headers that span reads.
	headers := struct {
		io.Reader
		io.Writer
	}{&io.LimitedReader{R: secure, N: maxUpgradeResponse}, secure}
	br, _, err := (ws.Dialer{}).Upgrade(headers, u)
	if err != nil {
		return nil, ErrWSSUpgrade
	}
	var reader io.Reader = secure
	if br != nil {
		// The proxy can send the first frame with its 101 response.
		pending, _ := br.Peek(br.Buffered())
		reader = io.MultiReader(bytes.NewReader(bytes.Clone(pending)), secure)
		ws.PutReader(br)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if err := raw.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	s := newWSRecords(secure, bufio.NewReader(reader), ws.StateClientSide)
	s.socket = raw
	return s, nil
}

// WSRecords reads one binary message at a time. The caller owns a single
// reader and a single writer. Pong responses share the writer at frame
// boundaries without blocking the reader behind application traffic.
type WSRecords struct {
	conn     net.Conn
	socket   net.Conn // Close the socket even if the TLS writer is blocked.
	reader   *bufio.Reader
	role     ws.State
	header   [ws.MaxHeaderSize]byte
	readBuf  [envelope.MaxStreamMessage]byte
	writeMu  sync.Mutex
	writeBuf [ws.MaxHeaderSize + envelope.MaxStreamMessage]byte
	done     chan struct{}
	stop     sync.Once
	pongs    chan pendingPong // Created and enqueued by the reader on the first ping.
}

type pendingPong struct {
	payload [ws.MaxControlFramePayloadSize]byte
	size    int
	until   time.Time
}

// AcceptWSRecords takes the upgraded Unix connection and any buffered data
// left by the HTTP server. No extensions or text messages are supported.
func AcceptWSRecords(conn net.Conn, reader *bufio.Reader) *WSRecords {
	return newWSRecords(conn, reader, ws.StateServerSide)
}

func newWSRecords(conn net.Conn, reader *bufio.Reader, role ws.State) *WSRecords {
	return &WSRecords{conn: conn, socket: conn, reader: reader, role: role, done: make(chan struct{})}
}

func (s *WSRecords) Close() error {
	s.stop.Do(func() { close(s.done) })
	return s.socket.Close()
}

// Read returns a message borrowed until the next Read. Once the first frame
// starts, the same deadline applies to every fragment and intervening control
// frame. until can also bound the wait for the first byte.
func (s *WSRecords) Read(until time.Time) (_ []byte, err error) {
	defer func() {
		if err != nil {
			_ = s.Close()
		}
	}()
	deadline := until
	if err := s.conn.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	fragments, size := 0, 0
	for {
		if _, err := s.reader.Peek(1); err != nil {
			return nil, err
		}
		state := s.role
		if fragments == 0 {
			deadline = firstDeadline(until, time.Now().Add(wsRecordTimeout))
			if err := s.conn.SetReadDeadline(deadline); err != nil {
				return nil, err
			}
		} else {
			state |= ws.StateFragmented
		}
		prefix, err := s.reader.Peek(2)
		if err != nil {
			return nil, err
		}
		lengthCode := prefix[1] & 0x7f
		h, err := ws.ReadHeaderBuffer(s.reader, s.header[:])
		if err != nil {
			return nil, err
		}
		if err := ws.CheckHeader(h, state); err != nil {
			return nil, err
		}
		// All allowed payloads fit in the 16-bit encoding. Reject a wider
		// encoding even if its declared value would fit in the buffer.
		if lengthCode == 127 || lengthCode == 126 && h.Length < 126 {
			return nil, errWSRecord
		}
		if h.OpCode.IsControl() {
			if err := s.readControl(h, deadline); err != nil {
				return nil, err
			}
			if fragments == 0 {
				if err := s.conn.SetReadDeadline(until); err != nil {
					return nil, err
				}
			}
			continue
		}
		fragments++
		if h.OpCode == ws.OpText || fragments > maxWSFragments || h.Length > int64(len(s.readBuf)-size) {
			return nil, errWSRecord
		}
		end := size + int(h.Length)
		if err := s.readPayload(h, s.readBuf[size:end]); err != nil {
			return nil, err
		}
		size = end
		if !time.Now().Before(deadline) {
			return nil, node.ErrExpired
		}
		if h.Fin {
			if size < 4 { // A link message must have a complete Kind field.
				return nil, errWSRecord
			}
			return s.readBuf[:size], nil
		}
	}
}

func (s *WSRecords) readPayload(h ws.Header, out []byte) error {
	if _, err := io.ReadFull(s.reader, out); err != nil {
		return err
	}
	if h.Masked {
		ws.Cipher(out, h.Mask, 0)
	}
	return nil
}

func (s *WSRecords) readControl(h ws.Header, until time.Time) error {
	var buf [ws.MaxControlFramePayloadSize]byte
	payload := buf[:h.Length]
	if err := s.readPayload(h, payload); err != nil {
		return err
	}
	switch h.OpCode {
	case ws.OpPing:
		s.queuePong(buf, len(payload), until)
		return nil
	case ws.OpClose:
		if len(payload) == 1 {
			return errWSRecord
		}
		if len(payload) != 0 {
			if err := ws.CheckCloseFrameData(ws.ParseCloseFrameData(payload)); err != nil {
				return err
			}
		}
		_ = s.writeFrame(ws.OpClose, payload, until)
		return io.EOF
	default: // Pong, which carries no link data.
		return nil
	}
}

func (s *WSRecords) queuePong(payload [ws.MaxControlFramePayloadSize]byte, size int, until time.Time) {
	if s.pongs == nil {
		s.pongs = make(chan pendingPong, 1)
		go s.writePongs(s.pongs)
	}
	pong := pendingPong{payload: payload, size: size, until: until}
	select {
	case s.pongs <- pong:
	default:
		// RFC 6455 permits replying only to the most recent unserved ping.
		select {
		case <-s.pongs:
		default:
		}
		s.pongs <- pong
	}
}

func (s *WSRecords) writePongs(queue <-chan pendingPong) {
	for {
		select {
		case <-s.done:
			return
		case p := <-queue:
			if err := s.writeFrame(ws.OpPong, p.payload[:p.size], p.until); err != nil {
				_ = s.Close()
				return
			}
		}
	}
}

// Write sends a single binary frame. WS framing has no envelope padding.
// An ambiguous write closes the connection, as the peer may have its prefix.
func (s *WSRecords) Write(message []byte, _ int, until time.Time) error {
	if len(message) < 4 || len(message) > envelope.MaxStreamMessage {
		return errWSRecord
	}
	return s.writeFrame(ws.OpBinary, message, until)
}

func (s *WSRecords) writeFrame(op ws.OpCode, payload []byte, until time.Time) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := time.Now()
	if !until.IsZero() && !now.Before(until) {
		return node.ErrExpired
	}
	h := ws.Header{Fin: true, OpCode: op, Length: int64(len(payload)), Masked: s.role.ClientSide()}
	if h.Masked {
		if _, err := rand.Read(h.Mask[:]); err != nil {
			return err
		}
	}
	start := encodeWSHeader(s.writeBuf[:], h)
	end := start + copy(s.writeBuf[start:], payload) // Both header and payload fit in the fixed buffer.
	if h.Masked {
		ws.Cipher(s.writeBuf[start:end], h.Mask, 0)
	}
	if err := s.conn.SetWriteDeadline(firstDeadline(until, now.Add(wsRecordTimeout))); err != nil {
		_ = s.Close()
		return err
	}
	if err := writeStreamRecord(s.conn, s.writeBuf[:end]); err != nil {
		_ = s.Close()
		return err
	}
	return nil
}

// encodeWSHeader writes an RFC 6455 frame header directly into dst without
// allocating or aliasing an intermediate io.Writer buffer.
func encodeWSHeader(dst []byte, h ws.Header) int {
	dst[0] = byte(h.OpCode)
	if h.Fin {
		dst[0] |= 1 << 7
	}
	var masked byte
	if h.Masked {
		masked = 1 << 7
	}
	n := 2
	switch {
	case h.Length <= 125:
		dst[1] = masked | byte(h.Length)
	case h.Length <= math.MaxUint16:
		dst[1] = masked | 126
		binary.BigEndian.PutUint16(dst[2:4], uint16(h.Length))
		n = 4
	default:
		dst[1] = masked | 127
		binary.BigEndian.PutUint64(dst[2:10], uint64(h.Length))
		n = 10
	}
	if h.Masked {
		copy(dst[n:n+4], h.Mask[:])
		n += 4
	}
	return n
}
