package envelope

import (
	"crypto/cipher"
	"encoding/binary"
	"io"
)

const (
	StreamHeaderSize = nonceSize + sizeField + tagSize
	MaxStreamMessage = 4096
	MaxStreamBody    = sizeField + MaxStreamMessage + tagSize
	MaxStreamRecord  = StreamHeaderSize + MaxStreamBody
)

// Direction names the sender's TCP role. Both ends use the same role when
// opening and sealing a given direction of the connection.
type Direction uint8

const (
	FromDialer Direction = iota + 1
	FromListener
)

// Stream seals individual records in one TCP direction.
// Layout: nonce[24] || AEAD_length(body_size:u16le) ||
// AEAD_body(message_size:u16le || message || padding).
// The body authenticates the full encoded header as additional data.
type Stream struct {
	length, body cipher.AEAD
}

func NewStream(secret Secret, from Direction) (*Stream, error) {
	defer clear(secret[:])
	if secret == (Secret{}) {
		return nil, ErrConfig
	}
	var label string
	switch from {
	case FromDialer:
		label = "tcp/dialer/"
	case FromListener:
		label = "tcp/listener/"
	default:
		return nil, ErrConfig
	}
	length, err := derive(&secret, label+"length")
	if err != nil {
		return nil, err
	}
	body, err := derive(&secret, label+"body")
	if err != nil {
		return nil, err
	}
	return &Stream{length: length, body: body}, nil
}

// Seal writes a length-prefixed record into dst. The buffer and padding
// arguments have the same contract as Datagram.Seal.
func (c *Stream) Seal(dst, message []byte, padTo int, random io.Reader) ([]byte, error) {
	result, err := startRecord(dst, message, padTo, StreamHeaderSize, MaxStreamMessage, random)
	if err != nil {
		return nil, err
	}
	header := result[:StreamHeaderSize]
	nonce := header[:nonceSize]
	size := header[nonceSize : nonceSize+sizeField]
	binary.LittleEndian.PutUint16(size, uint16(len(result)-StreamHeaderSize))
	c.length.Seal(size[:0], nonce, size, nil)
	plain := result[StreamHeaderSize : len(result)-tagSize]
	c.body.Seal(plain[:0], nonce, plain, header)
	return result, nil
}

// StreamHeader holds an authenticated TCP record length and the matching
// decoder. It owns the encoded header so the reader can reuse its prefix buffer.
type StreamHeader struct {
	codec *Stream
	raw   [StreamHeaderSize]byte
	size  int
}

// OpenHeader checks the fixed prefix and the body bound before the adapter
// reserves memory or reads any of the body.
func (c *Stream) OpenHeader(raw []byte) (StreamHeader, error) {
	if len(raw) != StreamHeaderSize {
		return StreamHeader{}, ErrSize
	}
	var size [sizeField]byte
	plain, err := c.length.Open(size[:0], raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return StreamHeader{}, ErrAuth
	}
	n := int(binary.LittleEndian.Uint16(plain))
	if n < minBody || n > MaxStreamBody {
		return StreamHeader{}, ErrSize
	}
	return StreamHeader{codec: c, raw: [StreamHeaderSize]byte(raw), size: n}, nil
}

func (h *StreamHeader) BodySize() int { return h.size }

// Open accepts exactly one body of the authenticated size. dst may start at
// body[0] for in-place opening, or be disjoint from body.
func (h *StreamHeader) Open(dst, body []byte) ([]byte, error) {
	if h.codec == nil || len(body) != h.size {
		return nil, ErrSize
	}
	return openBody(h.codec.body, dst, h.raw[:nonceSize], body, h.raw[:])
}
