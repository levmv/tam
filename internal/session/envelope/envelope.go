// Package envelope protects the record format for the UDP and TCP transports.
// Noise authenticates the peers and establishes fresh sessions. The codecs
// are immutable and use caller-owned buffers and entropy.
package envelope

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"tam/internal/wire"
)

type Secret [chacha20poly1305.KeySize]byte

var (
	ErrConfig = errors.New("envelope: invalid configuration")
	ErrSize   = errors.New("envelope: invalid record size")
	ErrAuth   = errors.New("envelope: record authentication failed")
)

const (
	nonceSize  = chacha20poly1305.NonceSizeX
	tagSize    = chacha20poly1305.Overhead
	sizeField  = 2
	minMessage = 4 // Space for the inner Kind. The link codec validates the message.
	minBody    = sizeField + minMessage + tagSize

	// HandshakePadTo is the padded message size shared by UDP/TCP INIT and RESP.
	HandshakePadTo = 160

	DatagramNonceSize = nonceSize
	// DatagramPrefixSize locates the link message after an in-place open.
	DatagramPrefixSize = nonceSize + sizeField
	DatagramOverhead   = DatagramPrefixSize + tagSize
	MaxDatagram        = wire.MaxLinkMessage + DatagramOverhead
)

func derive(secret *Secret, label string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret[:], nil, "tam/envelope/v1/"+label, chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return chacha20poly1305.NewX(key)
}

// Datagram wraps a record for the recipient's UDP listener. A full record is
// nonce[24] || AEAD(message_size:u16le || message || padding).
type Datagram struct {
	body      cipher.AEAD
	headerKey [chacha20.KeySize]byte
}

func NewDatagram(secret Secret) (*Datagram, error) {
	defer clear(secret[:])
	if secret == (Secret{}) {
		return nil, ErrConfig
	}
	body, err := derive(&secret, "udp")
	if err != nil {
		return nil, err
	}
	header, err := hkdf.Key(sha256.New, secret[:], nil, "tam/envelope/v1/udp/header-mask", chacha20.KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(header)
	return &Datagram{body: body, headerKey: [chacha20.KeySize]byte(header)}, nil
}

// Seal writes a record into dst, which may overlap message. A padTo of zero
// leaves the message at its original size. A nonzero value is the minimum
// padded message size before framing and encryption. On an entropy error,
// dst may have been modified.
func (c *Datagram) Seal(dst, message []byte, padTo int, random io.Reader) ([]byte, error) {
	result, err := startRecord(dst, message, padTo, nonceSize, wire.MaxLinkMessage, random)
	if err != nil {
		return nil, err
	}
	plain := result[nonceSize : len(result)-tagSize]
	c.body.Seal(plain[:0], result[:nonceSize], plain, nil)
	return result, nil
}

// Open returns the authenticated link message within dst. For in-place
// opening, pass packet[nonceSize:] as dst. An unsuccessful open can modify
// dst, so key selection across multiple candidates needs disjoint scratch.
func (c *Datagram) Open(dst, packet []byte) ([]byte, error) {
	if len(packet) < nonceSize+minBody || len(packet) > MaxDatagram {
		return nil, ErrSize
	}
	return openBody(c.body, dst, packet[:nonceSize], packet[nonceSize:], nil)
}

func startRecord(dst, message []byte, padTo, prefix, limit int, random io.Reader) ([]byte, error) {
	padded := max(len(message), padTo)
	if len(message) < minMessage || padTo < 0 || padded > limit || len(dst) < prefix+sizeField+padded+tagSize {
		return nil, ErrSize
	}
	if random == nil {
		return nil, ErrConfig
	}
	plain := dst[prefix : prefix+sizeField+padded]
	// Copy the message before writing the prefix so a caller can expand
	// a link message in place without reserving headroom.
	copy(plain[sizeField:], message)
	clear(plain[sizeField+len(message):])
	binary.LittleEndian.PutUint16(plain, uint16(len(message)))
	if _, err := io.ReadFull(random, dst[:nonceSize]); err != nil {
		return nil, err
	}
	return dst[:prefix+len(plain)+tagSize], nil
}

func openBody(aead cipher.AEAD, dst, nonce, body, aad []byte) ([]byte, error) {
	if len(dst) < len(body)-tagSize {
		return nil, ErrSize
	}
	plain, err := aead.Open(dst[:0], nonce, body, aad)
	if err != nil {
		return nil, ErrAuth
	}
	size := int(binary.LittleEndian.Uint16(plain))
	if size < minMessage || size > len(plain)-sizeField {
		return nil, ErrSize
	}
	return plain[sizeField : sizeField+size], nil
}

// Masked DATA has the same overhead as the full envelope. The prefix carries
// a fresh XChaCha20 nonce and a secret-derived mode marker. Masking only the
// link header avoids another pass over the payload. Link AEAD authenticates
// the unmasked header and ciphertext before the engine uses the frame.
const markerSize = DatagramOverhead - nonceSize

func (c *Datagram) headerMask(nonce []byte) [markerSize + wire.LinkHeaderSize]byte {
	stream, err := chacha20.NewUnauthenticatedCipher(c.headerKey[:], nonce)
	if err != nil {
		panic("envelope: invalid header mask nonce length")
	}
	var mask [markerSize + wire.LinkHeaderSize]byte
	stream.XORKeyStream(mask[:], mask[:])
	return mask
}

// MaskData wraps a sealed TypeData frame, including its link header and tag.
// The destination may overlap the message.
func (c *Datagram) MaskData(dst, message []byte, random io.Reader) ([]byte, error) {
	if len(message) < wire.LinkHeaderSize+wire.FrameHeaderSize+wire.TagSize || len(message) > wire.MaxLinkMessage ||
		len(dst) < DatagramOverhead+len(message) || wire.Kind(binary.LittleEndian.Uint32(message)) != wire.KindData {
		return nil, ErrSize
	}
	if random == nil {
		return nil, ErrConfig
	}
	record := dst[:DatagramOverhead+len(message)]
	copy(record[DatagramOverhead:], message)
	if _, err := io.ReadFull(random, record[:nonceSize]); err != nil {
		return nil, err
	}
	mask := c.headerMask(record[:nonceSize])
	copy(record[nonceSize:DatagramOverhead], mask[:markerSize])
	for i := range wire.LinkHeaderSize {
		record[DatagramOverhead+i] ^= mask[markerSize+i]
	}
	return record, nil
}

// UnmaskData recovers a candidate link message in place. The caller must
// verify the link AEAD and the frame type before dispatch. A marker miss
// leaves the packet untouched.
func (c *Datagram) UnmaskData(packet []byte) ([]byte, bool) {
	if len(packet) < DatagramOverhead+wire.LinkHeaderSize+wire.FrameHeaderSize+wire.TagSize || len(packet) > MaxDatagram {
		return nil, false
	}
	mask := c.headerMask(packet[:nonceSize])
	if subtle.ConstantTimeCompare(packet[nonceSize:DatagramOverhead], mask[:markerSize]) != 1 {
		return nil, false
	}
	message := packet[DatagramOverhead:]
	kind := binary.LittleEndian.Uint32(message) ^ binary.LittleEndian.Uint32(mask[markerSize:])
	if wire.Kind(kind) != wire.KindData {
		return nil, false
	}
	for i := range wire.LinkHeaderSize {
		message[i] ^= mask[markerSize+i]
	}
	return message, true
}
