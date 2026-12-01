package roster

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/chacha20poly1305"

	"tam/internal/session/noise"
)

// Context is both Noise N's prologue and body AEAD's AAD. Its exact 81 bytes:
// "tam/roster-sec\x00"||NetID[16]||Format:u16||Version:u64||Recipient:u8||
// KeyHash[32]||Type:u8||PayloadVersion:u16||PlainLength:u32, little-endian.
// KeyHash is SHA-256 of the recipient's X25519 public key, including admin.
type Context struct {
	NetID   NetID
	Format  uint16
	Version uint64
	Descriptor
}

func (d Descriptor) Validate(limits Limits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	if err := d.validateContainer(); err != nil {
		return err
	}
	if uint64(d.PlainLength) > uint64(limits.sectionLimit(d.Type)) {
		return ErrSize
	}
	return nil
}

func (d Descriptor) validateContainer() error {
	if d.Type == SourceSection {
		if d.Recipient != 0 {
			return ErrValue
		}
	} else if (d.Type != NodeViewSection && d.Type != NodeServicesSection) || !validID(d.Recipient) {
		return ErrValue
	}
	if d.KeyHash == (Key{}) || d.PayloadVersion == 0 {
		return ErrValue
	}
	ceiling := Limits{Source: MaxSourceBytes, View: MaxViewBytes, Module: MaxModuleBytes}.sectionLimit(d.Type)
	if d.PlainLength == 0 || uint64(d.PlainLength) > uint64(ceiling) {
		return ErrSize
	}
	return nil
}

func (c Context) Bytes(limits Limits) ([81]byte, error) {
	if c.Format != FormatVersion {
		return [81]byte{}, ErrVersion
	}
	if c.Version == 0 {
		return [81]byte{}, ErrValue
	}
	if err := c.Descriptor.Validate(limits); err != nil {
		return [81]byte{}, err
	}
	var out [81]byte
	copy(out[:15], "tam/roster-sec\x00")
	copy(out[15:31], c.NetID[:])
	binary.LittleEndian.PutUint16(out[31:33], c.Format)
	binary.LittleEndian.PutUint64(out[33:41], c.Version)
	out[41] = c.Recipient
	copy(out[42:74], c.KeyHash[:])
	out[74] = c.Type
	binary.LittleEndian.PutUint16(out[75:77], c.PayloadVersion)
	binary.LittleEndian.PutUint32(out[77:81], c.PlainLength)
	return out, nil
}

// SealSection consumes 64 fresh bytes: a one-use SectionKey and a Noise ephemeral
// input. Body nonce zero is safe only because that key is never reused. Even
// unchanged plaintext must be resealed for each new revision.
func SealSection(context Context, public Key, plain []byte, random io.Reader, limits Limits) (Section, error) {
	return sealSection(context, public, plain, random, limits, nil)
}
func sealSection(context Context, public Key, plain []byte, random io.Reader, limits Limits, dst []byte) (Section, error) {
	aad, err := context.Bytes(limits)
	if err != nil {
		return Section{}, err
	}
	if uint64(len(plain)) != uint64(context.PlainLength) {
		return Section{}, ErrSize
	}
	if KeyHash(public) != context.KeyHash {
		return Section{}, ErrValue
	}
	if random == nil {
		return Section{}, ErrRandom
	}
	var entropy [64]byte // SectionKey followed by the Noise ephemeral input.
	defer clear(entropy[:])
	if _, err := io.ReadFull(random, entropy[:]); err != nil {
		return Section{}, ErrRandom
	}
	key := [32]byte(entropy[:32])
	defer clear(key[:])
	wrapped, err := noise.WrapKey(bytes.NewReader(entropy[32:]), [32]byte(public), aad[:], key)
	if err != nil {
		return Section{}, ErrSection
	}
	aead, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	return Section{Descriptor: context.Descriptor, WrappedKey: WrappedKey(wrapped),
		Ciphertext: aead.Seal(dst[:0], nonce[:], plain, aad[:])}, nil
}

func OpenSection(context Context, section Section, private [32]byte, limits Limits) ([]byte, error) {
	defer clear(private[:])
	plain, err := openSection(context, section, limits, func(prologue []byte) ([32]byte, error) {
		local, _ := ecdh.X25519().NewPrivateKey(private[:])
		if KeyHash(Key(local.PublicKey().Bytes())) != context.KeyHash {
			return [32]byte{}, ErrSection
		}
		return noise.UnwrapKey(private, prologue, section.WrappedKey[:])
	})
	if errors.Is(err, ErrSection) {
		return nil, ErrSection
	}
	return plain, err
}

func openSection(context Context, section Section, limits Limits, unwrap func([]byte) ([32]byte, error)) ([]byte, error) {
	aad, err := context.Bytes(limits)
	if err != nil {
		return nil, err
	}
	if section.Descriptor != context.Descriptor {
		return nil, ErrSection
	}
	if uint64(len(section.Ciphertext)) != uint64(context.PlainLength)+chacha20poly1305.Overhead {
		return nil, ErrSize
	}
	key, err := unwrap(aad[:])
	if err != nil {
		if errors.Is(err, ErrSection) {
			return nil, err
		}
		return nil, errors.Join(ErrSection, err)
	}
	defer clear(key[:])
	aead, _ := chacha20poly1305.New(key[:])
	var nonce [12]byte
	plain, err := aead.Open(nil, nonce[:], section.Ciphertext, aad[:])
	if err != nil {
		return nil, ErrSection
	}
	return plain, nil
}
