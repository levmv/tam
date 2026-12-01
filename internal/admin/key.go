// Package admin handles the encrypted network key and CLI-only roster signing.
package admin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"tam/internal/keys"
	"tam/internal/roster"
)

const (
	magic        = "TAMADMIN"
	format       = 1
	argon2id     = 1
	xchacha      = 1
	minMemory    = 64 << 10 // KiB
	maxMemory    = 1 << 20
	MaxPassword  = 4096
	UnlockMemory = 256 << 10 // Default Argon2 allocation budget, in KiB.

	saltOffset  = 41
	nonceOffset = saltOffset + 16
	headerSize  = nonceOffset + chacha20poly1305.NonceSizeX
	fileSize    = headerSize + 32 + chacha20poly1305.Overhead
)

// ReadEnvelope accepts exactly one sealed key file, including from a pipe.
func ReadEnvelope(input io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(input, fileSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) != fileSize || string(raw[:8]) != magic {
		return nil, ErrFormat
	}
	return raw, nil
}

var (
	ErrFormat         = errors.New("admin: invalid key file")
	ErrPassword       = errors.New("admin: password must be nonempty UTF-8 and at most 4096 bytes")
	ErrAuthentication = errors.New("admin: unable to authenticate key file")
	ErrMemory         = errors.New("admin: key file exceeds unlock memory budget")
)

type cost struct {
	memory, passes uint32
	lanes          uint8
}

// Seal creates a version-1 key file. The authenticated header stores the two
// pinned prefixes alongside the KDF settings. Public keys and NetID are
// derived from the authenticated NetSecret when the file is unlocked.
func Seal(secret [32]byte, pins roster.Service, password []byte, random io.Reader) ([]byte, error) {
	defer clear(secret[:])
	if !validPassword(password) {
		return nil, ErrPassword
	}
	key := keys.DeriveNetwork(secret)
	defer key.Close()
	derivedPins := networkPins(key, pins.IPv4, pins.IPv6)
	if err := roster.CheckNetwork(derivedPins, pins); err != nil {
		return nil, err
	}
	if err := roster.ValidateService(derivedPins); err != nil {
		return nil, err
	}
	params := cost{memory: minMemory, passes: 3, lanes: 4}
	// The fixed header is magic, format/KDF/KDF version/cipher bytes,
	// little-endian memory and passes, lane count, IPv4 and IPv6 network
	// addresses (/24 and /48), salt and nonce. The ciphertext is 48 bytes.
	raw := make([]byte, headerSize, fileSize)
	copy(raw, magic)
	raw[8], raw[9], raw[10], raw[11] = format, argon2id, argon2.Version, xchacha
	binary.LittleEndian.PutUint32(raw[12:16], params.memory)
	binary.LittleEndian.PutUint32(raw[16:20], params.passes)
	raw[20] = params.lanes
	addr4, addr6 := pins.IPv4.Addr().As4(), pins.IPv6.Addr().As16()
	copy(raw[21:25], addr4[:])
	copy(raw[25:saltOffset], addr6[:])
	if random == nil {
		return nil, roster.ErrRandom
	}
	if _, err := io.ReadFull(random, raw[saltOffset:]); err != nil {
		return nil, errors.Join(roster.ErrRandom, err)
	}
	derived := argon2.IDKey(password, raw[saltOffset:nonceOffset], params.passes, params.memory, params.lanes, chacha20poly1305.KeySize)
	defer clear(derived)
	cipher, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, err
	}
	return cipher.Seal(raw, raw[nonceOffset:headerSize], secret[:], raw[:headerSize]), nil
}

// Unlock validates the entire fixed envelope and the local memory budget
// before running Argon2. On success the caller owns key and must close it.
func Unlock(raw, password []byte, memoryBudget uint32) (*keys.Network, roster.Service, error) {
	if !validPassword(password) {
		return nil, roster.Service{}, ErrPassword
	}
	if len(raw) != fileSize || string(raw[:8]) != magic || raw[8] != format || raw[9] != argon2id || raw[10] != argon2.Version || raw[11] != xchacha {
		return nil, roster.Service{}, ErrFormat
	}
	params := cost{binary.LittleEndian.Uint32(raw[12:16]), binary.LittleEndian.Uint32(raw[16:20]), raw[20]}
	if params.memory < minMemory || params.memory > maxMemory || params.passes < 1 || params.passes > 10 || params.lanes < 1 || params.lanes > 8 {
		return nil, roster.Service{}, ErrFormat
	}
	v4 := netip.PrefixFrom(netip.AddrFrom4([4]byte(raw[21:25])), 24)
	v6 := netip.PrefixFrom(netip.AddrFrom16([16]byte(raw[25:saltOffset])), 48)
	if v4 != v4.Masked() || v6 != v6.Masked() || raw[25] != 0xfd {
		return nil, roster.Service{}, ErrFormat
	}
	if params.memory > memoryBudget {
		return nil, roster.Service{}, fmt.Errorf("%w (requires %d KiB, budget %d KiB)", ErrMemory, params.memory, memoryBudget)
	}
	derived := argon2.IDKey(password, raw[saltOffset:nonceOffset], params.passes, params.memory, params.lanes, chacha20poly1305.KeySize)
	defer clear(derived)
	cipher, err := chacha20poly1305.NewX(derived)
	if err != nil {
		return nil, roster.Service{}, err
	}
	var secret [32]byte
	defer clear(secret[:])
	if _, err := cipher.Open(secret[:0], raw[nonceOffset:headerSize], raw[headerSize:], raw[:headerSize]); err != nil {
		return nil, roster.Service{}, ErrAuthentication
	}
	key := keys.DeriveNetwork(secret)
	return key, networkPins(key, v4, v6), nil
}

func validPassword(password []byte) bool {
	return len(password) != 0 && len(password) <= MaxPassword && utf8.Valid(password)
}

func networkPins(key *keys.Network, v4, v6 netip.Prefix) roster.Service {
	return roster.Service{
		NetID: roster.NetID(key.ID()), NetPublic: roster.Key(key.SignPublic()), AdminPublic: roster.Key(key.AdminPublic()),
		IPv4: v4, IPv6: v6,
	}
}
