// Package keys derives node and network identities using domain-separated
// HKDF-SHA256 on explicit 32-byte secrets.
//
// Node and Network have a single owner. Pass pointers to consumers and never
// copy the objects. The owner closes them after use; Close must not run
// concurrently with other operations. Public metadata remains available after
// Close. Callers own and must clear any private-key copies they request.
package keys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"

	"tam/internal/session/noise"
)

var ErrClosed = errors.New("keys: key context is closed or uninitialized")

// Node holds the static keypairs and local flow key derived from NodeSecret.
// X25519 authenticates handshakes and decrypts roster sections; Ed25519 signs
// node announcements and join requests.
type Node struct {
	noCopy      noCopy
	active      bool
	dhPrivate   [32]byte
	dhPublic    [32]byte
	signPrivate [ed25519.PrivateKeySize]byte // Seed followed by the public key.
	flowKey     [16]byte
}

// Network holds the administrative keypairs derived from NetSecret. Its
// Ed25519 key signs roster headers and invitations; its X25519 Admin key
// encrypts the roster's administrative Source section.
type Network struct {
	noCopy       noCopy
	active       bool
	signPrivate  [ed25519.PrivateKeySize]byte
	adminPrivate [32]byte
	adminPublic  [32]byte
	id           [16]byte
}

// derive uses HKDF-SHA256, empty salt and the exact ASCII label without a NUL.
// DH outputs stay as raw 32-byte material; X25519 performs its own clamping.
func derive(secret [32]byte, label string) [32]byte {
	defer clear(secret[:])
	b, err := hkdf.Key(sha256.New, secret[:], nil, label, 32)
	if err != nil {
		panic("keys: invalid fixed HKDF parameters")
	}
	var result [32]byte
	copy(result[:], b)
	clear(b)
	return result
}

func dhPublic(private [32]byte) [32]byte {
	defer clear(private[:])
	k, _ := ecdh.X25519().NewPrivateKey(private[:]) // Fixed length cannot fail.
	return [32]byte(k.PublicKey().Bytes())
}

func signingKey(seed [32]byte) [ed25519.PrivateKeySize]byte {
	defer clear(seed[:])
	private := ed25519.NewKeyFromSeed(seed[:])
	defer clear(private)
	return [ed25519.PrivateKeySize]byte(private)
}

func DeriveNode(secret [32]byte) *Node {
	defer clear(secret[:])
	n := &Node{active: true}
	n.dhPrivate = derive(secret, "tam/node/x25519/v1")
	n.dhPublic = dhPublic(n.dhPrivate)
	sign := derive(secret, "tam/node/ed25519/v1")
	defer clear(sign[:])
	n.signPrivate = signingKey(sign)
	flow := derive(secret, "tam/node/flow/v1")
	copy(n.flowKey[:], flow[:])
	clear(flow[:])
	return n
}

func DeriveNetwork(secret [32]byte) *Network {
	defer clear(secret[:])
	n := &Network{active: true}
	sign := derive(secret, "tam/net/ed25519/v1")
	defer clear(sign[:])
	n.signPrivate = signingKey(sign)
	n.adminPrivate = derive(secret, "tam/net/admin-x25519/v1")
	n.adminPublic = dhPublic(n.adminPrivate)
	n.id = NetID(n.SignPublic())
	return n
}

// NetID is the first 16 bytes of SHA-256("tam/netid\x00" || public), where
// public is the network's Ed25519 signing key.
func NetID(public [32]byte) [16]byte {
	var input [42]byte
	copy(input[:], "tam/netid\x00")
	copy(input[10:], public[:])
	h := sha256.Sum256(input[:])
	return [16]byte(h[:16])
}

func (n *Node) DHPublic() [32]byte   { return n.dhPublic }
func (n *Node) SignPublic() [32]byte { return [32]byte(n.signPrivate[ed25519.SeedSize:]) }
func (n *Network) SignPublic() [32]byte {
	return [32]byte(n.signPrivate[ed25519.SeedSize:])
}
func (n *Network) AdminPublic() [32]byte { return n.adminPublic }
func (n *Network) ID() [16]byte          { return n.id }

// IsClosed also reports true for a nil pointer or an uninitialized object.
func (n *Node) IsClosed() bool { return n == nil || !n.active }

// IsClosed also reports true for a nil pointer or an uninitialized object.
func (n *Network) IsClosed() bool { return n == nil || !n.active }

// DHPrivate returns an owned copy for one cryptographic operation. The caller
// must clear it when finished, including when that operation fails.
func (n *Node) DHPrivate() ([32]byte, error) {
	if n.IsClosed() {
		return [32]byte{}, ErrClosed
	}
	return n.dhPrivate, nil
}

// FlowKey returns an owned copy for local scheduling. The caller clears it
// after initializing the hash.
func (n *Node) FlowKey() ([16]byte, error) {
	if n.IsClosed() {
		return [16]byte{}, ErrClosed
	}
	return n.flowKey, nil
}

// UnwrapAdminKey opens one roster section key with the administrative key.
func (n *Network) UnwrapAdminKey(prologue, message []byte) ([32]byte, error) {
	if n.IsClosed() {
		return [32]byte{}, ErrClosed
	}
	return noise.UnwrapKey(n.adminPrivate, prologue, message)
}

// Sign signs message with the node's Ed25519 key.
func (n *Node) Sign(message []byte) ([ed25519.SignatureSize]byte, error) {
	if n.IsClosed() {
		return [ed25519.SignatureSize]byte{}, ErrClosed
	}
	return [ed25519.SignatureSize]byte(ed25519.Sign(n.signPrivate[:], message)), nil
}

// Sign signs message with the network's Ed25519 key.
func (n *Network) Sign(message []byte) ([ed25519.SignatureSize]byte, error) {
	if n.IsClosed() {
		return [ed25519.SignatureSize]byte{}, ErrClosed
	}
	return [ed25519.SignatureSize]byte(ed25519.Sign(n.signPrivate[:], message)), nil
}

// Close clears owned private bytes and disables cryptographic operations.
// Public keys remain available. Close is safe to repeat, including on nil.
func (n *Node) Close() {
	if n != nil {
		n.active = false
		clear(n.dhPrivate[:])
		clear(n.signPrivate[:ed25519.SeedSize])
		clear(n.flowKey[:])
	}
}

// Close clears owned private bytes and disables cryptographic operations.
// Public keys and NetID remain available. Close is safe to repeat, including on nil.
func (n *Network) Close() {
	if n != nil {
		n.active = false
		clear(n.adminPrivate[:])
		clear(n.signPrivate[:ed25519.SeedSize])
	}
}

// noCopy makes accidental copies of owned key material visible to go vet.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
