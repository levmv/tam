package routing

import (
	"crypto/ed25519"
	"errors"

	"tam/internal/keys"
	"tam/internal/wire"
)

const (
	lsaDomain     = "tam/lsa\x00"
	lsaPrefixSize = len(lsaDomain) + 16
)

var (
	ErrLSAAuthor = errors.New("routing: LSA author is not admitted")
	ErrSignature = errors.New("routing: invalid LSA signature")
)

// SignLSA writes a signed announcement using the local node's key. The caller
// supplies that node's roster ID and revision. The signature in lsa is ignored.
func SignLSA(dst []byte, lsa wire.LSA, network [16]byte, key *keys.Node) (int, error) {
	var signed [lsaPrefixSize + wire.MaxLSASize]byte
	copy(signed[:], lsaDomain)
	copy(signed[len(lsaDomain):lsaPrefixSize], network[:])
	body := signed[lsaPrefixSize:]
	n, err := wire.EncodeLSA(body, lsa)
	if err != nil {
		return 0, err
	}
	if len(dst) < n {
		return 0, wire.ErrSize
	}
	end := n - wire.LSASignatureSize
	sig, err := key.Sign(signed[:lsaPrefixSize+end])
	if err != nil {
		return 0, err
	}
	copy(body[end:n], sig[:])
	copy(dst, body[:n])
	return n, nil
}

// VerifyLSA authenticates a body using keyFor to look up the decoded Origin in
// the current admission policy. keyFor must return false for a denied author.
// The caller checks freshness separately and keeps src stable during the call.
func VerifyLSA(src []byte, network [16]byte, keyFor func(uint8) ([ed25519.PublicKeySize]byte, bool)) (wire.LSA, error) {
	lsa, err := wire.DecodeLSA(src)
	if err != nil {
		return wire.LSA{}, err
	}
	public, admitted := keyFor(lsa.Origin)
	if !admitted {
		return wire.LSA{}, ErrLSAAuthor
	}
	var signed [lsaPrefixSize + wire.MaxLSASize - wire.LSASignatureSize]byte
	copy(signed[:], lsaDomain)
	copy(signed[len(lsaDomain):lsaPrefixSize], network[:])
	n := copy(signed[lsaPrefixSize:], src[:len(src)-wire.LSASignatureSize])
	if !ed25519.Verify(public[:], signed[:lsaPrefixSize+n], lsa.Signature[:]) {
		return wire.LSA{}, ErrSignature
	}
	return lsa, nil
}
