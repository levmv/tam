package roster

import (
	"crypto/sha256"
	"slices"
)

const MaxMobileClients = 64

// MobileListener is a Trojan/WebSocket endpoint behind the entry's TLS proxy.
type MobileListener struct {
	Socket string
	URL    string
}

type MobileEntry struct {
	Node NodeRef
	Exit NodeRef // Zero disables internet forwarding. The normal exit grant still applies.
	MobileListener
}

// MobileClient is one revocable profile bound to one entry identity.
// Only the administrator can recover its password.
type MobileClient struct {
	Name   string
	Entry  NodeRef
	Secret [16]byte `json:"-"`
	Salt   [16]byte `json:"-"`
}

type MobileVerifier struct {
	Salt   [16]byte `json:"-"`
	Digest Key      `json:"-"`
}

// MobileView configures one entry. TCP and exit permissions come from its
// ordinary NodeView, so changing mobile settings never widens a node's grants.
type MobileView struct {
	MobileListener
	Exit      NodeRef
	Verifiers []MobileVerifier
}

// MobileDigest binds the 56 ASCII hex bytes from a Trojan header to the
// stored verifier. Verifiers must be compared in constant time.
func MobileDigest(salt [16]byte, header [56]byte) Key {
	var input [72]byte
	copy(input[:16], salt[:])
	copy(input[16:], header[:])
	return sha256.Sum256(input[:])
}

func (l MobileListener) Valid() bool { return ValidWSSSocket(l.Socket) && ValidWSSURL(l.URL) }

// Conflicts reports whether the mobile and mesh listeners share a socket or URL.
func (l MobileListener) Conflicts(endpoints []Endpoint) bool {
	for _, endpoint := range endpoints {
		if endpoint.Profile == WSS && (endpoint.WSSSocket == l.Socket || endpoint.WSSURL == l.URL) {
			return true
		}
	}
	return false
}

func validateMobileSource(source Source, identities *[256]Identity) error {
	if len(source.MobileClients) == 0 && len(source.MobileEntries) == 0 {
		return nil
	}
	if len(source.MobileClients) > MaxMobileClients || len(source.MobileEntries) > MaxMembers {
		return ErrSize
	}
	var entries [256]*MobileEntry
	var previous uint8
	for i := range source.MobileEntries {
		entry := &source.MobileEntries[i]
		id := entry.Node.NodeID
		if id <= previous || !refValid(entry.Node, identities) || !entry.MobileListener.Valid() ||
			entry.Exit != (NodeRef{}) && !refValid(entry.Exit, identities) {
			return ErrValue
		}
		previous, entries[id] = id, entry
	}
	for _, n := range source.Nodes {
		if entry := entries[n.Identity.NodeID]; entry != nil && entry.Conflicts(n.Endpoints) {
			return ErrValue
		}
	}
	secrets := make(map[[16]byte]bool, len(source.MobileClients))
	last := ""
	for _, client := range source.MobileClients {
		if !ValidLabel(client.Name) || client.Name <= last || entries[client.Entry.NodeID] == nil ||
			!refValid(client.Entry, identities) || client.Secret == ([16]byte{}) ||
			client.Salt == ([16]byte{}) || secrets[client.Secret] {
			return ErrValue
		}
		last, secrets[client.Secret] = client.Name, true
	}
	return nil
}

func validateMobileView(view MobileView, service Service) error {
	if len(view.Verifiers) > MaxMobileClients {
		return ErrSize
	}
	if !view.MobileListener.Valid() || len(view.Verifiers) == 0 {
		return ErrValue
	}
	if exit := view.Exit; exit != (NodeRef{}) {
		hash := KeyHash(exit.DHPublic)
		if exit.DHPublic == (Key{}) || !slices.ContainsFunc(service.Members, func(m Member) bool {
			return m.NodeID == exit.NodeID && m.DHHash == hash
		}) {
			return ErrValue
		}
	}
	seen := make(map[MobileVerifier]bool, len(view.Verifiers))
	for _, verifier := range view.Verifiers {
		if verifier.Salt == ([16]byte{}) || verifier.Digest == (Key{}) || seen[verifier] {
			return ErrValue
		}
		seen[verifier] = true
	}
	return nil
}
