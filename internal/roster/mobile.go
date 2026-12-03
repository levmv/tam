package roster

import (
	"crypto/sha256"
	"slices"
)

const MaxMobileClients = 64

const (
	mobileFlagMesh uint8 = 1 << iota
	mobileFlagExit
)

// MobileListener is a Trojan/WebSocket endpoint behind the entry's TLS proxy.
type MobileListener struct {
	Socket string
	URL    string
}

// MobileEntry configures the Trojan/WebSocket listener hosted by one mesh node.
// Per-profile internet exit and mesh TCP access live on MobileClient.
type MobileEntry struct {
	Node NodeRef
	MobileListener
}

// MobileClient is one revocable profile bound to one entry identity.
// Only the administrator can recover its password.
// Exit selects the internet exit (zero disables internet forwarding; the entry
// node's normal exit grant still applies). Mesh grants access to the entry
// node's outbound TCP grants and .tam / custom DNS catalog.
type MobileClient struct {
	Name   string
	Entry  NodeRef
	Exit   NodeRef
	Mesh   bool
	Secret [16]byte `json:"-"`
	Salt   [16]byte `json:"-"`
}

// MobileVerifier is the entry-side credential and compiled access scope for one
// mobile profile.
type MobileVerifier struct {
	Salt   [16]byte `json:"-"`
	Digest Key      `json:"-"`
	Exit   NodeRef  `json:"-"`
	Mesh   bool     `json:"-"`
}

// MobileView configures one entry. TCP and exit permissions still come from its
// ordinary NodeView, so mobile profile settings only select or narrow access
// and never widen the entry node's grants.
type MobileView struct {
	MobileListener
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
		if id <= previous || !refValid(entry.Node, identities) || !entry.MobileListener.Valid() {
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
			!refValid(client.Entry, identities) ||
			client.Exit != (NodeRef{}) && !refValid(client.Exit, identities) ||
			client.Secret == ([16]byte{}) || client.Salt == ([16]byte{}) || secrets[client.Secret] {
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
	type credentialKey struct {
		salt   [16]byte
		digest Key
	}
	seen := make(map[credentialKey]bool, len(view.Verifiers))
	for _, verifier := range view.Verifiers {
		key := credentialKey{salt: verifier.Salt, digest: verifier.Digest}
		if verifier.Salt == ([16]byte{}) || verifier.Digest == (Key{}) || seen[key] {
			return ErrValue
		}
		if exit := verifier.Exit; exit != (NodeRef{}) {
			hash := KeyHash(exit.DHPublic)
			if exit.DHPublic == (Key{}) || !slices.ContainsFunc(service.Members, func(m Member) bool {
				return m.NodeID == exit.NodeID && m.DHHash == hash
			}) {
				return ErrValue
			}
		}
		seen[key] = true
	}
	return nil
}
