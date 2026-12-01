// Package testnet builds reproducible fixtures through the production roster
// compiler and cryptography. All secrets are predictable. This package belongs
// only in tests and measurement tools, never in init/join or daemon code.
package testnet

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"

	"tam/internal/acl"
	"tam/internal/keys"
	"tam/internal/roster"
)

// Network exposes editable administrative inputs and test-only identities.
// Publish advances a single entropy stream across revisions and sibling
// branches, so unchanged views are never resealed with rewound randomness.
type Network struct {
	Keys        *keys.Network
	Nodes       []*keys.Node
	NetSecret   [32]byte
	NodeSecrets [][32]byte
	Service     roster.Service
	Source      roster.Source
	random      stream
}

// New creates a deterministic network with node IDs 1..count and groups for
// exits and trusted nodes. Default rules allow trusted nodes to contact all
// members on all TCP/UDP ports, use Echo and access Lan; all members may use exits.
//
// With restricted false, node 1 joins trusted; otherwise all groups start empty.
// Every node starts with Functions disabled and selects all relays.
func New(seed [32]byte, count int, restricted bool) (*Network, error) {
	if count < 1 || count > roster.MaxMembers {
		return nil, roster.ErrSize
	}
	n := &Network{random: stream{seed: seed, used: 32}}
	n.NetSecret = derive(seed, "network", 0)
	n.Keys = keys.DeriveNetwork(n.NetSecret)
	n.Service = roster.Service{NetID: roster.NetID(n.Keys.ID()), NetPublic: roster.Key(n.Keys.SignPublic()), AdminPublic: roster.Key(n.Keys.AdminPublic()),
		IPv4: netip.MustParsePrefix("10.77.0.0/24"), IPv6: roster.DefaultIPv6(roster.NetID(n.Keys.ID()))}
	n.Source = roster.Source{PayloadVersion: roster.SourceVersion, Groups: []roster.Group{{Name: "exits"}, {Name: "trusted"}},
		Rules: []roster.Rule{
			{Source: roster.Selector{Kind: "group", Group: "trusted"}, Destination: roster.Selector{Kind: "members"},
				Rights: roster.Rights{TCP: []roster.Interval{{1, 65535}}, UDP: []roster.Interval{{1, 65535}}, Echo: true, Lan: true}},
			{Source: roster.Selector{Kind: "members"}, Destination: roster.Selector{Kind: "group", Group: "exits"}, Rights: roster.Rights{Exit: true}},
		}}
	for i := 1; i <= count; i++ {
		secret := derive(seed, "node", uint64(i))
		key := keys.DeriveNode(secret)
		identity := roster.Identity{NodeID: uint8(i), DHPublic: roster.Key(key.DHPublic()), SignPublic: roster.Key(key.SignPublic())}
		n.Nodes = append(n.Nodes, key)
		n.NodeSecrets = append(n.NodeSecrets, secret)
		n.Service.Members = append(n.Service.Members, roster.Member{NodeID: uint8(i), DHHash: roster.KeyHash(identity.DHPublic), SignHash: roster.KeyHash(identity.SignPublic)})
		n.Source.Nodes = append(n.Source.Nodes, roster.SourceNode{Identity: identity, Name: fmt.Sprintf("host-%03d", i),
			ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}})
	}
	if !restricted {
		n.Source.Groups[1].Members = []roster.NodeRef{n.Source.Nodes[0].Identity.Ref()}
	}
	if _, err := acl.Compile(n.Service, n.Source, roster.DefaultLimits()); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}

// Close releases the fixture's key contexts and clears its predictable secrets.
// Service metadata and source settings remain available for assertions.
func (n *Network) Close() {
	if n == nil {
		return
	}
	n.Keys.Close()
	for _, node := range n.Nodes {
		node.Close()
	}
	clear(n.NetSecret[:])
	clear(n.NodeSecrets)
	n.random = stream{used: 32, exhausted: true}
}

// Publish always uses production validation, compilation, sealing and signing.
// The returned bytes have no test-specific wire format or validation bypass.
func (n *Network) Publish(version uint64, parents []roster.Revision, limits roster.Limits) ([]byte, error) {
	if n == nil || n.Keys.IsClosed() {
		return nil, keys.ErrClosed
	}
	p, err := acl.Compile(n.Service, n.Source, limits)
	if err != nil {
		return nil, err
	}
	return p.Sign(roster.LocalNetworkKey{Network: n.Keys}, version, parents, &n.random)
}

func derive(seed [32]byte, domain string, counter uint64) [32]byte {
	h := sha256.New()
	h.Write([]byte("tam/testnet/" + domain + "/v1\x00"))
	h.Write(seed[:])
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], counter)
	h.Write(b[:])
	return [32]byte(h.Sum(nil))
}

type stream struct {
	seed      [32]byte
	counter   uint64
	block     [32]byte
	used      int
	exhausted bool
}

func (s *stream) Read(dst []byte) (int, error) {
	written := 0
	for len(dst) != 0 {
		if s.used == 32 {
			if s.exhausted {
				return written, io.EOF
			}
			s.block = derive(s.seed, "sections", s.counter)
			s.exhausted = s.counter == ^uint64(0)
			s.counter++
			s.used = 0
		}
		n := copy(dst, s.block[s.used:])
		s.used += n
		written += n
		dst = dst[n:]
	}
	return written, nil
}
