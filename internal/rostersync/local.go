// Package rostersync provides bounded file and cryptographic work for roster
// exchange. Workers run outside the node event loop; results contain only
// immutable local policy and small transfer chunks, never a complete body.
package rostersync

import (
	"errors"
	"slices"

	"tam/internal/keys"
	"tam/internal/roster"
)

var ErrRevoked = errors.New("roster: local identity is not a member")

// Policy contains only the addressed node's authenticated plaintext. Its slices
// are immutable and can be shared by the engine and an applying adapter.
type Policy struct {
	Service  roster.Service
	View     roster.NodeView
	Revision roster.Revision
	Services *roster.NodeServices
}

func (p *Policy) DNSAliases() []roster.DNSAlias {
	if p.Services != nil {
		return p.Services.DNSAliases
	}
	return nil
}

// Local distinguishes a valid container with an unusable own section from an
// invalid container. Err requires blocking participation; ModuleErr disables
// only optional services. A nil Policy is the blocking policy.
type Local struct {
	Revision       roster.Revision
	Service        roster.Service
	Policy         *Policy
	Err, ModuleErr error
}

// OpenLocal checks the pinned network and membership before opening any private
// section. A signed self-revocation is accepted even when no section can be
// opened by the former key. Unsupported service settings do not invalidate core
// participation.
func OpenLocal(d *roster.Document, pins roster.Service, key *keys.Node) (*Local, error) {
	service := d.Service()
	if err := roster.CheckNetwork(service, pins); err != nil {
		return nil, err
	}
	local := &Local{Revision: d.Revision(), Service: service}
	if key.IsClosed() {
		return nil, keys.ErrClosed
	}
	dh, sign := roster.KeyHash(roster.Key(key.DHPublic())), roster.KeyHash(roster.Key(key.SignPublic()))
	var id uint8
	for _, m := range service.Members {
		if m.DHHash == dh && m.SignHash == sign {
			id = m.NodeID
			break
		}
	}
	if id == 0 {
		local.Err = ErrRevoked
		return local, nil
	}
	view, err := d.OpenView(id, key)
	if err != nil {
		local.Err = err
		return local, nil
	}
	local.Policy = &Policy{Service: service, View: *view, Revision: d.Revision()}
	if len(view.Modules) != 0 {
		local.Policy.Services, local.ModuleErr = d.OpenNodeServices(*view, key)
	}
	return local, nil
}

// KernelEqual compares the access policy and the configured exit rate.
func KernelEqual(a, b *Policy) bool {
	return AccessEqual(a, b) && (!a.View.Self.Functions.Exit || a.View.Self.ExitMaxMbps == b.View.Self.ExitMaxMbps)
}

// AccessEqual compares connection permissions, including the identities
// behind unchanged addresses. The exit rate only changes packet limits.
func AccessEqual(a, b *Policy) bool {
	if a == nil || b == nil {
		return false
	}
	x, y := a.View, b.View
	if x.Self.Identity != y.Self.Identity || a.Service.IPv4 != b.Service.IPv4 || a.Service.IPv6 != b.Service.IPv6 ||
		x.Self.Functions.Exit != y.Self.Functions.Exit || x.Self.Functions.ExitIPv6 != y.Self.Functions.ExitIPv6 || x.Self.Functions.Lan != y.Self.Functions.Lan {
		return false
	}
	return grantsEqual(x.Inbound, y.Inbound, x.Peers, y.Peers, false) && grantsEqual(x.Outbound, y.Outbound, x.Peers, y.Peers, true)
}

func grantsEqual(a, b []roster.Grant, ap, bp []roster.Peer, checkExitIPv6 bool) bool {
	if len(a) != len(b) {
		return false
	}
	for i, grant := range a {
		other := b[i]
		pa, pb := peerByID(ap, grant.Node.NodeID), peerByID(bp, grant.Node.NodeID)
		if grant.Node != other.Node || !rightsEqual(grant.Rights, other.Rights) || pa.Identity != pb.Identity ||
			checkExitIPv6 && pa.ExitIPv6 != pb.ExitIPv6 {
			return false
		}
	}
	return true
}

func peerByID(peers []roster.Peer, id uint8) roster.Peer {
	for _, peer := range peers {
		if peer.Identity.NodeID == id {
			return peer
		}
	}
	return roster.Peer{}
}

func rightsEqual(a, b roster.Rights) bool {
	return a.Echo == b.Echo && a.Exit == b.Exit && a.Lan == b.Lan && slices.Equal(a.TCP, b.TCP) && slices.Equal(a.UDP, b.UDP)
}

// PolicyChange is retained until PolicyDone. Before is the last successfully
// applied policy, After is the target (nil blocks all participation). The
// adapter compares both when deleting conntrack, including key replacements.
// Before is nil on startup or after blocking participation. Connection reset
// at startup is requested separately by the adapter action.
type PolicyChange struct{ Before, After *Policy }
