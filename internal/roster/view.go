package roster

import (
	"net/netip"

	"tam/internal/session/envelope"
)

// ValidateView checks facts visible to this recipient, without requiring access
// to anyone else's plaintext view. It rejects disclosure to incoming-only peers
// and checks referenced keys/admissions, but cannot prove cross-node symmetry or
// reconstruct the hidden source rules; the administrative compiler does that.
func ValidateView(view NodeView, service Service) error {
	if view.PayloadVersion != PayloadVersion {
		return ErrVersion
	}
	// Bound the name lookup below even for views constructed directly in Go.
	if len(view.Names) > MaxMembers {
		return ErrSize
	}
	if err := ValidateService(service); err != nil {
		return err
	}
	self := view.Self
	if self.ExitMaxMbps > MaxExitMbps || self.Functions.ExitIPv6 && !self.Functions.Exit {
		return ErrValue
	}
	if err := validateLocal(self.Identity, self.Name, self.Endpoints, service); err != nil {
		return err
	}
	var identities [256]Identity
	var relays [256]bool
	var exitIPv6Peers [256]bool
	identities[self.Identity.NodeID], relays[self.Identity.NodeID] = self.Identity, self.Functions.Relay
	var previous uint8
	for _, peer := range view.Peers {
		id := peer.Identity.NodeID
		if id <= previous || id == self.Identity.NodeID {
			return ErrValue
		}
		if err := CheckIdentity(peer.Identity, service); err != nil {
			return err
		}
		identities[id], relays[id], exitIPv6Peers[id], previous = peer.Identity, peer.Relay, peer.ExitIPv6, id
	}
	var admissions [256]*Admission
	previous = 0
	for i := range view.Admissions {
		a := &view.Admissions[i]
		if a.Node.NodeID <= previous || a.Node.NodeID == self.Identity.NodeID || !refValid(a.Node, &identities) || !profilesValid(a.Profiles) {
			return ErrValue
		}
		if !a.UDPEnvelope[0].Valid() || !a.UDPEnvelope[1].Valid() ||
			a.UDPEnvelope != ([2]envelope.KeySet{}) && !hasProfile(a.Profiles, UDP) {
			return ErrValue
		}
		admissions[a.Node.NodeID], previous = a, a.Node.NodeID
	}
	var outgoing [256]bool
	var outgoingExit [256]bool
	for direction, grants := range [][]Grant{view.Inbound, view.Outbound} {
		previous, count := uint8(0), 0
		for _, grant := range grants {
			id := grant.Node.NodeID
			if id <= previous || !refValid(grant.Node, &identities) || admissions[id] == nil || grant.Rights.Empty() {
				return ErrValue
			}
			if err := ValidateRights(grant.Rights, MaxInboundIntervals); err != nil {
				return err
			}
			if direction == 0 && (grant.Rights.Exit && !self.Functions.Exit || grant.Rights.Lan && !self.Functions.Lan) {
				return ErrValue
			}
			count += len(grant.Rights.TCP) + len(grant.Rights.UDP)
			if direction == 0 && count > MaxInboundIntervals {
				return ErrSize
			}
			if direction == 1 {
				outgoing[id] = true
				outgoingExit[id] = grant.Rights.Exit
			}
			previous = id
		}
	}
	for id, hasIPv6 := range exitIPv6Peers {
		if hasIPv6 && !outgoingExit[id] {
			return ErrValue
		}
	}
	var background [256]bool
	if !refsValid(view.Background, &identities) {
		return ErrValue
	}
	for _, ref := range view.Background {
		a := admissions[ref.NodeID]
		if a == nil || len(a.Profiles) == 0 || !relays[ref.NodeID] {
			return ErrValue
		}
		background[ref.NodeID] = true
	}
	previous = 0
	selfName := false
	seenNames := make(map[string]bool, len(view.Names))
	for _, name := range view.Names {
		id := name.NodeID
		if !validID(id) || id <= previous || identities[id].NodeID != id || !ValidNodeName(name.Name) || seenNames[name.Name] {
			return ErrValue
		}
		if id == self.Identity.NodeID {
			if name.Name != self.Name {
				return ErrValue
			}
			selfName = true
		} else if !outgoing[id] && !background[id] {
			return ErrValue
		}
		seenNames[name.Name], previous = true, id
	}
	if !selfName {
		return ErrValue
	}
	previous = 0
	for _, dial := range view.Dial {
		id := dial.Node.NodeID
		if id <= previous || !refValid(dial.Node, &identities) || !outgoing[id] && !background[id] || admissions[id] == nil {
			return ErrValue
		}
		if len(dial.Endpoints) > maxEndpoints {
			return ErrSize
		}
		lastName := ""
		var used [maxEndpoints]bool
		for _, endpoint := range dial.Endpoints {
			var address netip.AddrPort
			if len(endpoint.Addresses) != 0 {
				address = endpoint.Addresses[0]
			}
			index, err := endpointSlot(endpoint.Profile, address, endpoint.WSSURL, endpoint.Envelope)
			if err != nil {
				return err
			}
			if !ValidLabel(endpoint.Name) || endpoint.Name <= lastName || !hasProfile(admissions[id].Profiles, endpoint.Profile) || used[index] {
				return ErrValue
			}
			family := 6
			if address.Addr().Is4() {
				family = 4
			}
			if endpoint.Profile == WSS && len(endpoint.Addresses) != 0 ||
				endpoint.Profile == UDP && endpoint.Envelope != (envelope.KeySet{}) ||
				!addressesValid(endpoint.Addresses, family) {
				return ErrValue
			}
			used[index], lastName = true, endpoint.Name
		}
		previous = id
	}
	if !authorsValid(view.LSAAuthors, &identities) {
		return ErrValue
	}
	if !self.Functions.Relay && len(view.LSAGrants) != 0 {
		return ErrValue
	}
	previous = 0
	for _, grant := range view.LSAGrants {
		id := grant.Recipient.NodeID
		if id <= previous || !refValid(grant.Recipient, &identities) || admissions[id] == nil || !authorsValid(grant.Authors, &identities) {
			return ErrValue
		}
		previous = id
	}
	if self.Functions.Relay && len(view.LSAGrants) != len(view.Admissions) {
		return ErrValue
	}
	if len(view.Modules) > 1 {
		return ErrSize
	}
	for _, module := range view.Modules {
		if module.Type != NodeServicesSection || module.PayloadVersion == 0 {
			return ErrValue
		}
	}
	return nil
}

func authorsValid(authors []uint8, identities *[256]Identity) bool {
	var previous uint8
	for _, id := range authors {
		if !validID(id) || id <= previous || identities[id].NodeID != id {
			return false
		}
		previous = id
	}
	return len(authors) <= MaxMembers
}
