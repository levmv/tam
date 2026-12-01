package join

import (
	"errors"
	"net/netip"
	"slices"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

var ErrPeerPending = errors.New("join: bootstrap peer has not accepted the approved revision")

// ChooseBootstrap uses the profiles admitted by both views. The signed
// invitation can supply an advertised address for the first link. The peer
// already runs its view, so dialing back still needs an entry in its catalog.
func ChooseBootstrap(joining, peer roster.NodeView) (Bootstrap, error) {
	return chooseBootstrap(joining, peer, true, netip.AddrPort{})
}

// DialBootstrap is used when the peer cannot start the reverse connection.
func DialBootstrap(joining, peer roster.NodeView) (Bootstrap, error) {
	return chooseBootstrap(joining, peer, false, netip.AddrPort{})
}

// ListenBootstrap uses the same address for delivery and the first link.
func ListenBootstrap(joining, peer roster.NodeView, address netip.AddrPort) (Bootstrap, error) {
	return chooseBootstrap(joining, peer, true, address)
}

func chooseBootstrap(joining, peer roster.NodeView, listen bool, target netip.AddrPort) (Bootstrap, error) {
	a, b := joining.Self.Identity.Ref(), peer.Self.Identity.Ref()
	if a.NodeID == b.NodeID {
		return Bootstrap{}, ErrPeerPolicy
	}
	bootstrap := Bootstrap{PeerID: b.NodeID, PeerKey: b.DHPublic}
	if admitsProfile(joining, b, roster.UDP) && admitsProfile(peer, a, roster.UDP) {
		for _, endpoint := range advertisedEndpoints(peer, roster.UDP) {
			if len(endpoint.Addresses) == 0 {
				continue
			}
			if !bootstrap.DialTo.IsValid() {
				bootstrap.DialTo = endpoint.Addresses[0]
			} else {
				bootstrap.DialToAlt = endpoint.Addresses[0]
			}
		}
		if listen {
			bootstrap.ListenAt = listenAddress(peer, joining, target)
		}
	}
	if admitsProfile(joining, b, roster.TCP) && admitsProfile(peer, a, roster.TCP) {
		for _, endpoint := range advertisedEndpoints(peer, roster.TCP) {
			if len(endpoint.Addresses) == 0 {
				continue
			}
			if !bootstrap.TCPDialTo.IsValid() {
				bootstrap.TCPDialTo = endpoint.Addresses[0]
				bootstrap.TCPEnvelope = endpoint.Envelope.Current
			} else {
				bootstrap.TCPDialToAlt = endpoint.Addresses[0]
				bootstrap.TCPEnvelopeAlt = endpoint.Envelope.Current
			}
		}
	}
	for family, bind := range bootstrap.Binds() {
		if bind.IsValid() {
			bootstrap.Envelopes[family] = BootstrapEnvelope{Local: receiveSecret(joining, family == 0), Peer: receiveSecret(peer, family == 0)}
		}
	}
	if bootstrap.valid() && (!target.IsValid() || target == bootstrap.ListenAt) {
		return bootstrap, nil
	}
	return Bootstrap{}, ErrPeerPolicy
}

func receiveSecret(view roster.NodeView, ipv4 bool) envelope.Secret {
	if ep, ok := udpListener(view, ipv4); ok {
		return ep.Envelope.Current
	}
	return envelope.Secret{}
}

func udpListener(view roster.NodeView, ipv4 bool) (roster.Endpoint, bool) {
	for _, ep := range view.Self.Endpoints {
		if ep.Profile == roster.UDP && ep.Listen.Addr().Is4() == ipv4 {
			return ep, true
		}
	}
	return roster.Endpoint{}, false
}

func admitsProfile(view roster.NodeView, peer roster.NodeRef, profile roster.Profile) bool {
	for _, admission := range view.Admissions {
		if admission.Node == peer {
			return slices.Contains(admission.Profiles, profile)
		}
	}
	return false
}

func advertisedEndpoints(view roster.NodeView, profile roster.Profile) [2]roster.Endpoint {
	var found [2]roster.Endpoint
	for _, endpoint := range view.Self.Endpoints {
		if endpoint.Profile != profile || len(endpoint.Addresses) == 0 {
			continue
		}
		family := bootstrapFamily(endpoint.Addresses[0])
		if len(found[family].Addresses) == 0 {
			found[family] = endpoint
		}
	}
	return found
}

func listenAddress(from, to roster.NodeView, target netip.AddrPort) netip.AddrPort {
	for _, peer := range from.Dial {
		if peer.Node != to.Self.Identity.Ref() {
			continue
		}
		for _, dial := range peer.Endpoints {
			if dial.Profile != roster.UDP {
				continue
			}
			for _, endpoint := range to.Self.Endpoints {
				if endpoint.Name != dial.Name || endpoint.Profile != roster.UDP {
					continue
				}
				for _, address := range dial.Addresses {
					if target.IsValid() && target != address {
						continue
					}
					// The joining node has to bind the advertised port.
					if _, ok := udpListener(from, address.Addr().Is4()); !ok || address.Port() != endpoint.Listen.Port() {
						continue
					}
					if slices.Contains(endpoint.Addresses, address) {
						return address
					}
				}
			}
		}
	}
	return netip.AddrPort{}
}

// PeerAcceptance is the selected peer's reported durable acceptance. The
// caller obtains it locally or from that authenticated peer.
type PeerAcceptance struct {
	Peer     roster.NodeRef
	Accepted roster.Revision
}

// Issue checks both request keys and the selected peer's acceptance before
// signing. The two views must describe the approved revision.
func Issue(key *keys.Network, request Request, approved roster.Revision, joining, peer roster.NodeView, observed PeerAcceptance) (string, error) {
	self := joining.Self.Identity
	if self.DHPublic != request.DHPublic || self.SignPublic != request.SignPublic {
		return "", ErrWrongNode
	}
	bootstrap, err := ChooseBootstrap(joining, peer)
	if err != nil {
		return "", err
	}
	if observed.Peer != peer.Self.Identity.Ref() || observed.Accepted != approved {
		return "", ErrPeerPending
	}
	return SignInvite(key, Invite{RequestHash: request.Hash(), NodeID: self.NodeID, Anchor: approved, Bootstrap: bootstrap})
}
