package node

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"tam/internal/roster"
)

// MeshTarget describes the ordinary mesh addresses and the requested TCP grant.
type MeshTarget struct {
	NodeID  uint8
	Name    string
	Source  [2]netip.Addr // IPv4, IPv6.
	Address [2]netip.Addr
	Allowed bool
}

// VisibleNode pairs a name from the local policy with its mesh addresses.
type VisibleNode struct {
	NodeID uint8      `json:"node_id"`
	Name   string     `json:"name"`
	IPv4   netip.Addr `json:"ipv4"`
	IPv6   netip.Addr `json:"ipv6"`
	Local  bool       `json:"local,omitempty"`
}

func (n *Node) controlNodeList(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID}
	p := n.ReadyPolicy()
	if p == nil {
		a.Err = ErrBusy
		return a
	}
	addressing := p.Service
	// Policy validation already checked membership for each name.
	addressing.Members = nil
	entries := make([]VisibleNode, 0, len(p.View.Names))
	for _, name := range p.View.Names {
		v4, _ := addressing.Address(name.NodeID, false, false)
		v6, _ := addressing.Address(name.NodeID, true, false)
		entries = append(entries, VisibleNode{
			NodeID: name.NodeID, Name: name.Name, IPv4: v4, IPv6: v6, Local: name.NodeID == p.View.Self.Identity.NodeID,
		})
	}
	a.Target = entries
	return a
}

func (n *Node) controlMeshTarget(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID, Status: n.Status()}
	p := n.ReadyPolicy()
	if p == nil {
		a.Err = ErrBusy
		return a
	}
	id := n.sessions.knownID(c.Name)
	for _, entry := range p.View.Names {
		if entry.NodeID != id {
			continue
		}
		self := p.View.Self.Identity.NodeID
		target := MeshTarget{NodeID: id, Name: entry.Name, Allowed: self == id}
		for i := range 2 {
			target.Source[i], _ = p.Service.Address(self, i == 1, false)
			target.Address[i], _ = p.Service.Address(id, i == 1, false)
		}
		if c.Port != 0 && !target.Allowed {
			i, ok := slices.BinarySearchFunc(p.View.Outbound, id, func(grant roster.Grant, id uint8) int {
				return cmp.Compare(grant.Node.NodeID, id)
			})
			if ok {
				rights := p.View.Outbound[i].Rights
				// Exit grants include access to the exit's DNS listener.
				target.Allowed = c.Port == roster.DNSPort && rights.Exit || slices.ContainsFunc(rights.TCP, func(p roster.Interval) bool {
					return p[0] <= c.Port && c.Port <= p[1]
				})
			}
		}
		a.Target = target
		return a
	}
	a.Err = ErrUnknownPeer
	return a
}

// LocalAccess borrows immutable slices from the accepted policy.
type LocalAccess struct {
	Names    []roster.Name
	Inbound  []roster.Grant
	Outbound []roster.Grant
}

func (n *Node) controlAccess(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID}
	if n.status.Phase != BootReady || !n.dataReady() || n.Policy() == nil {
		a.Err = ErrBusy
		return a
	}
	view := &n.Policy().View
	a.Target = &LocalAccess{Names: view.Names, Inbound: view.Inbound, Outbound: view.Outbound}
	return a
}

// RosterRefresh reports whether a peer answered the pre-signing check.
// Pending roster transfers can outlast the probe window.
type RosterRefresh struct {
	Online bool
}

// A failed policy application is reported to the caller while the daemon retries it.
func (n *Node) refreshRoster(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID}
	if err := n.status.Err; err != nil {
		a.Err = err
		return a
	}
	if err := n.status.PolicyErr; err != nil {
		a.Err = err
		return a
	}
	r, e := n.roster, n.sessions
	if n.status.Phase != BootReady || r == nil || r.accepted == nil {
		a.Err = ErrBusy
		return a
	}
	busy := r.transition != nil
	for _, v := range r.receivers {
		busy = busy || v != nil && v.step != discardDocument && v.step != acceptDocument
	}
	online := false
	probeWindow := n.now < After(c.Since, 2*Second)
	if e != nil {
		for _, peer := range e.peers {
			if !r.peerCurrent(peer) {
				continue
			}
			link := r.link(peer)
			if link == nil {
				// A non-relay peer reached through an active relay can ignore
				// direct INITs after closing for idle; the relay carries its updates.
				if e.canIdleDirect(peer) && e.routes.hasRelayPath(e, peer.identity.NodeID) {
					continue
				}
				if probeWindow && peer.rosterRefresh != c.Since && e.demand(peer.identity.NodeID) {
					peer.rosterRefresh = c.Since
				}
				busy = busy || probeWindow && peer.rosterRefresh == c.Since
				continue
			}
			g := link.current
			busy = busy || r.wantRoster(peer)
			if g.rosterProbe >= c.Since && g.remoteRevision == peer.rosterHint {
				online = true
				continue
			}
			if probeWindow {
				g.nextProbe, g.probeUrgent = n.now, true
				e.scheduleMaintenance(n.now)
				busy = true
			}
		}
	}
	if busy {
		a.Err = ErrBusy
	}
	a.Target = RosterRefresh{Online: online}
	return a
}

func (n *Node) peerAccepted(c Control) error {
	e := n.sessions
	if n.status.Phase != BootReady || !n.dataReady() || e == nil || e.policy == nil {
		return ErrBusy
	}
	if c.Peer == e.self {
		if c.PeerKey != e.policy.View.Self.Identity.DHPublic {
			return ErrUnknownPeer
		}
		if n.acceptedRevision() != c.Revision {
			return ErrBaseChanged
		}
		return nil
	}
	p := e.peers[c.Peer]
	if p == nil || !p.direct || p.identity.DHPublic != c.PeerKey {
		return ErrUnknownPeer
	}
	for _, link := range p.links {
		if link != nil && e.pathConfirmed(link) && link.current.remoteRevision == c.Revision {
			return nil
		}
	}
	// A peer reached via a live relay announces its accepted revision in a
	// signed LSA, even while direct links between non-relay nodes stay closed.
	if e.canIdleDirect(p) && e.routes.hasRelayPath(e, c.Peer) {
		if e.lsa != nil && e.lsa.live.has(c.Peer) && e.lsa.authors[c.Peer].Identity == p.identity {
			if s := e.lsa.slots[c.Peer]; s != nil && s.record.revision() == c.Revision {
				return nil
			}
		}
		return ErrBusy
	}
	e.demand(c.Peer)
	return ErrBusy
}

// Allow time to copy the invitation to a waiting listener. Use the ordinary
// link backoff throughout this window so an absent node does not keep us busy.
const listenBootstrapWindow = 5 * 60 * Second

func (n *Node) connectBootstrap(c Control) error {
	e := n.sessions
	if n.status.Phase != BootReady || !n.dataReady() || e == nil || e.policy == nil {
		return ErrBusy
	}
	if n.acceptedRevision() != c.Revision {
		return ErrBaseChanged
	}
	p := e.peers[c.Peer]
	if p == nil || p.identity.DHPublic != c.PeerKey {
		return ErrUnknownPeer
	}
	found := false
	for _, link := range p.links[:tcpSlot] {
		if link != nil && len(link.addresses) != 0 {
			e.resetBackoff(link)
			found = true
		}
	}
	if !found {
		return ErrPolicy
	}
	p.bootstrapUntil = After(n.now, listenBootstrapWindow)
	e.scheduleMaintenance(n.now)
	return nil
}

// TransportAddresses describe advertised IP endpoints without transport keys.
type TransportAddresses struct {
	Profile   roster.Profile   `json:"profile"`
	Addresses []netip.AddrPort `json:"addresses"`
}

// AdvertisedTransportAddresses extracts the UDP and TCP addresses from a node's listeners.
func AdvertisedTransportAddresses(endpoints []roster.Endpoint) []TransportAddresses {
	var addresses []TransportAddresses
	for _, endpoint := range endpoints {
		if len(endpoint.Addresses) != 0 {
			addresses = append(addresses, TransportAddresses{Profile: endpoint.Profile, Addresses: endpoint.Addresses})
		}
	}
	return addresses
}

// PeerStatus reports the route and session from this node. Self also includes its
// mesh addresses. A targeted query includes the advertised IP endpoints
// this node is allowed to use. Functions contains only known capabilities.
type PeerStatus struct {
	ID                 uint8
	Name               string
	Self               bool
	Functions          roster.Functions
	IPv4               netip.Addr
	IPv6               netip.Addr
	NextHop            uint8
	UsableLinks        int
	E2EReady           bool
	LastReplyAge       Time // Zero when no reply has been observed for this identity.
	TransportAddresses []TransportAddresses
}

func (e *sessionEngine) knownID(name string) uint8 {
	if e.policy == nil {
		return 0
	}
	if id, err := strconv.ParseUint(strings.TrimPrefix(name, "node-"), 10, 8); err == nil {
		return uint8(id)
	}
	for _, entry := range e.policy.View.Names {
		if entry.Name == name {
			return entry.NodeID
		}
	}
	return 0
}

// knownName returns the current name only when NodeID still belongs to the
// same DH key, so reassigned IDs never label stale route or exit bindings.
func (e *sessionEngine) knownName(ref roster.NodeRef) string {
	if e == nil || e.policy == nil || ref.NodeID == 0 {
		return ""
	}
	if self := e.policy.View.Self; self.Identity.Ref() == ref {
		return self.Name
	}
	if p := e.peers[ref.NodeID]; p == nil || p.identity.Ref() != ref {
		return ""
	}
	for _, entry := range e.policy.View.Names {
		if entry.NodeID == ref.NodeID {
			return entry.Name
		}
	}
	return ""
}

func (n *Node) controlStatus(c Control) Action {
	a := Action{Kind: ReplyControl, ControlID: c.ID, Status: n.Status(), IPv4Routes: n.ipv4RouteStatus(), VPN: n.vpnStatus()}
	e := n.sessions
	if e == nil || e.policy == nil {
		if c.Name != "" {
			a.Err = ErrUnknownPeer
		}
		return a
	}
	self := e.policy.View.Self
	var selected uint8
	if c.Name != "" {
		selected = e.knownID(c.Name)
		if selected == 0 || selected != self.Identity.NodeID && e.peers[selected] == nil {
			a.Err = ErrUnknownPeer
			return a
		}
	}
	var names [256]string
	for _, entry := range e.policy.View.Names {
		names[entry.NodeID] = entry.Name
	}
	showAddresses := selected != 0 && (n.roster == nil || e.policy.Revision == a.Status.Accepted)
	if selected == 0 || selected == self.Identity.NodeID {
		v4, _ := e.policy.Service.Address(self.Identity.NodeID, false, false)
		v6, _ := e.policy.Service.Address(self.Identity.NodeID, true, false)
		entry := PeerStatus{ID: self.Identity.NodeID, Name: self.Name, Self: true, Functions: self.Functions, IPv4: v4, IPv6: v6}
		if showAddresses {
			entry.TransportAddresses = AdvertisedTransportAddresses(self.Endpoints)
		}
		a.Peers = append(a.Peers, entry)
	}
	now := n.wallTime()
	for id, p := range e.peers {
		if p == nil || selected != 0 && selected != uint8(id) {
			continue
		}
		entry := PeerStatus{ID: uint8(id), Name: names[id], E2EReady: p.e2e != nil && e.e2eCanSend(p.e2e)}
		if showAddresses {
			for _, dial := range e.policy.View.Dial {
				if dial.Node.NodeID != selected {
					continue
				}
				for _, endpoint := range dial.Endpoints {
					if len(endpoint.Addresses) != 0 {
						entry.TransportAddresses = append(entry.TransportAddresses, TransportAddresses{Profile: endpoint.Profile, Addresses: endpoint.Addresses})
					}
				}
				break
			}
		}
		if !p.lastReplyWall.IsZero() {
			entry.LastReplyAge = max(1, Time(now.Sub(p.lastReplyWall)))
		}
		if e.lsa != nil {
			entry.Functions.Relay = e.lsa.authors[id].Relay
		}
		entry.Functions.Exit = e.exitGrants[id].outbound
		entry.Functions.ExitIPv6 = e.exitGrants[id].ipv6Outbound
		if link := e.routeLink(p); link != nil {
			entry.NextHop = link.peer.identity.NodeID
		}
		for _, l := range p.links {
			if l != nil && e.usable(l) {
				entry.UsableLinks++
			}
		}
		a.Peers = append(a.Peers, entry)
	}
	return a
}
