package node

import (
	"cmp"
	"net/netip"
	"slices"

	"tam/internal/ipcheck"
	"tam/internal/roster"
	"tam/internal/wire"
)

// IPv4Route pins an explicit prefix to the exit's identity. The same NodeID
// with a replacement key needs a new binding.
type IPv4Route struct {
	Prefix netip.Prefix
	Via    roster.NodeRef
}

// MaxIPv4Routes bounds the local routing table and kernel rule checks.
const MaxIPv4Routes = 64

// PrepareIPv4Routes validates bindings and returns an owned longest-prefix
// first snapshot. Adapters use the same order when comparing conntrack flows.
func PrepareIPv4Routes(routes []IPv4Route) ([]IPv4Route, error) {
	if len(routes) > MaxIPv4Routes {
		return nil, ErrIPv4RouteLimit
	}
	prepared := slices.Clone(routes)
	for _, r := range prepared {
		if r.Prefix.Bits() < 1 || !ipcheck.HasPublicIPv4(r.Prefix) ||
			r.Via.NodeID == 0 || r.Via.NodeID == 255 || r.Via.DHPublic == (roster.Key{}) {
			return nil, ErrIPv4Route
		}
	}
	slices.SortFunc(prepared, func(a, b IPv4Route) int {
		if order := cmp.Compare(b.Prefix.Bits(), a.Prefix.Bits()); order != 0 {
			return order
		}
		return a.Prefix.Addr().Compare(b.Prefix.Addr())
	})
	for i := 1; i < len(prepared); i++ {
		if prepared[i-1].Prefix == prepared[i].Prefix {
			return nil, ErrIPv4Route
		}
	}
	return prepared, nil
}

type exitAccess struct {
	inbound, outbound           bool
	ipv6Outbound                bool
	proxyInbound, proxyOutbound bool
}

// IPv4RouteChange carries both route snapshots for an edit of one prefix.
type IPv4RouteChange struct {
	Before, After []IPv4Route
	Prefix        netip.Prefix
}

// Scope is the part of the prefix whose exit binding changes. Both snapshots
// are ordered by prefix length and differ only at Prefix.
func (c IPv4RouteChange) Scope() ipcheck.IPv4Scope {
	binding := func(routes []IPv4Route) roster.NodeRef {
		for _, r := range routes {
			if r.Prefix.Bits() <= c.Prefix.Bits() && r.Prefix.Contains(c.Prefix.Addr()) {
				return r.Via
			}
		}
		return roster.NodeRef{}
	}
	if !c.Prefix.IsValid() || binding(c.Before) == binding(c.After) {
		return ipcheck.IPv4Scope{}
	}
	scope := ipcheck.IPv4Scope{Prefix: c.Prefix}
	for _, r := range c.Before {
		if r.Prefix.Bits() > c.Prefix.Bits() && c.Prefix.Contains(r.Prefix.Addr()) {
			scope.Except = append(scope.Except, r.Prefix)
		}
	}
	return scope
}

type IPv4RouteStatus struct {
	Prefix  netip.Prefix
	Via     uint8
	ViaName string
	State   string
}

func (n *Node) controlIPv4Route(c Control, out *[]Action) {
	reply := Action{Kind: ReplyControl, ControlID: c.ID}
	r, e := n.roster, n.sessions
	switch {
	case c.Deadline != 0 && n.now >= c.Deadline:
		reply.Err = ErrTimeout
	case r == nil || e == nil || !n.dataReady() || r.transition != nil || r.accepted == nil:
		reply.Err = ErrBusy
	case !c.Prefix.Addr().Is4() || c.Prefix.Bits() < 1 || c.Prefix != c.Prefix.Masked() || c.Prefix.Overlaps(e.pins.IPv4):
		reply.Err = ErrIPv4Route
	default:
		before := n.env.IPv4Routes
		after := slices.DeleteFunc(slices.Clone(before), func(route IPv4Route) bool { return route.Prefix == c.Prefix })
		if c.Kind == ControlIPv4RouteAdd {
			p := e.peers[e.knownID(c.Name)]
			if p == nil {
				reply.Err = ErrUnknownPeer
				break
			}
			if !e.exitGrants[p.identity.NodeID].outbound {
				reply.Err = ErrPolicy
				break
			}
			after = append(after, IPv4Route{Prefix: c.Prefix, Via: p.identity.Ref()})
		}
		after, reply.Err = PrepareIPv4Routes(after)
		if reply.Err != nil || slices.Equal(before, after) {
			break
		}
		edit := &IPv4RouteChange{Before: before, After: after, Prefix: c.Prefix}
		r.transition = &policyTransition{local: r.accepted, branches: r.records.Branches, step: applyGoal,
			routeChange: edit, routeScope: edit.Scope(), editControl: c.ID, timeout: Never, retry: n.now}
		e.discardRoutePackets(r.transition.routeScope)
		r.drivePolicy(out)
		return
	}
	*out = append(*out, reply)
}

func (n *Node) routeBlocked(addr netip.Addr) bool {
	r := n.roster
	return r != nil && r.transition != nil && r.transition.routeScope.Contains(addr)
}

func (e *sessionEngine) discardRoutePackets(scope ipcheck.IPv4Scope) {
	if !scope.Active() {
		return
	}
	self4, _ := e.pins.Address(e.self, false, false)
	self6, _ := e.pins.Address(e.self, true, false)
	for _, p := range e.peers {
		if p == nil || p.e2e == nil {
			continue
		}
		q := &p.e2e.queue
		for i := q.count - 1; i >= 0; i-- {
			item := q.packets[(q.head+i)%len(q.packets)]
			if item.typ == wire.TypeData && scope.LocalRequest(item.buffer.Bytes(), self4, self6) {
				e.takePacket(q, i).buffer.Release()
				e.node.status.Counters.PolicyPaused++
			}
		}
	}
	if e.data != nil {
		e.data.visitFlows(func(q *dataLinkQueue, p *dataPeerQueue, f *dataFlowQueue) {
			if p.id != 0 {
				return
			}
			kept := f.head
			for _, item := range f.packets[f.head:] {
				if scope.LocalRequest(item.buffer.Bytes(), self4, self6) {
					e.chargeData(q, p, item, -1)
					item.buffer.Release()
					e.node.status.Counters.PolicyPaused++
				} else {
					f.packets[kept] = item
					kept++
				}
			}
			clear(f.packets[kept:])
			f.packets = f.packets[:kept]
			if f.empty() {
				e.removeDataFlow(q, p, f)
			}
		})
	}
}

func (n *Node) ipv4RouteStatus() []IPv4RouteStatus {
	routes := n.env.IPv4Routes
	var pending *IPv4RouteChange
	if n.roster != nil && n.roster.transition != nil {
		pending = n.roster.transition.routeChange
	}
	if pending != nil {
		routes = pending.After
	}
	status := make([]IPv4RouteStatus, 0, len(routes))
	for _, route := range routes {
		state := "ready"
		switch {
		case pending != nil && pending.Prefix == route.Prefix:
			state = "applying"
		case n.sessions == nil || !n.sessions.routeGranted(route):
			state = "exit_denied"
		case !n.dataReady():
			state = "policy_pending"
		}
		status = append(status, IPv4RouteStatus{Prefix: route.Prefix, Via: route.Via.NodeID, ViaName: n.sessions.knownName(route.Via), State: state})
	}
	if pending != nil && !slices.ContainsFunc(routes, func(route IPv4Route) bool { return route.Prefix == pending.Prefix }) {
		status = append(status, IPv4RouteStatus{Prefix: pending.Prefix, State: "removing"})
	}
	return status
}

func (e *sessionEngine) transportIPv4() []netip.Addr {
	var addresses []netip.Addr
	if e == nil {
		return nil
	}
	for _, peer := range e.peers {
		if peer == nil {
			continue
		}
		for _, link := range peer.links {
			if link != nil && link.current != nil {
				if addr := link.current.endpoint.Addr().Unmap(); addr.Is4() {
					addresses = append(addresses, addr)
				}
			}
		}
	}
	return addresses
}

func (e *sessionEngine) usesIPv4Exit() bool {
	return e.servesIPv4Exit || e.servesIPv6Exit || len(e.node.env.IPv4Routes) != 0 || e.node.env.VPN.On
}

func (e *sessionEngine) inspectsServices() bool {
	return e.usesIPv4Exit() || e.proxyPeers
}

func (e *sessionEngine) refreshExitGrants() {
	var current [256]exitAccess
	self := e.policy.View.Self.Functions
	beforeServesIPv6 := e.servesIPv6Exit
	e.servesIPv4Exit = false
	e.servesIPv6Exit = false
	e.proxyPeers = false
	var peerExitIPv6 [256]bool
	for _, peer := range e.policy.View.Peers {
		peerExitIPv6[peer.Identity.NodeID] = peer.ExitIPv6
	}
	for _, grant := range e.policy.View.Inbound {
		entry := &current[grant.Node.NodeID]
		entry.inbound = self.Exit && grant.Rights.Exit
		entry.proxyInbound = e.node.env.SOCKS && (entry.inbound || self.Lan && grant.Rights.Lan)
		e.servesIPv4Exit = e.servesIPv4Exit || e.node.env.IPv4Exit && entry.inbound
		e.servesIPv6Exit = e.servesIPv6Exit || e.node.env.IPv6Exit && self.ExitIPv6 && entry.inbound
		e.proxyPeers = e.proxyPeers || entry.proxyInbound
	}
	for _, grant := range e.policy.View.Outbound {
		// The compiler omits grants for services disabled at the recipient.
		entry := &current[grant.Node.NodeID]
		entry.outbound = grant.Rights.Exit
		entry.ipv6Outbound = grant.Rights.Exit && peerExitIPv6[grant.Node.NodeID]
		entry.proxyOutbound = e.node.env.SOCKS && grant.Rights.Proxy()
		e.proxyPeers = e.proxyPeers || entry.proxyOutbound
	}
	for id, before := range e.exitGrants {
		after := current[id]
		if p := e.peers[id]; p != nil && (before.inbound && !after.inbound ||
			beforeServesIPv6 && !e.servesIPv6Exit && before.inbound ||
			before.outbound && !after.outbound ||
			before.ipv6Outbound && !after.ipv6Outbound ||
			before.proxyInbound && !after.proxyInbound || before.proxyOutbound && !after.proxyOutbound) {
			// The daemon already drains these queues at its policy barrier.
			// Apply the same rule for an engine with an in-memory roster.
			e.node.status.Counters.PolicyPaused += uint64(e.dropQueue(p))
		}
	}
	e.exitGrants = current
}

func (e *sessionEngine) expectedExit(destination netip.Addr) *peerState {
	defaultExit := e.node.env.VPN.ActiveExit()
	if destination.Is6() {
		if defaultExit.NodeID == 0 || !ipcheck.PublicIPv6(destination, e.pins.IPv6) {
			return nil
		}
		return e.grantedIPv6Exit(defaultExit)
	}
	routes := e.node.env.IPv4Routes
	if len(routes) == 0 && defaultExit.NodeID == 0 || !ipcheck.PublicIPv4(destination, e.pins.IPv4) {
		return nil
	}
	for _, r := range routes {
		if r.Prefix.Contains(destination) {
			// A revoked explicit route still owns its destination.
			return e.grantedExit(r.Via)
		}
	}
	return e.grantedExit(defaultExit)
}

func (e *sessionEngine) routeGranted(r IPv4Route) bool {
	return e.grantedExit(r.Via) != nil
}

func (e *sessionEngine) grantedExit(peer roster.NodeRef) *peerState {
	p := e.peers[peer.NodeID]
	if p == nil || !e.exitGrants[peer.NodeID].outbound || p.identity.Ref() != peer {
		return nil
	}
	return p
}

func (e *sessionEngine) grantedIPv6Exit(peer roster.NodeRef) *peerState {
	p := e.peers[peer.NodeID]
	if p == nil || !e.exitGrants[peer.NodeID].ipv6Outbound || p.identity.Ref() != peer {
		return nil
	}
	return p
}

func exitRequest(d ipcheck.Datagram) bool {
	return d.Source.IsValid() && d.Destination.IsValid() && d.Source.Is4() == d.Destination.Is4() &&
		!d.EchoReply && !d.QuotedDestination.IsValid()
}

// replyDestination is the address the client originally contacted. The
// router reporting an ICMP error may use a different source address.
func replyDestination(d ipcheck.Datagram) netip.Addr {
	if !d.Source.IsValid() || !d.Destination.IsValid() || d.Source.Is4() != d.Destination.Is4() || d.EchoRequest {
		return netip.Addr{}
	}
	if d.QuotedDestination.IsValid() {
		return d.QuotedDestination
	}
	return d.Source
}

func (e *sessionEngine) peerForTun(d ipcheck.Datagram) *peerState {
	from, meshSource := e.pins.NodeAddress(d.Source, false)
	to, meshDest := e.pins.NodeAddress(d.Destination, false)
	if meshSource && from == e.self {
		if meshDest && d.MeshQuote() {
			return e.peers[to]
		}
		if exitRequest(d) && !e.node.routeBlocked(d.Destination) {
			if peer := e.expectedExit(d.Destination); peer != nil {
				return peer
			}
		}
	}
	// The kernel only sends replies to authorized exit flows into TUN. A
	// local ICMP error may use this node's own mesh address as its source.
	if d.IPv6TCP && d.MeshQuote() && e.proxyPeers {
		if peer, ok := e.proxyPeer(d, from, to, true); ok {
			return e.peers[peer]
		}
	}
	if meshDest && e.exitGrants[to].inbound {
		reply := replyDestination(d)
		if d.Source.Is4() && e.servesIPv4Exit &&
			(meshSource && from == e.self || !e.pins.IPv4.Contains(d.Source)) && ipcheck.PublicIPv4(reply, e.pins.IPv4) {
			return e.peers[to]
		}
		if d.Source.Is6() && e.servesIPv6Exit &&
			(meshSource && from == e.self || !e.pins.IPv6.Contains(d.Source)) && ipcheck.PublicIPv6(reply, e.pins.IPv6) {
			return e.peers[to]
		}
	}
	return nil
}

func (e *sessionEngine) acceptsData(p *peerState, d ipcheck.Datagram) bool {
	from, meshSource := e.pins.NodeAddress(d.Source, false)
	to, meshDest := e.pins.NodeAddress(d.Destination, false)
	if d.IPv6TCP && d.MeshQuote() && e.proxyPeers && (!meshSource || !meshDest) {
		if peer, ok := e.proxyPeer(d, from, to, false); ok {
			return peer == p.identity.NodeID
		}
	}
	if meshSource && from != p.identity.NodeID ||
		!meshSource && (e.pins.IPv4.Contains(d.Source) || e.pins.IPv6.Contains(d.Source)) {
		return false
	}
	if !meshDest || to != e.self {
		if !meshSource || !e.exitGrants[from].inbound || !exitRequest(d) {
			return false
		}
		if d.Destination.Is6() {
			return e.servesIPv6Exit && ipcheck.PublicIPv6(d.Destination, e.pins.IPv6)
		}
		return e.servesIPv4Exit && ipcheck.PublicIPv4(d.Destination, e.pins.IPv4)
	}
	if meshSource && d.MeshQuote() {
		return true
	}
	destination := replyDestination(d)
	return !e.node.routeBlocked(destination) && e.expectedExit(destination) == p
}

// proxyPeer checks ownership of the ordinary and service addresses. Linux
// checks the port and the state of this TCP connection after reassembly.
func (e *sessionEngine) proxyPeer(d ipcheck.Datagram, ordinarySource, ordinaryDestination uint8, outgoing bool) (uint8, bool) {
	var client, server uint8
	toService := ordinarySource != 0
	if toService {
		client = ordinarySource
		server, _ = e.pins.NodeAddress(d.Destination, true)
	} else {
		client = ordinaryDestination
		server, _ = e.pins.NodeAddress(d.Source, true)
	}
	if client == 0 || server == 0 {
		return 0, false
	}
	if outgoing == toService {
		return server, client == e.self && e.exitGrants[server].proxyOutbound
	}
	return client, server == e.self && e.exitGrants[client].proxyInbound
}
