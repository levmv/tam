package node

import (
	"net/netip"

	"tam/internal/join"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

// BootstrapListeners are the temporary UDP binds until the first roster supplies
// normal listeners. The engine owner reads them when reconciling sockets.
func (n *Node) BootstrapListeners() [2]netip.AddrPort {
	if e := n.sessions; e != nil {
		return e.bootstrapLocal
	}
	return [2]netip.AddrPort{}
}

// BootstrapPaths reports the UDP directions with open sockets and whether TCP
// dialing is available. The daemon reads it before starting the engine loop.
func (n *Node) BootstrapPaths() (join.Direction, bool) {
	e := n.sessions
	if e == nil || e.bootstrap == 0 {
		return 0, false
	}
	b := n.roster.config.Invite.Bootstrap
	udp := e.bootstrap & join.Listen
	for family, dial := range b.UDPDials() {
		if dial.IsValid() && e.bootstrapLocal[family].IsValid() {
			udp |= join.Dial
		}
	}
	return udp, b.TCPDialTo.IsValid()
}

func (e *sessionEngine) clearBootstrap() {
	e.bootstrap = 0
	e.bootstrapLocal = [2]netip.AddrPort{}
	e.bootstrapListen = netip.AddrPort{}
}

func (e *sessionEngine) startBootstrap(i join.Invite, binds [2]netip.AddrPort) (err error) {
	b := i.Bootstrap
	n := e.node
	if n.env.Keys.IsClosed() || n.env.Pool.BufferSize() < wire.MaxLinkMessage ||
		b.PeerKey == roster.Key(n.env.Keys.DHPublic()) {
		return ErrEnvironment
	}
	defer func() {
		if err != nil {
			e.close()
		}
	}()
	e.pins = roster.Service{NetID: i.NetID(), NetPublic: i.NetPublic}
	e.self, e.bootstrapLocal = i.NodeID, binds
	p := e.newPeer(roster.Identity{NodeID: b.PeerID, DHPublic: b.PeerKey})
	p.direct = true
	e.peers[b.PeerID], e.byKey[[32]byte(b.PeerKey)] = p, p
	dials := b.UDPDials()
	for family, local := range binds {
		if !local.IsValid() {
			continue
		}
		dial := dials[family]
		listen := b.ListenAt.IsValid() && familyOf(b.ListenAt) == family && b.ListenAt.Port() == local.Port()
		if local.Port() == 0 || local.Addr().Zone() != "" || local.Addr().Is4In6() || familyOf(local) != family || !dial.IsValid() && !listen {
			return ErrEnvironment
		}
		l := &linkState{peer: p, slot: family, family: family, local: local, retryAt: n.now}
		p.links[family] = l
		keys := b.Envelopes[family]
		e.udpEnvelope[family], err = n.installUDPEnvelope(nil, envelope.KeySet{Current: keys.Local})
		if err != nil {
			return err
		}
		l.envelope, err = n.installUDPEnvelope(nil, envelope.KeySet{Current: keys.Peer})
		if err != nil {
			return err
		}
		if dial.IsValid() {
			l.addresses = []netip.AddrPort{dial}
			e.bootstrap |= join.Dial
			p.background = true
		}
		if listen {
			e.bootstrapListen = local
			e.bootstrap |= join.Listen
		}
	}
	var tcpTargets []roster.DialEndpoint
	tcpEnvelopes := b.TCPEnvelopes()
	for family, target := range b.TCPDials() {
		if !target.IsValid() {
			continue
		}
		tcpTargets = append(tcpTargets, roster.DialEndpoint{
			Profile:   roster.TCP,
			Addresses: []netip.AddrPort{target},
			Envelope:  envelope.KeySet{Current: tcpEnvelopes[family]},
		})
	}
	if len(tcpTargets) != 0 {
		e.installStreamLinks(p, []roster.Profile{roster.TCP}, tcpTargets, nil)
		p.background = true
		e.bootstrap |= join.Dial
	}
	if e.bootstrap == 0 {
		return ErrEnvironment
	}
	return nil
}
