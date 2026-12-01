package node

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

// Stream identifies one transport connection for its whole lifetime. Adapters
// own the socket. Both sides can close it, and the engine alone binds it to a
// Noise-authenticated link. Reconnecting always creates a new Stream.
type Stream struct {
	profile          roster.Profile
	local            netip.AddrPort
	target           roster.DialEndpoint
	remote           netip.AddrPort
	incoming         bool
	previous         bool // Dial with the prior TCP secret on this connection only.
	wssSocket        string
	wssURL           string
	done             chan struct{}
	closed           atomic.Bool
	dialObservation  atomic.Pointer[streamDialObservation]
	savedObservation *streamDialObservation // Last observation copied by the engine owner.
	link             *linkState
	flow             streamFlow
}

// NewAcceptedTCP binds the stream to the local listener's configured address.
func NewAcceptedTCP(local netip.AddrPort) *Stream {
	return &Stream{profile: roster.TCP, local: local, incoming: true, done: make(chan struct{})}
}

// NewAcceptedWSS binds the connection to the local socket and Upgrade URL.
func NewAcceptedWSS(endpoint roster.Endpoint) *Stream {
	return &Stream{profile: roster.WSS, incoming: true, done: make(chan struct{}),
		wssSocket: endpoint.WSSSocket, wssURL: endpoint.WSSURL}
}

// DialTarget returns the destination for an outgoing connection. WSS uses
// the URL in the endpoint and has no IP address in this interface.
func (s *Stream) DialTarget() (roster.DialEndpoint, netip.AddrPort, bool) {
	return s.target, s.remote, !s.incoming
}

// TCPDialKey returns the endpoint key selected for this outgoing connection
// and the signed expiry if it is the former key. Rekey keeps this selection.
func (s *Stream) TCPDialKey() (envelope.Secret, time.Time) {
	keys := s.target.Envelope
	if s.previous {
		return keys.Previous, time.Unix(keys.PreviousUntil, 0)
	}
	return keys.Current, time.Time{}
}

func (s *Stream) Done() <-chan struct{} { return s.done }
func (s *Stream) Closed() bool          { return s.closed.Load() }

func (s *Stream) Close() {
	if s.closed.CompareAndSwap(false, true) {
		close(s.done)
	}
}

const (
	tcpSlot   = 2
	wssSlot   = 4
	linkSlots = 5
)

func streamSlot(profile roster.Profile, address netip.AddrPort) int {
	switch profile {
	case roster.TCP:
		return tcpSlot + familyOf(address)
	case roster.WSS:
		return wssSlot
	default:
		return -1
	}
}

func (s *Stream) slot() int {
	address := s.local
	if !s.incoming {
		address = s.remote
	}
	return streamSlot(s.profile, address)
}

func (e *sessionEngine) acceptsStream(s *Stream) bool {
	if s.Closed() {
		return false
	}
	if e.bootstrap != 0 {
		// A joining node only uses the TCP connection it opened to its pinned peer.
		return !s.incoming && s.profile == roster.TCP && s.link != nil && s.link.stream == s
	}
	if e.policy == nil {
		return false
	}
	if s.link != nil {
		return s.link.stream == s
	}
	if !s.incoming || s.slot() < 0 {
		return false
	}
	return slices.ContainsFunc(e.policy.View.Self.Endpoints, s.matchesListener)
}

func (s *Stream) matchesListener(ep roster.Endpoint) bool {
	if ep.Profile != s.profile {
		return false
	}
	if s.profile == roster.WSS {
		return ep.WSSSocket == s.wssSocket && ep.WSSURL == s.wssURL
	}
	return ep.Listen == s.local
}

func (l *linkState) hasCandidate() bool {
	if l.slot >= tcpSlot {
		return len(l.addresses) != 0 || l.dial.WSSURL != "" || l.stream != nil && !l.stream.Closed()
	}
	return len(l.addresses) != 0 || l.learned.IsValid()
}

func (l *linkState) matches(packet Packet) bool {
	if l.slot >= tcpSlot {
		return packet.Stream != nil && packet.Stream == l.stream && !packet.Stream.Closed()
	}
	return packet.Stream == nil && familyOf(packet.Local) == l.family
}

func (l *linkState) transport() uint8 {
	switch l.slot {
	case wssSlot:
		return wire.TransportWSS
	case tcpSlot, tcpSlot + 1:
		return wire.TransportTCP
	default:
		return wire.TransportUDP
	}
}

func (e *sessionEngine) streamsChanged() {
	for _, p := range e.peers {
		if p == nil {
			continue
		}
		for _, l := range p.links[tcpSlot:] {
			if l != nil && l.stream != nil && l.stream.Closed() {
				e.failure(l)
			}
		}
	}
}

func (e *sessionEngine) tcpKeyDeadline(unix int64) Time {
	if unix <= 0 || e.node.env.WallOrigin.IsZero() {
		return 0
	}
	return Time(time.Unix(unix, 0).Sub(e.node.env.WallOrigin))
}

func (e *sessionEngine) allowTCPDial(l *linkState, s *Stream, target roster.DialEndpoint) bool {
	if !slices.Contains(target.Addresses, s.remote) {
		return false
	}
	secret, _ := s.TCPDialKey()
	if secret == target.Envelope.Current {
		return true
	}
	until := e.tcpKeyDeadline(target.Envelope.PreviousUntil)
	if secret != target.Envelope.Previous || until <= e.node.now {
		return false
	}
	if l.tcpUntil == 0 || until < l.tcpUntil {
		l.tcpUntil = until
	}
	return true
}

func (e *sessionEngine) installStreamLinks(p *peerState, allowed []roster.Profile, targets []roster.DialEndpoint, endpoints []roster.Endpoint) {
	var dials [linkSlots]roster.DialEndpoint
	for _, d := range targets {
		if d.Profile == roster.TCP && len(d.Addresses) != 0 {
			dials[streamSlot(d.Profile, d.Addresses[0])] = d
		} else if d.Profile == roster.WSS {
			dials[wssSlot] = d
		}
	}
	var listeners [linkSlots]roster.Endpoint
	for _, ep := range endpoints {
		if slot := streamSlot(ep.Profile, ep.Listen); slot >= 0 {
			listeners[slot] = ep
		}
	}
	for slot := tcpSlot; slot < linkSlots; slot++ {
		dial, listener := dials[slot], listeners[slot]
		profile := roster.TCP
		if slot == wssSlot {
			profile = roster.WSS
		}
		l := p.links[slot]
		if !slices.Contains(allowed, profile) || dial.Profile == "" && listener.Profile == "" {
			if l != nil {
				e.dropLink(l)
				p.links[slot] = nil
			}
			continue
		}
		if l == nil {
			l = &linkState{peer: p, slot: slot, retryAt: e.node.now}
			p.links[slot] = l
		}
		if s := l.stream; s != nil {
			if s.incoming && !s.matchesListener(listener) ||
				!s.incoming && (dial.Profile == "" || profile == roster.TCP && !e.allowTCPDial(l, s, dial) ||
					profile == roster.WSS && dial.WSSURL != s.target.WSSURL) {
				e.dropLink(l)
			}
		}
		if !slices.Equal(l.dial.Addresses, dial.Addresses) || l.dial.WSSURL != dial.WSSURL || l.dial.Envelope != dial.Envelope {
			l.pruneCandidates(dial.Addresses)
			if l.dial.WSSURL != dial.WSSURL {
				l.observedHistory = nil
			}
			e.resetBackoff(l)
			l.nextAddress = 0
		}
		if l.dial.Envelope != dial.Envelope || !slices.Contains(dial.Addresses, l.tcpFallback) {
			l.tcpFallback = netip.AddrPort{}
		}
		l.local, l.addresses, l.dial = listener.Listen, dial.Addresses, dial
	}
}
