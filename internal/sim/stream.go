package sim

import (
	"net"
	"net/netip"
	"slices"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

type streamPath struct {
	from, to HostID
	profile  roster.Profile
}

type streamPair struct {
	profile roster.Profile
	ends    [2]streamEnd
	bind    netip.AddrPort
	secret  envelope.Secret
	expires node.Time
}

type streamEnd struct {
	host      *host
	handle    *node.Stream
	local     netip.AddrPort
	writeAt   node.Time
	arrivalAt node.Time
	servedAt  node.Time
}

// StreamPath models one direction of a reliable transport after framing.
// A zero rate leaves writes unconstrained. A nonzero batch period delivers
// records at its next boundary, in order, like a buffering proxy.
type StreamPath struct {
	Delay          node.Time
	BytesPerSecond uint64
	DeliveryBatch  node.Time
}

// SetStreamDelay controls one direction of a reliable TCP or WSS path.
// Directional changes affect subsequent writes. Records remain in order.
func (w *World) SetStreamDelay(from, to HostID, profile roster.Profile, delay node.Time) error {
	path := w.streamPaths[streamPath{from, to, profile}]
	path.Delay = delay
	return w.SetStreamPath(from, to, profile, path)
}

func (w *World) SetStreamPath(from, to HostID, profile roster.Profile, path StreamPath) error {
	if w.closed || w.get(from) == nil || w.get(to) == nil || from == to || path.Delay < 0 || path.Delay >= node.Never ||
		path.DeliveryBatch < 0 || path.DeliveryBatch >= node.Never ||
		profile != roster.TCP && profile != roster.WSS {
		return ErrConfig
	}
	if w.streamPaths == nil {
		w.streamPaths = make(map[streamPath]StreamPath)
	}
	w.streamPaths[streamPath{from, to, profile}] = path
	return nil
}

// Simulate the connection boundary around decoded records. Linux exercises
// TCP framing, certificate verification, HTTP Upgrade and WebSocket framing.
func (w *World) openStream(from *host, handle *node.Stream) *streamPair {
	target, destination, dial := handle.DialTarget()
	if !dial || handle.Closed() {
		return nil
	}
	var source netip.AddrPort
	if target.Profile == roster.TCP {
		source = from.source(destination, netip.AddrPort{})
		if !source.IsValid() {
			return nil
		}
	}
	for _, candidate := range w.hosts {
		if candidate == from || candidate.engine == nil {
			continue
		}
		for _, ep := range streamListeners(candidate) {
			if ep.Profile != target.Profile {
				continue
			}
			var accepted *node.Stream
			var secret envelope.Secret
			var expires node.Time
			local := destination
			switch ep.Profile {
			case roster.TCP:
				if !slices.Contains(ep.Addresses, destination) {
					continue
				}
				key, until := handle.TCPDialKey()
				allowed := w.tcpLease(ep.Envelope, key)
				if allowed < 0 {
					return nil
				}
				secret, expires = key, allowed
				if !until.IsZero() {
					expires = earlierExpiry(expires, expiryTime(until.Unix()))
					if expires <= w.now {
						return nil
					}
				}
				local = netip.AddrPortFrom(destination.Addr(), ep.Listen.Port())
				accepted = node.NewAcceptedTCP(ep.Listen)
			case roster.WSS:
				if ep.WSSURL != target.WSSURL {
					continue
				}
				accepted = node.NewAcceptedWSS(ep)
			default:
				continue
			}
			pair := &streamPair{profile: ep.Profile, bind: ep.Listen, secret: secret, expires: expires, ends: [2]streamEnd{
				{host: from, handle: handle, local: source},
				{host: candidate, handle: accepted, local: local},
			}}
			if w.streams == nil {
				w.streams = make(map[*node.Stream]*streamPair)
			}
			w.streams[handle], w.streams[accepted] = pair, pair
			return pair
		}
	}
	return nil
}

func streamListeners(h *host) []roster.Endpoint {
	if owner, ok := h.engine.(interface{ Policy() *node.Policy }); ok {
		if policy := owner.Policy(); policy != nil {
			return policy.View.Self.Endpoints
		}
	}
	return nil
}

func expiryTime(unix int64) node.Time {
	seconds := unix - wallOriginUnix
	if seconds >= int64(node.Never/node.Second) {
		return node.Never
	}
	return node.Time(seconds) * node.Second
}

func earlierExpiry(a, b node.Time) node.Time {
	if a == 0 || b != 0 && b < a {
		return b
	}
	return a
}

// tcpLease returns an expiry for a retired key, zero for the current key, or
// -1 when the key cannot be accepted at the simulation's current time.
func (w *World) tcpLease(keys envelope.KeySet, secret envelope.Secret) node.Time {
	if secret == keys.Current {
		return 0
	}
	if secret == keys.Previous && keys.HasPreviousAt(wallOriginUnix+int64(w.now/node.Second)) {
		return expiryTime(keys.PreviousUntil)
	}
	return -1
}

func (w *World) syncStreams() {
	for handle, pair := range w.streams {
		if handle != pair.ends[0].handle {
			continue
		}
		if handle.Closed() || pair.ends[1].handle.Closed() || pair.expires != 0 && w.now >= pair.expires {
			w.closeStream(pair)
			continue
		}
		if pair.profile == roster.TCP {
			until := node.Time(-1)
			for _, ep := range streamListeners(pair.ends[1].host) {
				if ep.Profile == roster.TCP && ep.Listen == pair.bind {
					until = w.tcpLease(ep.Envelope, pair.secret)
					break
				}
			}
			if until < 0 {
				w.closeStream(pair)
			} else {
				pair.expires = earlierExpiry(pair.expires, until)
			}
		}
	}
}

func (w *World) closeStream(pair *streamPair) {
	for _, end := range pair.ends {
		delete(w.streams, end.handle)
		end.handle.Close()
		if end.host.loop != nil {
			end.host.loop.NotifyStreamChange()
		}
	}
}

func (p *streamPair) direction(s *node.Stream) (from, to *streamEnd) {
	if s == p.ends[0].handle {
		return &p.ends[0], &p.ends[1]
	}
	return &p.ends[1], &p.ends[0]
}

func (w *World) queueStream(h *host, a node.Action, plan SendPlan) error {
	s := a.Packet.Stream
	pair := w.streams[s]
	if pair == nil {
		pair = w.openStream(h, s)
	}
	at := node.After(w.now, plan.Delay)
	if pair != nil {
		from, _ := pair.direction(s)
		at = max(at, from.writeAt)
		from.writeAt = at
	}
	if !w.schedule(scheduled{at: at, kind: writeStream, host: h.id, instance: h.instance, action: a, send: plan}) {
		a.Packet.Buffer.Release()
		return ErrEvents
	}
	return nil
}

func (w *World) writeStream(h *host, a node.Action, plan SendPlan) {
	b, s := a.Packet.Buffer, a.Packet.Stream
	defer b.Release()
	pair := w.streams[s]
	err := plan.Err
	if pair == nil || s.Closed() {
		err = net.ErrClosed
	} else if a.Expires != 0 && w.now >= a.Expires {
		err = node.ErrExpired
	} else if b.Len() < 4 || b.Len() > wire.MaxLinkMessage {
		err = ErrAction
	}
	w.completeSend(h, a, plan, err)
	if err != nil {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropWriteError, Size: uint16(b.Len()), Failed: true})
		if pair != nil {
			w.closeStream(pair)
		} else {
			s.Close()
			h.loop.NotifyStreamChange()
		}
		return
	}
	from, to := pair.direction(s)
	key := streamPath{h.id, to.host.id, pair.profile}
	path, ok := w.streamPaths[key]
	if !ok {
		path.Delay = 1
	}
	from.servedAt = max(w.now, from.servedAt)
	if path.BytesPerSecond != 0 {
		service := (uint64(b.Len())*uint64(node.Second)-1)/path.BytesPerSecond + 1
		from.servedAt = node.After(from.servedAt, node.Time(service))
	}
	at := node.After(from.servedAt, path.Delay)
	if batch := path.DeliveryBatch; batch != 0 && at%batch != 0 {
		at = node.After(at, batch-at%batch)
	}
	at = max(from.arrivalAt, at)
	from.arrivalAt = at
	w.deliverStreamLater(pair, from, to, b.Bytes(), at)
}

func (w *World) deliverStreamLater(pair *streamPair, from, to *streamEnd, message []byte, at node.Time) {
	h := to.host
	network, ok := w.network.Acquire()
	if !ok {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropNetworkPool, Size: uint16(len(message))})
		w.closeStream(pair)
		return
	}
	network = network.Window(0, len(message))
	copy(network.Bytes(), message)
	if !w.schedule(scheduled{at: at, kind: deliverStream, host: h.id, instance: h.instance,
		event: node.Event{Kind: node.ReceiveStream, Packet: node.Packet{Stream: to.handle, Buffer: network, Local: to.local, Remote: from.local}}}) {
		network.Release()
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropNetworkQueue, Size: uint16(len(message))})
		w.closeStream(pair)
	}
}

func (w *World) deliverStream(h *host, ev node.Event) {
	b := ev.Packet.Buffer
	defer b.Release()
	if ev.Packet.Stream.Closed() {
		return
	}
	pair := w.streams[ev.Packet.Stream]
	local, ok := h.pool.Acquire()
	if !ok {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropReceiverPool, Size: uint16(b.Len())})
		w.closeStream(pair)
		return
	}
	local = local.Window(0, b.Len())
	copy(local.Bytes(), b.Bytes())
	ev.At, ev.Packet.Buffer = w.now, local
	if !h.loop.PushPacket(ev) {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropIngressQueue, Size: uint16(b.Len())})
		w.closeStream(pair)
	}
}
