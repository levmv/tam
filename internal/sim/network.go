package sim

import (
	"encoding/binary"
	"net/netip"

	"tam/internal/node"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

// SendPlan controls the local transport write, separately from network delay.
// SendDone.At records the successful write time, not completion delivery time.
type SendPlan struct {
	Delay           node.Time // Time from dispatch until the adapter attempts the write.
	CompletionDelay node.Time // Additional delay before SendDone; Never withholds it.
	Err             error     // Local write failure; nil still allows network loss.
}

// Path controls one direction between two endpoints. Probabilities are in
// thousandths; each delivered copy gets a delay in the inclusive MinDelay..
// MaxDelay range, allowing reordering. The reverse path is configured separately.
type Path struct {
	LossPermille      uint16
	DuplicatePermille uint16
	MinDelay          node.Time
	MaxDelay          node.Time
	MaxDatagram       int       // Zero is unlimited; larger datagrams are lost in the network.
	LossKind          wire.Kind // Zero applies LossPermille to every datagram.
}

type pathKey struct{ source, destination netip.AddrPort }

const (
	DropLoss uint8 = iota + 1
	DropNetworkPool
	DropNetworkQueue
	DropNoListener
	DropReceiverPool
	DropIngressQueue
	DropWriteError
	DropMTU
	DropNATExpired
)

func (w *World) SetPath(source, destination netip.AddrPort, path Path) error {
	if path.LossPermille > 1000 || path.DuplicatePermille > 1000 || path.MinDelay < 0 || path.MaxDelay < path.MinDelay || path.MaxDelay >= node.Never || path.MaxDatagram < 0 || path.MaxDatagram > 65535 || path.LossKind > wire.KindData {
		return ErrConfig
	}
	w.paths[pathKey{normalize(source), normalize(destination)}] = path
	return nil
}

func udpFamily(a netip.AddrPort) int {
	if a.Addr().Is4() {
		return 0
	}
	return 1
}

// SetNAT changes the public mapping of one bound listener without changing its
// local address. Replies resolve the mapping at delivery, while datagrams in
// flight retain their original source. A zero public address removes the NAT.
func (w *World) SetNAT(id HostID, local, public netip.AddrPort) error {
	h := w.live(id)
	local, public = normalize(local), normalize(public)
	if h == nil || local != h.address && local != h.other || !local.IsValid() {
		return ErrHost
	}
	if public.IsValid() && (public.Port() == 0 || udpFamily(public) != udpFamily(local)) {
		return ErrConfig
	}
	exposed := public
	if !exposed.IsValid() {
		exposed = local
	}
	if owner := w.listeners[exposed]; owner != 0 && owner != id {
		return ErrConfig
	}
	if err := h.loop.PushControl(node.Event{Kind: node.NetworkChanged}); err != nil {
		return err
	}
	family := udpFamily(local)
	w.unlisten(id, local)
	w.unlisten(id, h.nat[family])
	h.nat[family] = public
	h.natWriteAt[family] = w.now
	if public.IsValid() {
		w.listeners[public] = id
	} else {
		w.listeners[local] = id
	}
	return nil
}

// SetNATIdleTimeout expires inbound reachability after a gap in actual outbound
// writes. Inbound packets never refresh it. Zero keeps the mapping permanent.
// A later outbound write reopens the same public mapping.
func (w *World) SetNATIdleTimeout(id HostID, local netip.AddrPort, timeout node.Time) error {
	h := w.live(id)
	local = normalize(local)
	if h == nil || local != h.address && local != h.other || !local.IsValid() || timeout < 0 || timeout >= node.Never {
		return ErrConfig
	}
	family := udpFamily(local)
	if !h.nat[family].IsValid() {
		return ErrConfig
	}
	h.natTimeout[family] = timeout
	return nil
}

// InjectUDP copies an arbitrary test datagram into the virtual network.
func (w *World) InjectUDP(source, destination netip.AddrPort, data []byte) error {
	if w.closed || !source.IsValid() || !destination.IsValid() || len(data) > envelope.MaxDatagram {
		return ErrConfig
	}
	w.datagram(normalize(source), normalize(destination), data, w.now)
	return w.err
}

// Bind adds the other IP family's UDP listener. M0 has one profile per family.
func (w *World) Bind(id HostID, address netip.AddrPort) error {
	h := w.live(id)
	address = normalize(address)
	if h == nil || !address.IsValid() || address.Port() == 0 || h.other.IsValid() ||
		address.Addr().Is4() == h.address.Addr().Is4() || w.listeners[address] != 0 {
		return ErrHost
	}
	h.other = address
	w.listeners[address] = id
	return nil
}

// Rebind moves the primary listener and removes its NAT mapping. Packets
// already sent retain their original source.
func (w *World) Rebind(id HostID, address netip.AddrPort) error {
	h := w.live(id)
	address = normalize(address)
	if h == nil || !address.IsValid() || address.Port() == 0 || (w.listeners[address] != 0 && w.listeners[address] != id) ||
		(h.other.IsValid() && address.Addr().Is4() == h.other.Addr().Is4()) {
		return ErrHost
	}
	family := udpFamily(h.address)
	w.unlisten(id, h.address)
	w.unlisten(id, h.nat[family])
	h.nat[family] = netip.AddrPort{}
	h.address = address
	w.listeners[address] = id
	return nil
}

func (w *World) unlisten(id HostID, address netip.AddrPort) {
	if w.listeners[address] == id {
		delete(w.listeners, address)
	}
}

func (h *host) source(destination, preferred netip.AddrPort) netip.AddrPort {
	preferred = normalize(preferred)
	for _, address := range [2]netip.AddrPort{h.address, h.other} {
		if address.IsValid() && address.Addr().Is4() == destination.Addr().Is4() && (!preferred.IsValid() || preferred == address) {
			return address
		}
	}
	return netip.AddrPort{}
}

func (w *World) writeUDP(h *host, a node.Action, plan SendPlan) {
	destination := normalize(a.Packet.Remote)
	source := h.source(destination, a.Packet.Local)
	err := plan.Err
	if a.Expires != 0 && w.now >= a.Expires {
		err = node.ErrExpired
	}
	if !destination.IsValid() || destination.Port() == 0 || !source.IsValid() {
		err = ErrAction
	}
	if source.IsValid() && h.nat[udpFamily(source)].IsValid() {
		source = h.nat[udpFamily(source)]
	}
	if err == nil && a.UDPSeal != nil {
		err = a.SealUDP(h.envelopeRand)
	}
	// Reserve the reliable completion before admitting lossy network events.
	w.completeSend(h, a, plan, err)
	if err == nil {
		if family := udpFamily(source); h.nat[family] == source {
			h.natWriteAt[family] = w.now
		}
		path, ok := w.paths[pathKey{source, destination}]
		if !ok {
			path = Path{MinDelay: 1, MaxDelay: 1}
		}
		if path.MaxDatagram != 0 && a.Packet.Buffer.Len() > path.MaxDatagram {
			w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropMTU, Size: uint16(a.Packet.Buffer.Len())})
		} else if lossApplies(path, a.Packet.Buffer.Bytes()) && w.random.draw(1000) < uint64(path.LossPermille) {
			w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropLoss, Size: uint16(a.Packet.Buffer.Len())})
		} else {
			copies := 1
			if w.random.draw(1000) < uint64(path.DuplicatePermille) {
				copies++
			}
			for range copies {
				delay := path.MinDelay + node.Time(w.random.draw(uint64(path.MaxDelay-path.MinDelay)+1))
				w.datagram(source, destination, a.Packet.Buffer.Bytes(), node.After(w.now, delay))
			}
		}
	} else {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropWriteError, Size: uint16(a.Packet.Buffer.Len()), Failed: true})
	}
	a.Packet.Buffer.Release()
}

func (w *World) completeSend(h *host, a node.Action, plan SendPlan, err error) {
	if !a.Report || plan.CompletionDelay == node.Never {
		return
	}
	at := w.now
	if err != nil {
		at = 0
	}
	if !w.schedule(scheduled{at: node.After(w.now, plan.CompletionDelay), kind: deliverCompletion, host: h.id, instance: h.instance,
		event: node.Event{Kind: node.SendDone, Op: a.Op, At: at, Err: err}}) {
		w.err = ErrEvents
	}
}

func lossApplies(path Path, data []byte) bool {
	return path.LossKind == 0 || len(data) >= 4 && wire.Kind(binary.LittleEndian.Uint32(data[:4])) == path.LossKind
}

func (w *World) datagram(source, destination netip.AddrPort, data []byte, at node.Time) {
	b, ok := w.network.Acquire()
	if !ok {
		w.record(Entry{At: w.now, Kind: TraceDrop, Code: DropNetworkPool, Size: uint16(len(data))})
		return
	}
	b = b.Window(0, len(data))
	copy(b.Bytes(), data)
	// Keep the destination address in action.Packet.Remote. deliver resolves its
	// current listener and sets event.Packet.Local at delivery time. The sender's
	// source address in event.Packet.Remote stays as it was at send time, even
	// if either host rebinds before delivery.
	if !w.schedule(scheduled{at: at, kind: deliverDatagram, action: node.Action{Packet: node.Packet{Remote: destination}},
		event: node.Event{Kind: node.ReceiveUDP, Packet: node.Packet{Remote: source, Buffer: b}}}) {
		b.Release()
		w.record(Entry{At: w.now, Kind: TraceDrop, Code: DropNetworkQueue, Size: uint16(len(data))})
	}
}

func (w *World) deliver(e scheduled) {
	b := e.event.Packet.Buffer
	defer b.Release()
	h := w.live(w.listeners[e.action.Packet.Remote])
	if h == nil {
		w.record(Entry{At: w.now, Kind: TraceDrop, Code: DropNoListener, Size: uint16(b.Len())})
		return
	}
	family := udpFamily(e.action.Packet.Remote)
	if h.nat[family] == e.action.Packet.Remote && h.natTimeout[family] != 0 && w.now >= node.After(h.natWriteAt[family], h.natTimeout[family]) {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropNATExpired, Size: uint16(b.Len())})
		return
	}
	local, ok := h.pool.Acquire()
	if !ok {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropReceiverPool, Size: uint16(b.Len())})
		return
	}
	local = local.Window(0, b.Len())
	copy(local.Bytes(), b.Bytes())
	ev := e.event
	ev.At = w.now
	ev.Packet.Local = e.action.Packet.Remote
	if h.nat[udpFamily(ev.Packet.Local)] == ev.Packet.Local {
		if udpFamily(h.address) == udpFamily(ev.Packet.Local) {
			ev.Packet.Local = h.address
		} else {
			ev.Packet.Local = h.other
		}
	}
	ev.Packet.Buffer = local
	if !h.loop.PushPacket(ev) {
		w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceDrop, Code: DropIngressQueue, Size: uint16(b.Len())})
	}
}
