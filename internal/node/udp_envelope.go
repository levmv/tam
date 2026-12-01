package node

import (
	"encoding/binary"
	"io"
	"net/netip"
	"time"

	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

// UDPSend carries the buffer lease and the metadata needed by a UDP writer.
// Zero Local lets the adapter choose a listener. Zero Expires has no limit.
type UDPSend struct {
	Buffer        buffer.Buffer
	Local, Remote netip.AddrPort
	Op            OpID
	Expires       Time
	Report        bool
	maskData      bool
	codec         *envelope.Datagram
}

// UDPSend returns the work for a UDP Send action. Enqueuing the result transfers
// the buffer lease to the writer.
func (a *Action) UDPSend() UDPSend {
	return UDPSend{
		Buffer: a.Packet.Buffer, Local: a.Packet.Local, Remote: a.Packet.Remote,
		Op: a.Op, Expires: a.Expires, Report: a.Report, codec: a.UDPSeal, maskData: a.udpMaskData,
	}
}

// Seal applies the selected UDP envelope once. A retry can send the same
// datagram without encrypting it again.
func (s *UDPSend) Seal(random io.Reader) error {
	if s.codec == nil {
		return nil
	}
	message := s.Buffer.Bytes()
	space := s.Buffer.Window(0, 0).Bytes()
	var out []byte
	var err error
	if s.maskData {
		out, err = s.codec.MaskData(space[:cap(space)], message, random)
	} else {
		padTo := 0
		if len(message) >= 4 {
			kind := wire.Kind(binary.LittleEndian.Uint32(message))
			if kind == wire.KindInit || kind == wire.KindResp {
				padTo = envelope.HandshakePadTo
			}
		}
		out, err = s.codec.Seal(space[:cap(space)], message, padTo, random)
	}
	if err != nil {
		return err
	}
	s.Buffer = s.Buffer.Window(0, len(out))
	s.codec = nil
	return nil
}

// SealUDP prepares an action's datagram for adapters that handle actions
// directly, such as the simulator.
func (a *Action) SealUDP(random io.Reader) error {
	send := a.UDPSend()
	err := send.Seal(random)
	a.Packet.Buffer, a.UDPSeal = send.Buffer, send.codec
	return err
}

type udpEnvelope struct {
	current, previous *envelope.Datagram
	until             Time
	keys              envelope.KeySet
	peerHasCurrent    bool
}

func (n *Node) installUDPEnvelope(old *udpEnvelope, keys envelope.KeySet) (*udpEnvelope, error) {
	if keys == (envelope.KeySet{}) {
		return nil, nil
	}
	if old != nil && old.keys == keys {
		return old, nil
	}
	if n.env.Pool.BufferSize() < envelope.MaxDatagram {
		return nil, ErrEnvironment
	}
	current, err := envelope.NewDatagram(keys.Current)
	if err != nil {
		return nil, err
	}
	out := &udpEnvelope{keys: keys, current: current}
	if old != nil && old.keys.Current == keys.Current {
		out.peerHasCurrent = old.peerHasCurrent
	}
	if keys.Previous != (envelope.Secret{}) && !n.env.WallOrigin.IsZero() {
		out.until = Time(time.Unix(keys.PreviousUntil, 0).Sub(n.env.WallOrigin))
		if n.now < out.until {
			out.previous, err = envelope.NewDatagram(keys.Previous)
		}
	}
	return out, err
}

func (e *sessionEngine) sendLink(l *linkState, typ wire.Type, frameSize int, a Action, out *[]Action) {
	switch typ {
	case wire.TypeData:
		l.dataTurn = false
	case wire.TypeControl:
		l.dataTurn = true
	}
	a.Packet.Stream = l.stream
	if l.stream != nil {
		a.Report = true
		e.registerStreamWrite(l, a.Op, typ, frameSize)
	}
	if l.tcpUntil != 0 && (a.Expires == 0 || a.Expires > l.tcpUntil) {
		a.Expires = l.tcpUntil
	}
	if k := l.envelope; k != nil {
		a.UDPSeal = k.current
		a.udpMaskData = typ == wire.TypeData
		// A peer can still be on the old roster when we learn the new key.
		// Its authenticated advertisement tells us when to switch.
		if k.previous != nil && e.node.now < k.until && !k.peerHasCurrent {
			k.peerHasCurrent = l.current != nil && e.policy != nil && l.current.remoteRevision == e.policy.Revision
		}
		if k.previous != nil && e.node.now < k.until && !k.peerHasCurrent {
			a.UDPSeal = k.previous
			if a.Expires == 0 {
				a.Expires = k.until
			} else {
				a.Expires = min(a.Expires, k.until)
			}
		}
	}
	*out = append(*out, a)
}

type udpRecordFormat uint8

const (
	udpNoEnvelope udpRecordFormat = iota
	udpFullEnvelope
	udpMaskedData
	udpInvalidEnvelope
)

// openUDP exposes the link message and how it was wrapped. A masked record
// still needs authentication by the link AEAD.
func (e *sessionEngine) openUDP(packet *Packet) udpRecordFormat {
	k := e.udpEnvelope[familyOf(packet.Local)]
	if k == nil {
		return udpNoEnvelope
	}
	raw := packet.Buffer.Bytes()
	if len(raw) < envelope.DatagramNonceSize {
		e.node.status.Counters.InvalidPacket++
		return udpInvalidEnvelope
	}
	offset := packet.Buffer.Offset()
	if message, ok := k.current.UnmaskData(raw); ok {
		packet.Buffer = packet.Buffer.Window(offset+envelope.DatagramOverhead, len(message))
		return udpMaskedData
	}
	dst := raw[envelope.DatagramNonceSize:]
	previous := k.previous != nil && e.node.now < k.until
	if previous {
		// Failed in-place authentication can overwrite ciphertext. Preserve
		// the record until both admissible keys have had a chance to open it.
		if e.envelopeScratch == nil {
			e.envelopeScratch = make([]byte, envelope.MaxDatagram)
		}
		dst = e.envelopeScratch
	}
	plain, err := k.current.Open(dst, raw)
	if err == envelope.ErrAuth && previous {
		if message, ok := k.previous.UnmaskData(raw); ok {
			packet.Buffer = packet.Buffer.Window(offset+envelope.DatagramOverhead, len(message))
			return udpMaskedData
		}
		plain, err = k.previous.Open(dst, raw)
	}
	if err != nil {
		if err == envelope.ErrAuth {
			e.node.status.Counters.Authentication++
		} else {
			e.node.status.Counters.InvalidPacket++
		}
		return udpInvalidEnvelope
	}
	if previous {
		copy(raw, plain)
	} else {
		offset += envelope.DatagramPrefixSize
	}
	packet.Buffer = packet.Buffer.Window(offset, len(plain))
	return udpFullEnvelope
}

func (e *sessionEngine) installUDPListeners(endpoints []roster.Endpoint) error {
	var configured [2]envelope.KeySet
	for _, endpoint := range endpoints {
		if endpoint.Profile == roster.UDP {
			configured[familyOf(endpoint.Listen)] = endpoint.Envelope
		}
	}
	for family, keys := range configured {
		var err error
		e.udpEnvelope[family], err = e.node.installUDPEnvelope(e.udpEnvelope[family], keys)
		if err != nil {
			return err
		}
	}
	return nil
}
