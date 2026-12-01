package ipcheck

import "encoding/binary"

// FlowKey is assembled from a validated IP packet. Its last four bytes hold
// transport ports, the fragment ID, or zero for packets without ports.
type FlowKey [39]byte

// CheckFlow validates the same datagrams as Check and returns a flow key in
// one parse. Fragments share a key even when the first one carries ports.
func CheckFlow(raw []byte) (Addresses, FlowKey, bool) {
	p, ok := checkedPacket(raw, false)
	if !ok {
		return Addresses{}, FlowKey{}, false
	}
	return p.Addresses, flowKey(p, raw[0]>>4), true
}

// InspectFlow performs the same checks as Inspect and derives the flow key
// from the same parse.
func InspectFlow(raw []byte) (Datagram, FlowKey, bool) {
	p, ok := checkedPacket(raw, true)
	if !ok {
		return Datagram{}, FlowKey{}, false
	}
	return describe(p), flowKey(p, raw[0]>>4), true
}

func flowKey(p packet, version byte) (key FlowKey) {
	src, dst := p.Source.As16(), p.Destination.As16()
	copy(key[:16], src[:])
	copy(key[16:32], dst[:])
	key[32], key[33] = version, p.protocol
	if p.fragmented {
		key[34] = 1
		binary.BigEndian.PutUint32(key[35:], p.fragmentID)
	} else if p.protocol == tcp || p.protocol == udp {
		copy(key[35:], p.payload[:4])
	}
	return key
}
