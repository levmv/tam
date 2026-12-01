// Package ipcheck extracts the addresses in mesh IP packets and rejects
// headers that could change those addresses before Linux applies policy.
// Linux checks checksums, connection state and port permissions.
package ipcheck

import (
	"encoding/binary"
	"net/netip"

	"tam/internal/wire"
)

const (
	icmp4 = 1
	tcp   = 6
	udp   = 17
	icmp6 = 58
)

// Addresses are the endpoints the caller must match to the mesh node IDs.
type Addresses struct {
	Source      netip.Addr
	Destination netip.Addr
}

// Check accepts a complete mesh IP datagram within the TUN MTU. TCP, UDP, Echo
// and selected ICMP errors are supported. An error must quote a packet going
// the other way between the same addresses, including its IP header and at
// least eight transport bytes. Check reads raw in place without retaining it
// or allocating memory.
func Check(raw []byte) (Addresses, bool) {
	p, ok := checkedPacket(raw, false)
	return p.Addresses, ok
}

// Datagram exposes the addresses used to authorize DATA. An ICMP error has an
// original destination, which may differ from the address of the router
// reporting the error. The original source must equal the outer destination.
type Datagram struct {
	Addresses
	QuotedDestination netip.Addr
	EchoRequest       bool
	EchoReply         bool
	IPv6TCP           bool // IPv6 TCP, including ICMPv6 errors that quote it.
}

// MeshQuote requires an ICMP error to come from the original destination.
func (d Datagram) MeshQuote() bool {
	return !d.QuotedDestination.IsValid() || d.QuotedDestination == d.Source
}

// Inspect validates a DATA datagram with support for ICMP and ICMPv6 errors
// reported by an intermediate router. The caller must authorize both sets of
// addresses.
func Inspect(raw []byte) (Datagram, bool) {
	p, ok := checkedPacket(raw, true)
	return describe(p), ok
}

func describe(p packet) Datagram {
	d := Datagram{Addresses: p.Addresses, QuotedDestination: p.quotedDestination,
		IPv6TCP: p.Source.Is6() && (p.protocol == tcp || p.quotedTCP)}
	switch p.protocol {
	case icmp4:
		d.EchoRequest, d.EchoReply = p.payload[0] == 8, p.payload[0] == 0
	case icmp6:
		d.EchoRequest, d.EchoReply = p.payload[0] == 128, p.payload[0] == 129
	}
	return d
}

func checkedPacket(raw []byte, allowRouter bool) (packet, bool) {
	if len(raw) > wire.MaxPacket {
		return packet{}, false
	}
	p, ok := parse(raw, false)
	if !ok || !unicast(p.Source) || !unicast(p.Destination) || !transport(p, false) {
		return packet{}, false
	}
	if p.protocol == icmp4 || p.protocol == icmp6 {
		echo, valid := icmp(p.protocol, p.payload)
		if !valid {
			return packet{}, false
		}
		if !echo {
			q, ok := quotedPacket(p)
			if !ok || q.Destination != p.Source && !allowRouter {
				return packet{}, false
			}
			p.quotedDestination, p.quotedTCP = q.Destination, q.protocol == tcp
		}
	}
	return p, true
}

type packet struct {
	Addresses
	quotedDestination netip.Addr
	quotedTCP         bool
	payload           []byte
	protocol          byte
	fragmentID        uint32
	fragmented        bool
	nonFirst          bool
}

func quotedPacket(p packet) (packet, bool) {
	q, ok := parse(p.payload[8:], true)
	if !ok || q.nonFirst || !transport(q, true) || q.Source != p.Destination || !unicast(q.Destination) {
		return packet{}, false
	}
	if q.protocol == icmp4 || q.protocol == icmp6 {
		echo, valid := icmp(q.protocol, q.payload)
		if !echo || !valid {
			return packet{}, false
		}
	}
	return q, true
}

func unicast(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// A quotation may omit the tail of the original datagram. Its declared length
// still bounds every header read, even when ICMP extensions follow the quote.
func parse(raw []byte, quoted bool) (packet, bool) {
	if len(raw) == 0 {
		return packet{}, false
	}
	switch raw[0] >> 4 {
	case 4:
		return ipv4(raw, quoted)
	case 6:
		return ipv6(raw, quoted)
	}
	return packet{}, false
}

func ipv4(raw []byte, quoted bool) (packet, bool) {
	if len(raw) < 20 {
		return packet{}, false
	}
	header := int(raw[0]&15) * 4
	total := int(binary.BigEndian.Uint16(raw[2:4]))
	if header < 20 || header > len(raw) || total < header || !quoted && total != len(raw) || !ipv4Options(raw[20:header]) {
		return packet{}, false
	}
	raw = raw[:min(total, len(raw))]
	flags := binary.BigEndian.Uint16(raw[6:8])
	offset, more := int(flags&0x1fff)*8, flags&0x2000 != 0
	fragmented := offset != 0 || more
	length := total - header
	if flags&0x8000 != 0 || flags&0x4000 != 0 && fragmented {
		return packet{}, false
	}
	if fragmented && (length == 0 || more && length%8 != 0 || offset+length > 65535-20) {
		return packet{}, false
	}
	p := packet{
		Addresses: Addresses{
			Source:      netip.AddrFrom4([4]byte(raw[12:16])),
			Destination: netip.AddrFrom4([4]byte(raw[16:20])),
		},
		payload: raw[header:], protocol: raw[9], fragmented: fragmented, nonFirst: offset != 0,
	}
	if fragmented {
		p.fragmentID = uint32(binary.BigEndian.Uint16(raw[4:6]))
	}
	return p, p.protocol == tcp || p.protocol == udp || p.protocol == icmp4 && !fragmented
}

func ipv4Options(raw []byte) bool {
	for len(raw) != 0 {
		switch raw[0] {
		case 0: // End of options; padding must be zero.
			for _, b := range raw {
				if b != 0 {
					return false
				}
			}
			return true
		case 1: // NOP
			raw = raw[1:]
		case 131, 137: // Loose and strict source routes change the destination.
			return false
		default:
			if len(raw) < 2 || raw[1] < 2 || int(raw[1]) > len(raw) {
				return false
			}
			raw = raw[raw[1]:]
		}
	}
	return true
}

func ipv6(raw []byte, quoted bool) (packet, bool) {
	if len(raw) < 40 {
		return packet{}, false
	}
	total := 40 + int(binary.BigEndian.Uint16(raw[4:6]))
	if !quoted && total != len(raw) {
		return packet{}, false
	}
	raw = raw[:min(total, len(raw))]
	p := packet{Addresses: Addresses{
		Source:      netip.AddrFrom16([16]byte(raw[8:24])),
		Destination: netip.AddrFrom16([16]byte(raw[24:40])),
	}}
	next, offset := raw[6], 40
	var seenDestinationOptions, seenFragment bool
	for {
		switch next {
		case 0, 60: // Hop-by-Hop and Destination Options
			if next == 0 && offset != 40 || next == 60 && seenDestinationOptions || len(raw)-offset < 8 {
				return packet{}, false
			}
			seenDestinationOptions = seenDestinationOptions || next == 60
			length := (int(raw[offset+1]) + 1) * 8
			if length > len(raw)-offset || !ipv6Options(raw[offset+2:offset+length]) {
				return packet{}, false
			}
			next, offset = raw[offset], offset+length
		case 44: // Fragment
			if seenFragment || len(raw)-offset < 8 {
				return packet{}, false
			}
			seenFragment = true
			bits := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
			start, more := int(bits&0xfff8), bits&1 != 0
			length := total - offset - 8
			if raw[offset+1] != 0 || bits&6 != 0 {
				return packet{}, false
			}
			if (start != 0 || more) && (length == 0 || more && length%8 != 0 || offset-40+start+length > 65535) {
				return packet{}, false
			}
			p.fragmented, p.nonFirst = start != 0 || more, start != 0
			if p.fragmented {
				p.fragmentID = binary.BigEndian.Uint32(raw[offset+4 : offset+8])
			}
			next, offset = raw[offset], offset+8
			// Later fragments can omit extension headers that were split off.
			// Require TCP or UDP immediately after Fragment unless the whole
			// datagram is present in an atomic fragment.
			if p.fragmented && next != tcp && next != udp {
				return packet{}, false
			}
		case tcp, udp, icmp6:
			p.protocol, p.payload = next, raw[offset:]
			return p, true
		default: // Includes Routing, AH/ESP and No Next Header.
			return packet{}, false
		}
	}
}

func ipv6Options(raw []byte) bool {
	for len(raw) != 0 {
		if raw[0] == 0 { // Pad1
			raw = raw[1:]
			continue
		}
		// Home Address swaps the source in the kernel (RFC 6275). Jumbo
		// Payload cannot occur within the supported MTU.
		if len(raw) < 2 || raw[0] == 0xc9 || raw[0] == 0xc2 || int(raw[1])+2 > len(raw) {
			return false
		}
		raw = raw[int(raw[1])+2:]
	}
	return true
}

func transport(p packet, quoted bool) bool {
	if quoted {
		return len(p.payload) >= 8
	}
	// IPv4 can split even the transport header. IPv6 first fragments must
	// carry it in full (RFC 8200); later fragments are assembled by Linux.
	if p.fragmented && (p.Source.Is4() || p.nonFirst) {
		return true
	}
	switch p.protocol {
	case tcp:
		return len(p.payload) >= 20 && p.payload[12]>>4 >= 5 && int(p.payload[12]>>4)*4 <= len(p.payload)
	case udp:
		if len(p.payload) < 8 {
			return false
		}
		length := int(binary.BigEndian.Uint16(p.payload[4:6]))
		return length >= 8 && (p.fragmented || length <= len(p.payload))
	default:
		return len(p.payload) >= 8
	}
}

// Only Echo and the error codes defined in RFC 792 / RFC 4443 are accepted.
// The boolean pair distinguishes Echo from an error and an unsupported message.
func icmp(protocol byte, raw []byte) (echo, valid bool) {
	typ, code := raw[0], raw[1]
	if protocol == icmp4 {
		switch typ {
		case 0, 8:
			return true, code == 0
		case 3:
			return false, code <= 5
		case 11:
			return false, code <= 1
		case 12:
			return false, code == 0
		}
	} else {
		switch typ {
		case 128, 129:
			return true, code == 0
		case 1:
			return false, code <= 6
		case 2:
			return false, code == 0
		case 3:
			return false, code <= 1
		case 4:
			return false, code <= 2
		}
	}
	return false, false
}
