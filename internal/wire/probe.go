package wire

import (
	"encoding/binary"
	"net/netip"
)

const (
	ProbeHeaderSize = 94
	MaxProbePadding = 128
	MTUProbePadding = MaxFrame - FrameHeaderSize - ProbeHeaderSize
	ProbeFlagMTU    = 1
)

// Probe is a link-local liveness or MTU request/reply. Its 94-byte header is
// followed by Padding:
//
//	[0:8]   ID:u64
//	[8:16]  Stamp:u64
//	[16:24] RosterVersion:u64
//	[24:56] RosterHash[32]
//	[56:64] SentPackets:u64
//	[64:72] ReceivedPackets:u64
//	[72]    Flags:u8
//	[73]    Observed address family:u8 (0, 4 or 6)
//	[74:76] Observed port:u16
//	[76:92] Observed address[16]
//	[92:94] Padding length:u16
//	[94:]   Padding (0..128 bytes, or 1214 for an MTU probe)
//
// A reply echoes ID, Stamp and Flags, but reports its own roster revision and
// counters. Requests leave Observed empty; UDP replies report the requester's
// source address as seen by the responder. RTT uses locally recorded send time,
// rather than trusting Stamp.
type Probe struct {
	ID            uint64 // Nonzero identifier used to match a pending probe.
	Stamp         uint64 // Opaque sender value echoed unchanged by the responder.
	RosterVersion uint64
	RosterHash    [32]byte // Version zero with a zero hash denotes bootstrap.
	// Counters cover link DATA in this generation. Sending counts handoff to
	// the adapter, not successful delivery; receiving excludes invalid/replayed packets.
	SentPackets     uint64
	ReceivedPackets uint64
	Flags           uint8          // ProbeFlagMTU requests a full-size frame; other bits are reserved.
	Observed        netip.AddrPort // Zero in requests; sender address observed by the replying UDP peer.
	Padding         []byte         // Sender-generated random bytes, borrowed on decode.
}

func (p Probe) validate(response bool) error {
	if p.ID == 0 || !validRevision(p.RosterVersion, p.RosterHash) || p.Flags & ^uint8(ProbeFlagMTU) != 0 {
		return ErrValue
	}
	if p.Flags&ProbeFlagMTU != 0 {
		if len(p.Padding) != MTUProbePadding {
			return ErrSize
		}
	} else if len(p.Padding) > MaxProbePadding {
		return ErrSize
	}
	if p.Observed != (netip.AddrPort{}) {
		a := p.Observed.Addr()
		if !response || !a.IsValid() || p.Observed.Port() == 0 || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() || a.Zone() != "" || a == ipv4Broadcast {
			return ErrValue
		}
	}
	return nil
}

var ipv4Broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// probeSize checks the lengths possible for either an ordinary or MTU probe.
// DecodeProbe also checks Flags and the encoded padding length against the body.
func probeSize(n int) error {
	padding := n - ProbeHeaderSize
	if padding < 0 || padding > MaxProbePadding && padding != MTUProbePadding {
		return ErrSize
	}
	return nil
}

// DecodeProbe parses a request or reply. An absent Observed address uses family
// zero with a zero port and address. IPv4 uses the first four address bytes and
// a zero tail. IPv4-mapped addresses must be unmapped by the caller before
// encoding. The codec permits absent addresses in replies; the UDP session
// layer requires an address before accepting a reply.
func DecodeProbe(src []byte, response bool) (Probe, error) {
	if err := probeSize(len(src)); err != nil {
		return Probe{}, err
	}
	if int(binary.LittleEndian.Uint16(src[92:94])) != len(src)-ProbeHeaderSize {
		return Probe{}, ErrSize
	}
	p := Probe{
		ID:              binary.LittleEndian.Uint64(src[:8]),
		Stamp:           binary.LittleEndian.Uint64(src[8:16]),
		RosterVersion:   binary.LittleEndian.Uint64(src[16:24]),
		SentPackets:     binary.LittleEndian.Uint64(src[56:64]),
		ReceivedPackets: binary.LittleEndian.Uint64(src[64:72]),
		Flags:           src[72],
		Padding:         src[94:],
	}
	copy(p.RosterHash[:], src[24:56])
	port := binary.LittleEndian.Uint16(src[74:76])
	var addr [16]byte
	copy(addr[:], src[76:92])
	switch src[73] {
	case 0:
		if port != 0 || addr != [16]byte{} {
			return Probe{}, ErrReserved
		}
	case 4:
		if [12]byte(addr[4:]) != [12]byte{} {
			return Probe{}, ErrReserved
		}
		p.Observed = netip.AddrPortFrom(netip.AddrFrom4([4]byte(addr[:4])), port)
	case 6:
		p.Observed = netip.AddrPortFrom(netip.AddrFrom16(addr), port)
	default:
		return Probe{}, ErrValue
	}
	if err := p.validate(response); err != nil {
		return Probe{}, err
	}
	return p, nil
}

func EncodeProbe(dst []byte, p Probe, response bool) (int, error) {
	if err := p.validate(response); err != nil {
		return 0, err
	}
	n := ProbeHeaderSize + len(p.Padding)
	if len(dst) < n {
		return 0, ErrSize
	}
	checkBodyOverlap(dst[:n], p.Padding, ProbeHeaderSize)
	binary.LittleEndian.PutUint64(dst[:8], p.ID)
	binary.LittleEndian.PutUint64(dst[8:16], p.Stamp)
	binary.LittleEndian.PutUint64(dst[16:24], p.RosterVersion)
	copy(dst[24:56], p.RosterHash[:])
	binary.LittleEndian.PutUint64(dst[56:64], p.SentPackets)
	binary.LittleEndian.PutUint64(dst[64:72], p.ReceivedPackets)
	dst[72] = p.Flags
	clear(dst[73:92])
	if p.Observed.IsValid() {
		addr := p.Observed.Addr()
		if addr.Is4() {
			dst[73] = 4
			v4 := addr.As4()
			copy(dst[76:80], v4[:])
		} else {
			dst[73] = 6
			v6 := addr.As16()
			copy(dst[76:92], v6[:])
		}
		binary.LittleEndian.PutUint16(dst[74:76], p.Observed.Port())
	}
	binary.LittleEndian.PutUint16(dst[92:94], uint16(len(p.Padding)))
	copy(dst[94:n], p.Padding)
	return n, nil
}

// DecodePath reads the random token shared by PATH_CHALLENGE and PATH_RESPONSE.
// The response echoes it unchanged to confirm reception at a candidate UDP address.
func DecodePath(src []byte) ([16]byte, error) {
	if len(src) != 16 {
		return [16]byte{}, ErrSize
	}
	return [16]byte(src), nil
}

func EncodePath(dst []byte, token [16]byte) (int, error) {
	if len(dst) < len(token) {
		return 0, ErrSize
	}
	copy(dst[:16], token[:])
	return 16, nil
}
