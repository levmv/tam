package wire

import "encoding/binary"

const (
	RouteRequestSize = 24
	RouteReplySize   = 88

	RouteMTUUnknown   = 0
	RouteMTUConfirmed = 1
	RouteMTUStale     = 2
)

// RouteReport describes a single chosen edge at the responding node. NextHop
// zero means no route. CostMS or RTTMicroseconds zero means that measurement
// is unavailable. Age fields are durations at the responder, not timestamps.
//
// ROUTE_REQUEST repeats the common prefix and RequestID, then sends Target
// and three zero bytes. ROUTE_REPLY uses the layout in putRouteReport.
type RouteReport struct {
	Target, NextHop, Transport uint8
	Relay                      bool
	Generation                 uint64
	RosterVersion              uint64
	RosterHash                 [32]byte
	CostMS, MTUSize            uint16
	MTU                        uint8
	RTTMicroseconds            uint32
	RTTAgeMS, MTUAgeMS         uint32
}

func (r RouteReport) valid() bool {
	if !validNode(r.Target) || r.RosterVersion == 0 || !validRevision(r.RosterVersion, r.RosterHash) ||
		r.CostMS == LSACostUnavailable || r.RTTMicroseconds == 0 && r.RTTAgeMS != 0 {
		return false
	}
	if r.NextHop == 0 {
		if r.Transport != 0 || r.CostMS != 0 || r.RTTMicroseconds != 0 || r.MTU == RouteMTUConfirmed {
			return false
		}
	} else if !validNode(r.NextHop) || !validTransport(r.Transport) {
		return false
	}
	switch r.MTU {
	case RouteMTUUnknown:
		return r.MTUSize == 0 && r.MTUAgeMS == 0
	case RouteMTUConfirmed, RouteMTUStale:
		return r.MTUSize == MaxLinkMessage
	default:
		return false
	}
}

// After the common prefix and RequestID, the reply carries three node and
// transport bytes, flags (Relay in bit 0, MTU in bits 1–2), little-endian
// generation and revision, then cost, MTU size, RTT and the measurement ages.
func putRouteReport(dst []byte, r RouteReport) {
	dst[20], dst[21], dst[22], dst[23] = r.Target, r.NextHop, r.Transport, r.MTU<<1
	if r.Relay {
		dst[23] |= 1
	}
	binary.LittleEndian.PutUint64(dst[24:32], r.Generation)
	binary.LittleEndian.PutUint64(dst[32:40], r.RosterVersion)
	copy(dst[40:72], r.RosterHash[:])
	binary.LittleEndian.PutUint16(dst[72:74], r.CostMS)
	binary.LittleEndian.PutUint16(dst[74:76], r.MTUSize)
	binary.LittleEndian.PutUint32(dst[76:80], r.RTTMicroseconds)
	binary.LittleEndian.PutUint32(dst[80:84], r.RTTAgeMS)
	binary.LittleEndian.PutUint32(dst[84:88], r.MTUAgeMS)
}

func decodeRouteReport(src []byte) RouteReport {
	return RouteReport{
		Target: src[20], NextHop: src[21], Transport: src[22], Relay: src[23]&1 != 0, MTU: src[23] >> 1,
		Generation: binary.LittleEndian.Uint64(src[24:32]), RosterVersion: binary.LittleEndian.Uint64(src[32:40]),
		RosterHash: [32]byte(src[40:72]), CostMS: binary.LittleEndian.Uint16(src[72:74]), MTUSize: binary.LittleEndian.Uint16(src[74:76]),
		RTTMicroseconds: binary.LittleEndian.Uint32(src[76:80]), RTTAgeMS: binary.LittleEndian.Uint32(src[80:84]), MTUAgeMS: binary.LittleEndian.Uint32(src[84:88]),
	}
}
