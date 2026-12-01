package wire

import "encoding/binary"

type ControlOp uint8

const (
	ControlKeepalive     ControlOp = 0
	ControlEchoRequest   ControlOp = 1
	ControlEchoReply     ControlOp = 2
	ControlRouteRequest  ControlOp = 3
	ControlRouteReply    ControlOp = 4
	ControlHealthRequest ControlOp = 5
	ControlHealthReply   ControlOp = 6
	EchoShortSize                  = 64
	EchoFullSize                   = 1280
	TransportUDP         uint8     = 1
	TransportTCP         uint8     = 2
	TransportWSS         uint8     = 3
)

func validTransport(code uint8) bool {
	return code >= TransportUDP && code <= TransportWSS
}

// Control is the plaintext inside an E2E CTRL Protected body. All operations
// begin with Op:u8 and three reserved zero bytes. KEEPALIVE ends there.
// ECHO_REQUEST adds RequestID[16] at [4:20], followed by Padding at [20:].
// ECHO_REPLY has this layout after the common four-byte prefix:
//
//	[4:20]  RequestID[16]
//	[20:28] RosterVersion:u64
//	[28:60] RosterHash[32]
//	[60]    FirstHop:u8
//	[61]    Transport:u8
//	[62:64] Reserved[2] (all zero)
//	[64:]   Padding
//
// Both echo forms fill exactly EchoShortSize or EchoFullSize. A reply matches
// the request's size and uses fresh padding. The session layer matches replies
// to the expected peer, operation, RequestID and size. [RouteReport] documents
// ROUTE, which uses the same four-byte prefix and RequestID. HEALTH uses that
// prefix too. A health request carries the permit's expiry and signature.
// A health reply carries issue bits, three reserved zero bytes and traffic
// records (NUL-padded interface name[16], RX:u64, TX:u64).
type Control struct {
	Op            ControlOp
	RequestID     [16]byte // Random request identifier, echoed in the reply.
	RosterVersion uint64   // Reply only: responder's accepted revision, nonzero.
	RosterHash    [32]byte // Reply only: responder's accepted roster header hash.
	FirstHop      uint8    // Reply only: next-hop node ID selected when this reply leaves the queue.
	Transport     uint8    // Reply only: transport of FirstHop.
	Padding       []byte   // Fresh random bytes; refers to src on decode.
	Route         RouteReport
	HealthPermit  HealthPermit
	Health        HealthReport
}

func (c Control) size() (int, error) {
	switch c.Op {
	case ControlKeepalive:
		if len(c.Padding) != 0 {
			return 0, ErrSize
		}
		return 4, nil
	case ControlEchoRequest:
		n := 20 + len(c.Padding)
		if n != EchoShortSize && n != EchoFullSize {
			return 0, ErrSize
		}
		return n, nil
	case ControlEchoReply:
		n := 64 + len(c.Padding)
		if n != EchoShortSize && n != EchoFullSize {
			return 0, ErrSize
		}
		if c.RosterVersion == 0 || !validNode(c.FirstHop) || !validTransport(c.Transport) {
			return 0, ErrValue
		}
		return n, nil
	case ControlRouteRequest:
		if len(c.Padding) != 0 {
			return 0, ErrSize
		}
		if !validNode(c.Route.Target) || c.Route != (RouteReport{Target: c.Route.Target}) {
			return 0, ErrValue
		}
		return RouteRequestSize, nil
	case ControlRouteReply:
		if len(c.Padding) != 0 {
			return 0, ErrSize
		}
		if !c.Route.valid() {
			return 0, ErrValue
		}
		return RouteReplySize, nil
	case ControlHealthRequest:
		if len(c.Padding) != 0 {
			return 0, ErrSize
		}
		return HealthRequestSize, nil
	case ControlHealthReply:
		if len(c.Padding) != 0 || len(c.Health.Traffic) > MaxTrafficInterfaces {
			return 0, ErrSize
		}
		if c.Health.Issues&^healthIssueMask != 0 {
			return 0, ErrValue
		}
		for _, counter := range c.Health.Traffic {
			if !counter.Valid() {
				return 0, ErrValue
			}
		}
		return HealthReplySize + len(c.Health.Traffic)*trafficRecordSize, nil
	default:
		return 0, ErrType
	}
}

func DecodeControl(src []byte) (Control, error) {
	if len(src) < 4 || len(src) > MaxPacket {
		return Control{}, ErrSize
	}
	if src[1] != 0 || src[2] != 0 || src[3] != 0 {
		return Control{}, ErrReserved
	}
	c := Control{Op: ControlOp(src[0])}
	switch c.Op {
	case ControlKeepalive:
		if len(src) != 4 {
			return Control{}, ErrSize
		}
	case ControlEchoRequest, ControlEchoReply:
		if len(src) != EchoShortSize && len(src) != EchoFullSize {
			return Control{}, ErrSize
		}
		copy(c.RequestID[:], src[4:20])
		if c.Op == ControlEchoRequest {
			c.Padding = src[20:]
		} else {
			c.RosterVersion = binary.LittleEndian.Uint64(src[20:28])
			copy(c.RosterHash[:], src[28:60])
			c.FirstHop, c.Transport = src[60], src[61]
			if src[62] != 0 || src[63] != 0 {
				return Control{}, ErrReserved
			}
			c.Padding = src[64:]
		}
	case ControlRouteRequest:
		if len(src) != RouteRequestSize {
			return Control{}, ErrSize
		}
		if src[21]|src[22]|src[23] != 0 {
			return Control{}, ErrReserved
		}
		copy(c.RequestID[:], src[4:20])
		c.Route.Target = src[20]
	case ControlRouteReply:
		if len(src) != RouteReplySize {
			return Control{}, ErrSize
		}
		if src[23]&^7 != 0 {
			return Control{}, ErrReserved
		}
		copy(c.RequestID[:], src[4:20])
		c.Route = decodeRouteReport(src)
	case ControlHealthRequest:
		if len(src) != HealthRequestSize {
			return Control{}, ErrSize
		}
		copy(c.RequestID[:], src[4:20])
		c.HealthPermit.Expires = int64(binary.LittleEndian.Uint64(src[20:28]))
		copy(c.HealthPermit.Signature[:], src[28:])
	case ControlHealthReply:
		if len(src) < HealthReplySize || (len(src)-HealthReplySize)%trafficRecordSize != 0 {
			return Control{}, ErrSize
		}
		if src[21]|src[22]|src[23] != 0 {
			return Control{}, ErrReserved
		}
		copy(c.RequestID[:], src[4:20])
		report, err := decodeHealthReport(src)
		if err != nil {
			return Control{}, err
		}
		c.Health = report
	default:
		return Control{}, ErrType
	}
	if _, err := c.size(); err != nil {
		return Control{}, err
	}
	return c, nil
}

func EncodeControl(dst []byte, c Control) (int, error) {
	n, err := c.size()
	if err != nil {
		return 0, err
	}
	if len(dst) < n {
		return 0, ErrSize
	}
	checkBodyOverlap(dst[:n], c.Padding, n-len(c.Padding))
	dst[0] = byte(c.Op)
	clear(dst[1:4])
	switch c.Op {
	case ControlEchoRequest:
		copy(dst[4:20], c.RequestID[:])
		copy(dst[20:n], c.Padding)
	case ControlEchoReply:
		copy(dst[4:20], c.RequestID[:])
		binary.LittleEndian.PutUint64(dst[20:28], c.RosterVersion)
		copy(dst[28:60], c.RosterHash[:])
		dst[60], dst[61] = c.FirstHop, c.Transport
		clear(dst[62:64])
		copy(dst[64:n], c.Padding)
	case ControlRouteRequest:
		copy(dst[4:20], c.RequestID[:])
		dst[20] = c.Route.Target
		clear(dst[21:24])
	case ControlRouteReply:
		copy(dst[4:20], c.RequestID[:])
		putRouteReport(dst, c.Route)
	case ControlHealthRequest:
		copy(dst[4:20], c.RequestID[:])
		binary.LittleEndian.PutUint64(dst[20:28], uint64(c.HealthPermit.Expires))
		copy(dst[28:n], c.HealthPermit.Signature[:])
	case ControlHealthReply:
		copy(dst[4:20], c.RequestID[:])
		putHealthReport(dst, c.Health)
	}
	return n, nil
}
