// Package noise adapts Noise IK and explicit-counter transport encryption for
// tam. Handshake, Keys and their directions each have one owner and must not be
// copied or used concurrently. Session activation belongs to the node engine.
package noise

import "errors"

type Layer uint8

const (
	Link Layer = 1
	E2E  Layer = 2
)

var (
	ErrContext = errors.New("noise: invalid prologue context")
	ErrRandom  = errors.New("noise: randomness source unavailable")
	ErrState   = errors.New("noise: invalid handshake state")
	ErrPeer    = errors.New("noise: invalid peer configuration")
	ErrSize    = errors.New("noise: invalid message size")
	ErrBuffer  = errors.New("noise: insufficient output capacity")
	ErrCounter = errors.New("noise: invalid or exhausted counter")
	ErrUsage   = errors.New("noise: authentication failure limit reached")
)

// Context identifies the network, layer and E2E endpoints bound into the Noise
// IK prologue. Both peers must construct the same Context: endpoint IDs follow
// initiator/responder roles rather than each peer's local/remote perspective.
type Context struct {
	NetID       [16]byte
	Layer       Layer
	InitiatorID uint8 // Zero for link; 1..254 for E2E.
	ResponderID uint8 // Zero for link; 1..254 for E2E.
}

// prologue encodes 21 bytes for Link and 23 for E2E:
//
//	"tam\x00" || NetID[16] || Layer:u8 [|| InitiatorID:u8 || ResponderID:u8]
func (c Context) prologue() ([]byte, error) {
	switch c.Layer {
	case Link:
		if c.InitiatorID != 0 || c.ResponderID != 0 {
			return nil, ErrContext
		}
	case E2E:
		if c.InitiatorID == 0 || c.InitiatorID == 255 || c.ResponderID == 0 || c.ResponderID == 255 {
			return nil, ErrContext
		}
	default:
		return nil, ErrContext
	}

	p := make([]byte, 21, 23)
	copy(p, "tam\x00")
	copy(p[4:20], c.NetID[:])
	p[20] = byte(c.Layer)
	if c.Layer == E2E {
		p = append(p, c.InitiatorID, c.ResponderID)
	}
	return p, nil
}

// noCopy makes accidental copies of nonce-owning objects visible to go vet.
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
