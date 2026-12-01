package sim

import (
	"crypto/sha256"
	"encoding/binary"

	"tam/internal/node"
)

type TraceKind uint8

const (
	TraceEvent TraceKind = iota + 1
	TraceAction
	TraceDrop
	TraceCrash
	TraceStart
	TraceBusy
)

// Entry contains metadata only. Packet contents, storage records, random bytes,
// target snapshots, control arguments and error strings are never journaled.
type Entry struct {
	At       node.Time
	Host     HostID
	Instance uint32
	Kind     TraceKind
	Code     uint8
	Op       node.OpID
	Size     uint16
	Failed   bool
}

func (w *World) record(e Entry) {
	if len(w.trace) == cap(w.trace) {
		w.err = ErrTraceFull
		return
	}
	w.trace = append(w.trace, e)
}

// Trace is a borrowed read-only view, valid until the next world mutation.
func (w *World) Trace() []Entry { return w.trace }

// ClearTrace reuses the bounded journal after its caller has consumed it.
// It invalidates the borrowed Trace view without changing simulation state.
func (w *World) ClearTrace() { clear(w.trace); w.trace = w.trace[:0] }

// TraceHash checks reproducibility of event metadata. Exact protocol bytes are
// checked by codec/crypto vectors and packet assertions in individual scenarios.
func (w *World) TraceHash() [32]byte {
	h := sha256.New()
	for _, e := range w.trace {
		var b [40]byte
		binary.LittleEndian.PutUint64(b[:8], uint64(e.At))
		binary.LittleEndian.PutUint16(b[8:10], uint16(e.Host))
		binary.LittleEndian.PutUint32(b[10:14], e.Instance)
		b[14], b[15] = byte(e.Kind), e.Code
		binary.LittleEndian.PutUint32(b[16:20], e.Op.Instance)
		binary.LittleEndian.PutUint64(b[20:28], e.Op.Seq)
		binary.LittleEndian.PutUint16(b[28:30], e.Size)
		if e.Failed {
			b[30] = 1
		}
		h.Write(b[:])
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}
