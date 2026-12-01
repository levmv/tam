package sim

import "tam/internal/node"

type scheduledKind uint8

const (
	writeStorage scheduledKind = iota + 1
	writeUDP
	deliverCompletion
	deliverDatagram
	workRoster
	writePolicy
	writeTun
	writeStream
	deliverStream
)

type scheduled struct {
	at            node.Time
	sequence      uint64
	kind          scheduledKind
	host          HostID
	instance      uint32
	action        node.Action
	event         node.Event
	storage       StoragePlan
	send          SendPlan
	policy        PolicyPlan
	tunGeneration uint64
}

// A value heap avoids boxing events through container/heap's interface on the
// packet path. Capacity is fixed at world creation.
func (w *World) schedule(e scheduled) bool {
	if e.at < w.now || e.at >= node.Never || len(w.heap) == cap(w.heap) || w.sequence == ^uint64(0) {
		return false
	}
	w.sequence++
	e.sequence = w.sequence
	w.heap = append(w.heap, e)
	w.peakEvents = max(w.peakEvents, len(w.heap))
	for i := len(w.heap) - 1; i > 0; {
		parent := (i - 1) / 2
		if !earlier(w.heap[i], w.heap[parent]) {
			break
		}
		w.heap[i], w.heap[parent] = w.heap[parent], w.heap[i]
		i = parent
	}
	return true
}

func earlier(a, b scheduled) bool {
	return a.at < b.at || (a.at == b.at && a.sequence < b.sequence)
}

func (w *World) pop() scheduled {
	e := w.heap[0]
	last := len(w.heap) - 1
	w.heap[0] = w.heap[last]
	w.heap[last] = scheduled{}
	w.heap = w.heap[:last]
	if last != 0 {
		w.siftDown(0)
	}
	return e
}

func (w *World) siftDown(i int) {
	for {
		child := 2*i + 1
		if child >= len(w.heap) {
			return
		}
		if child+1 < len(w.heap) && earlier(w.heap[child+1], w.heap[child]) {
			child++
		}
		if !earlier(w.heap[child], w.heap[i]) {
			return
		}
		w.heap[i], w.heap[child] = w.heap[child], w.heap[i]
		i = child
	}
}
