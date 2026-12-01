package node

import "tam/internal/wire"

func packetCharge(q queuedPacket) int {
	return q.buffer.Len() + wire.LinkHeaderSize + wire.FrameHeaderSize + wire.ProtectedHeaderSize + 2*wire.TagSize
}

func (e *sessionEngine) queuePacket(p *peerState, item queuedPacket, out *[]Action) {
	s := e.ensureE2E(p)
	waiting := !e.e2eCanSend(s)
	e.updateQueueBudget(p, waiting)
	q := &s.queue
	size := packetCharge(item)
	control := item.typ != wire.TypeData
	var full bool
	switch {
	case control:
		full = !e.controlFits(size) ||
			!e.localControlQueued.fits(size, maxPeerTransitControls, maxPeerTransitControlBytes)
	case waiting:
		full = !e.dataFits(size) || !q.data.fits(size, maxPeerWaiting, maxPeerWaitBytes) || e.waitingBytes+size > maxWaitingBytes
	default:
		full = !e.dataFits(size) || !q.data.fits(size, maxPeerReady, maxPeerReadyBytes) ||
			e.readyPackets >= maxReadyPackets || e.readyBytes+size > maxReadyBytes
	}
	if full {
		e.node.status.Counters.QueueFull++
		item.buffer.Release()
		if item.diagnostic != 0 {
			e.finishDiagnostic(int(item.diagnostic)-1, ErrBusy, out)
		}
		return
	}
	if q.packets == nil {
		q.packets = make([]queuedPacket, maxPeerReady+maxPeerTransitControls)
	}
	q.waiting = waiting
	if item.order == 0 {
		item.order = e.nextPacketOrder()
	}
	i := q.count
	for i > 0 {
		before := (q.head + i - 1) % len(q.packets)
		if q.packets[before].order < item.order {
			break
		}
		q.packets[(q.head+i)%len(q.packets)] = q.packets[before]
		i--
	}
	q.packets[(q.head+i)%len(q.packets)] = item
	q.count++
	if q.count == 1 {
		e.scheduleMaintenance(e.node.now)
	}
	e.chargeLocalQueue(q, item, 1)
}

func (e *sessionEngine) popPacket(p *peerState) queuedPacket {
	return e.takePacket(&p.e2e.queue, 0)
}

func (e *sessionEngine) takePacket(q *packetQueue, offset int) queuedPacket {
	item := q.packets[(q.head+offset)%len(q.packets)]
	if offset == 0 {
		q.packets[q.head] = queuedPacket{}
		q.head = (q.head + 1) % len(q.packets)
	} else {
		for i := offset; i < q.count-1; i++ {
			q.packets[(q.head+i)%len(q.packets)] = q.packets[(q.head+i+1)%len(q.packets)]
		}
		q.packets[(q.head+q.count-1)%len(q.packets)] = queuedPacket{}
	}
	q.count--
	e.chargeLocalQueue(q, item, -1)
	if q.count == 0 {
		q.packets, q.head = nil, 0
	}
	return item
}

func (e *sessionEngine) chargeLocalQueue(q *packetQueue, item queuedPacket, count int) {
	size := packetCharge(item)
	bytes := size * count
	q.bytes += bytes
	e.queuedPackets += count
	e.queuedBytes += bytes
	if item.typ != wire.TypeData {
		e.controlQueued = changeQueueUsage(e.controlQueued, size, count)
		e.localControlQueued = changeQueueUsage(e.localControlQueued, size, count)
		return
	}
	q.data = changeQueueUsage(q.data, size, count)
	if q.waiting {
		e.waitingBytes += bytes
	} else {
		e.readyPackets += count
		e.readyBytes += bytes
	}
}

// updateQueueBudget moves charges between session-wait and ready quotas.
// Packet order and arrival times stay unchanged.
// If the new class is full, the newest retained packets are discarded first.
func (e *sessionEngine) updateQueueBudget(p *peerState, waiting bool) {
	q := &p.e2e.queue
	if q.waiting == waiting {
		return
	}
	if q.waiting {
		e.waitingBytes -= q.data.bytes
	} else {
		e.readyPackets -= q.data.packets
		e.readyBytes -= q.data.bytes
	}
	q.waiting = waiting
	if waiting {
		e.waitingBytes += q.data.bytes
	} else {
		e.readyPackets += q.data.packets
		e.readyBytes += q.data.bytes
	}
	for i := q.count - 1; i >= 0 && q.data.packets != 0; i-- {
		full := waiting && (q.data.packets > maxPeerWaiting || q.data.bytes > maxPeerWaitBytes || e.waitingBytes > maxWaitingBytes)
		full = full || !waiting && (q.data.packets > maxPeerReady || q.data.bytes > maxPeerReadyBytes || e.readyPackets > maxReadyPackets || e.readyBytes > maxReadyBytes)
		if !full {
			break
		}
		if q.packets[(q.head+i)%len(q.packets)].typ == wire.TypeData {
			e.takePacket(q, i).buffer.Release()
			e.node.status.Counters.QueueFull++
		}
	}
}

func (e *sessionEngine) dataQueueLimit() int {
	capacity := e.node.env.Pool.Capacity()
	// Leave slots for ingress, asynchronous writes and new service frames.
	working := e.node.env.AdapterReserve
	if working == 0 {
		working = min(capacity/2, PacketCapacity+MaxSendOperations+8)
	}
	return max(0, min(maxQueuedPackets, capacity-working-controlQueueLimit(capacity)))
}

func (e *sessionEngine) dataFits(size int) bool {
	return e.queuedPackets-e.controlQueued.packets < e.dataQueueLimit() && e.queuedBytes-e.controlQueued.bytes+size <= maxQueuedBytes
}

func controlQueueLimit(capacity int) int {
	return min(maxTransitControls, max(1, capacity/8))
}

func (e *sessionEngine) controlFits(size int) bool {
	return e.controlQueued.fits(size, controlQueueLimit(e.node.env.Pool.Capacity()), maxTransitControlBytes)
}

// DATA awaiting a route or keys enters the egress scheduler together. A
// service frame stalled on its own budget cannot hold up this transfer.
func (e *sessionEngine) promoteQueuedData(p *peerState) {
	q := &p.e2e.queue
	if q.data.packets == 0 || q.waiting {
		return
	}
	hop := e.routeLink(p)
	if hop == nil {
		return
	}
	for i := 0; i < q.count && q.data.packets != 0; {
		if q.packets[(q.head+i)%len(q.packets)].typ == wire.TypeData {
			e.enqueueLocalData(p, hop, e.takePacket(q, i))
		} else {
			i++
		}
	}
}

func (e *sessionEngine) dropQueue(p *peerState) (data int) {
	if p.e2e == nil {
		return 0
	}
	data = p.e2e.readyData.packets
	if data != 0 {
		e.dropData(true, false, p.identity.NodeID)
	}
	for p.e2e.queue.count > 0 {
		item := e.popPacket(p)
		if item.typ == wire.TypeData {
			data++
		}
		item.buffer.Release()
		e.markDiagnosticError(item.diagnostic, ErrPolicy)
	}
	return data
}

func (e *sessionEngine) expireQueue(p *peerState) {
	q := &p.e2e.queue
	for q.count > 0 && e.node.now >= After(q.packets[q.head].at, packetLifetime) {
		item := e.popPacket(p)
		item.buffer.Release()
		e.markDiagnosticError(item.diagnostic, ErrTimeout)
		e.node.status.Counters.QueueExpired++
	}
}
