package node

import (
	"math"

	"tam/internal/wire"
)

const (
	streamWindow       = 32 << 10
	streamWindowMax    = 128 << 10
	streamReserve      = 16 << 10
	streamNodeReserve  = 256 << 10
	streamAckBatch     = 8 << 10
	streamAckDelay     = Second / 200
	streamWriteTimeout = 10 * Second
	streamQueueDelay   = Second / 40
	streamWindowIdle   = Second
	streamServiceOps   = 8
)

// streamFlow belongs to one connection. Noise rekey preserves byte positions.
// Only the engine can change these fields. The adapter returns one completion
// for each record admitted to its writer.
// LINK_ACK replenishes credit when the peer reads the frames. This caps data
// in flight even when the local writes succeed into TCP or proxy buffers.
type streamFlow struct {
	sent, acked       uint64
	received, sentAck uint64
	ackAt             Time // Meaningful while received exceeds sentAck.
	early, hard       Time // Meaningful only while sent exceeds acked.
	stalled           bool
	probeReplies      uint8 // Valid probes during recovery, capped at three.
	windowBytes       uint64
	windowLimited     bool
	minRTT            Time
	tuneAt, lastAck   Time
	write             OpID
	writeAt           Time
	reply             streamProbeReply
}

type streamProbeReply struct {
	probe        wire.Probe
	generation   *linkGeneration
	expires      Time
	confirmation bool
}

// Stream accounting covers these inner frame classes. Raw Noise records,
// probes and LINK_ACK share the writer without waiting for credit.
func countedStreamType(typ wire.Type) bool {
	switch typ {
	case wire.TypeData, wire.TypeControl, wire.TypeE2EInit, wire.TypeE2EResp, wire.TypeE2EConfirm,
		wire.TypeLSA, wire.TypeLSASync, wire.TypeRoster:
		return true
	default:
		return false
	}
}

func (f *streamFlow) window() uint64 { return max(f.windowBytes, streamWindow) }

func (f *streamFlow) reserveUsed() uint64 {
	return max(f.sent-f.acked, f.window()) - f.window()
}

func streamWriterReady(l *linkState) bool {
	return l.stream == nil || !l.stream.Closed() && l.stream.flow.write.Seq == 0
}

func (e *sessionEngine) streamAllows(l *linkState, typ wire.Type, size int) bool {
	if typ == wire.TypeControl && l.dataTurn && e.data != nil {
		if q := e.data.byLink[l]; q != nil && (q.byPeer[0] != nil || e.transitDataReady() <= e.node.now) {
			return false
		}
	}
	if l.stream == nil {
		return true
	}
	if !streamWriterReady(l) {
		return false
	}
	if !countedStreamType(typ) {
		return true
	}
	// Bulk writes cannot occupy every completion slot. ACKs and probes
	// on other connections may need to run before those writes finish.
	if e.node.ops.counts[SendOperation] >= MaxSendOperations-streamServiceOps {
		return false
	}
	f := &l.stream.flow
	ordinary := typ == wire.TypeData || typ == wire.TypeControl
	if f.stalled && ordinary || f.reply.generation != nil || f.received != f.sentAck && e.node.now >= f.ackAt {
		return false
	}
	pending := f.sent - f.acked
	bytes := uint64(size)
	if bytes > math.MaxUint64-f.sent {
		e.markDown(l)
		return false
	}
	if pending == 0 && e.node.now >= After(f.lastAck, streamWindowIdle) {
		f.windowBytes, f.windowLimited = 0, false
	}
	window := f.window()
	if ordinary {
		if pending+bytes > window {
			f.windowLimited = true
			return false
		}
		return true
	}
	if pending+bytes > window+streamReserve {
		return false
	}
	extra := max(pending+bytes, window) - window - f.reserveUsed()
	return extra == 0 || e.streamReserve+extra <= streamNodeReserve
}

func (f *streamFlow) beginProgress(at, rtt Time) {
	f.early = After(at, max(Second*6/10, 4*rtt))
	f.hard = After(at, max(3*Second, 8*rtt))
}

func (e *sessionEngine) registerStreamWrite(l *linkState, op OpID, typ wire.Type, size int) {
	s := l.stream
	f := &s.flow
	if countedStreamType(typ) {
		before := f.sent - f.acked
		if before == 0 {
			f.beginProgress(e.node.now, l.current.rtt)
			e.scheduleMaintenance(f.early)
		}
		reserved := f.reserveUsed()
		f.sent += uint64(size)
		e.node.status.Counters.StreamBytesSent += uint64(size)
		e.streamReserve += f.reserveUsed() - reserved
	}
	f.write, f.writeAt = op, e.node.now
	if e.streamSends == nil {
		e.streamSends = make(map[OpID]*Stream)
	}
	e.streamSends[op] = s
	e.scheduleMaintenance(After(f.writeAt, streamWriteTimeout))
}

func (e *sessionEngine) completeStreamWrite(ev *Event) {
	s := e.streamSends[ev.Op]
	if s == nil {
		return
	}
	delete(e.streamSends, ev.Op)
	f := &s.flow
	f.write = OpID{}
	if ev.Err == nil && (ev.At < f.writeAt || ev.At > e.node.now) {
		ev.Err = ErrOperation
	}
	l := s.link
	if l == nil || l.stream != s || s.Closed() {
		return
	}
	if ev.Err != nil {
		s.Close()
		e.failure(l)
	}
}

func (e *sessionEngine) releaseStream(l *linkState) {
	s := l.stream
	f := &s.flow
	e.streamReserve -= f.reserveUsed()
	// Leave any reported operation available for its eventual completion.
	// Its Stream handle keeps that completion separate from a replacement.
	s.Close()
	s.link = nil
	l.stream = nil
	l.tcpUntil = 0
}

func (e *sessionEngine) rejectStreamRecord(s *Stream) {
	s.Close()
	if l := s.link; l != nil {
		e.failure(l)
		e.scheduleMaintenance(e.node.now)
	}
}

func (e *sessionEngine) receiveStreamCount(l *linkState, size int) bool {
	f := &l.stream.flow
	if uint64(size) > math.MaxUint64-f.received {
		e.markDown(l)
		return false
	}
	now := e.node.now
	if f.received == f.sentAck {
		delay := e.node.env.StreamAckDelay
		if delay <= 0 {
			delay = streamAckDelay
		}
		f.ackAt = After(now, delay)
	}
	f.received += uint64(size)
	e.node.status.Counters.StreamBytesReceived += uint64(size)
	if f.received-f.sentAck >= streamAckBatch {
		f.ackAt = now
	}
	if f.write.Seq == 0 {
		e.scheduleMaintenance(f.ackAt)
	}
	return true
}

func (e *sessionEngine) receiveStreamAck(l *linkState, h wire.Header, body []byte, arrival Time) bool {
	if l.stream == nil || h.Src != l.peer.identity.NodeID || h.Dst != e.self || h.TTL != 1 {
		e.node.status.Counters.InvalidPacket++
		return false
	}
	ack, err := wire.DecodeLinkAck(body)
	f := &l.stream.flow
	if err != nil || ack > f.sent {
		e.node.status.Counters.InvalidPacket++
		return false
	}
	if ack <= f.acked {
		return true
	}
	reserved := f.reserveUsed()
	e.node.status.Counters.StreamBytesAcked += ack - f.acked
	f.acked, f.lastAck = ack, arrival
	rtt := Time(0)
	if l.current != nil {
		rtt = l.current.rtt
	}
	cap := e.node.env.StreamWindowCap
	if cap == 0 {
		cap = streamWindowMax
	}
	if cap > streamWindow {
		f.tuneWindow(e.node.now, rtt, cap)
	}
	e.streamReserve = e.streamReserve - reserved + f.reserveUsed()
	if f.sent != ack {
		f.beginProgress(arrival, rtt)
	}
	f.maybeRecover(e.node.now)
	if roster := e.node.roster; roster != nil && roster.streamBlocked {
		roster.work = true
	}
	e.scheduleMaintenance(e.node.now)
	return true
}

// Grow only after ordinary traffic actually ran out of credit. Probe RTT
// checks for queue growth. ACK bursts cannot accelerate tuning because the
// decision uses a timer and no delivery-rate estimate from ACK spacing.
func (f *streamFlow) tuneWindow(now, rtt Time, cap uint64) {
	if rtt <= 0 {
		return
	}
	if f.minRTT == 0 || rtt < f.minRTT {
		f.minRTT = rtt
	}
	if now < f.tuneAt {
		return
	}
	window := f.window()
	switch {
	case rtt > After(f.minRTT, streamQueueDelay):
		f.windowBytes = max(streamWindow, window/2)
	case f.windowLimited && !f.stalled:
		f.windowBytes = min(cap, window+max(4<<10, window/8))
	default:
		return
	}
	f.windowLimited = false
	f.tuneAt = After(now, max(f.minRTT, Second/20))
}

func (f *streamFlow) maybeRecover(now Time) {
	if f.stalled && f.probeReplies >= 3 && (f.sent == f.acked || now < f.early) {
		f.stalled, f.probeReplies = false, 0
	}
}

func (e *sessionEngine) driveStreamControl(l *linkState, out *[]Action) {
	s := l.stream
	if s == nil || !streamWriterReady(l) {
		return
	}
	f := &s.flow
	now := e.node.now
	g := l.current
	if g != nil && f.received != f.sentAck && now >= f.ackAt {
		if e.framePacket(l, g, g.endpoint, g.local, wire.TypeLinkAck, false, wire.LinkAckSize, func(dst []byte) bool {
			_, err := wire.EncodeLinkAck(dst, f.received)
			return err == nil
		}, nil, out) {
			f.sentAck = f.received
			return
		}
		f.ackAt = After(now, localRetry)
	}
	if r := f.reply; r.generation != nil {
		if r.generation != g || now >= r.expires {
			f.reply = streamProbeReply{}
			return
		}
		padding := 16
		if r.probe.Flags == wire.ProbeFlagMTU {
			padding = wire.MTUProbePadding
		}
		if e.probePacket(l, g, g.endpoint, g.local, r.probe, true, padding, nil, out) {
			f.reply = streamProbeReply{}
		} else {
			e.wake = min(e.wake, After(now, localRetry))
		}
	}
}

func (e *sessionEngine) expireStream(l *linkState) {
	if l.stream == nil {
		return
	}
	f := &l.stream.flow
	now := e.node.now
	if f.write.Seq != 0 && now >= After(f.writeAt, streamWriteTimeout) || f.sent != f.acked && now >= f.hard {
		e.node.status.Counters.Timeout++
		l.endCandidateAttempt(ProbeTimeout, now)
		l.noteReachability(ProbeTimeout, now)
		e.markDown(l)
	} else if !f.stalled && f.sent != f.acked && now >= f.early {
		f.stalled = true
		l.noteReachability(ProbeTimeout, now)
		if l.current != nil {
			l.current.nextProbe, l.current.probeUrgent = now, true
		}
	}
}

func (f *streamFlow) deadline(canAck bool) Time {
	next := Never
	if f.sent != f.acked {
		next = f.hard
		if !f.stalled {
			next = min(next, f.early)
		}
	}
	if f.write.Seq != 0 {
		return min(next, After(f.writeAt, streamWriteTimeout))
	}
	if canAck && f.received != f.sentAck {
		next = min(next, f.ackAt)
	}
	return next
}
