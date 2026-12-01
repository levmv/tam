package node

import (
	"bytes"
	"encoding/binary"
	"testing"

	"tam/internal/buffer"
	"tam/internal/wire"
)

func TestE2EUnknownIndexPreservesKeysAndRateLimitsRecovery(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	g := p.e2e.current
	var out []Action
	frame := remoteE2EFrame(t, remote, g.index+1, wire.TypeControl, []byte{0, 0, 0, 0})
	injectE2E(t, n, link, l, frame, &out)
	releaseActions(out)
	out = nil
	if p.e2e.current != g || p.e2e.pending != nil {
		t.Fatal("recent live session reset by unproven key index")
	}
	n.now = 3 * Second
	l.lastReceive = n.now
	l.current.lastMTU = n.now
	injectE2E(t, n, link, l, frame, &out)
	releaseActions(out)
	out = nil
	a := p.e2e.pending
	if a == nil || p.e2e.current != g || p.epoch != 1 {
		t.Fatal("unknown key did not schedule bounded recovery")
	}
	for range 10 {
		injectE2E(t, n, link, l, frame, &out)
		releaseActions(out)
		out = nil
	}
	if p.e2e.pending != a {
		t.Fatal("unknown key replaced an existing attempt")
	}
}

func TestE2EReplayWindowAndTampering(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	g := p.e2e.current
	// KEEPALIVE and CONFIRM consume the same replay window as DATA.
	old := remoteE2EFrame(t, remote, g.index, wire.TypeControl, []byte{0, 0, 0, 0})
	inside := remoteE2EFrame(t, remote, g.index, wire.TypeControl, []byte{0, 0, 0, 0})
	var latest []byte
	for range 16383 {
		latest = remoteE2EFrame(t, remote, g.index, wire.TypeControl, []byte{0, 0, 0, 0})
	}
	forged := bytes.Clone(latest)
	binary.LittleEndian.PutUint64(forged[12:20], 1<<62)
	var out []Action
	injectE2E(t, n, link, l, forged, &out)
	releaseActions(out)
	out = nil
	high, _ := g.keys.Receive.Highest()
	if high > 10 {
		t.Fatal("unauthenticated counter advanced the replay window")
	}
	injectE2E(t, n, link, l, latest, &out)
	releaseActions(out)
	out = nil
	injectE2E(t, n, link, l, inside, &out)
	releaseActions(out)
	out = nil
	before := n.Status().Counters.Replay
	injectE2E(t, n, link, l, inside, &out)
	releaseActions(out)
	out = nil
	injectE2E(t, n, link, l, old, &out)
	defer releaseActions(out)
	if n.Status().Counters.Replay != before+2 {
		t.Fatal("duplicate or stale E2E frame accepted", n.Status().Counters)
	}
}

func TestPacketQueuePreservesAgeAcrossKeyAvailability(t *testing.T) {
	n, link, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, link, l)
	p := l.peer
	for range 17 {
		b, _ := n.env.Pool.Acquire()
		b = b.Window(0, 1280)
		n.sessions.queuePacket(p, queuedPacket{buffer: b, at: 0, typ: wire.TypeData}, nil)
	}
	if p.e2e.queue.count != 16 || n.sessions.waitingBytes != 16*(1280+68) || n.Status().Counters.QueueFull != 1 {
		t.Fatal("waiting budget wrong", n.Status())
	}
	n.now = Second
	g := n.sessions.newE2EGeneration(p, 12345, 54321, nil, true)
	p.e2e.current = g
	n.sessions.updateQueueBudget(p, false)
	if n.sessions.waitingBytes != 0 || n.sessions.readyPackets != 16 {
		t.Fatal("promotion double-charged queue")
	}
	p.e2e.current = nil
	n.sessions.updateQueueBudget(p, true)
	n.now = 3 * Second
	n.sessions.expireE2E()
	if p.e2e.queue.count != 0 || n.sessions.queuedPackets != 0 || n.sessions.waitingBytes != 0 || n.Status().Counters.QueueExpired != 16 {
		t.Fatal("handshake extended packet age", n.Status())
	}
}

func TestE2ERekeyBoundsPreviousGenerations(t *testing.T) {
	n, link, firstRemote, l, _ := unitE2E(t)
	firstIndex := n.E2E(2).Index
	n.now = l.peer.e2e.current.rekeyAt
	l.current.born, l.current.lastMTU, l.lastReceive = n.now-Second, n.now, n.now
	body := unitOutboundIP(t, n)
	b, _ := n.env.Pool.Acquire()
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	var out []Action
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	releaseActions(out)
	out = nil
	secondRemote := confirmUnitE2E(t, n, link, l, 96)
	secondIndex := n.E2E(2).Index
	if secondIndex == firstIndex || n.E2E(2).PreviousIndex != firstIndex {
		t.Fatal("rekey did not retain exactly one previous generation")
	}
	oldKeepalive := remoteE2EFrame(t, firstRemote, firstIndex, wire.TypeControl, []byte{0, 0, 0, 0})
	before := n.Status().Counters.NoSession
	injectE2E(t, n, link, l, oldKeepalive, &out)
	releaseActions(out)
	out = nil
	if n.Status().Counters.NoSession != before {
		t.Fatal("previous keys were discarded before their grace period")
	}
	n.now = 130 * Second
	l.current.lastMTU, l.lastReceive = n.now, n.now
	unknown := remoteE2EFrame(t, secondRemote, secondIndex+1, wire.TypeControl, []byte{0, 0, 0, 0})
	injectE2E(t, n, link, l, unknown, &out)
	releaseActions(out)
	out = nil
	_ = confirmUnitE2E(t, n, link, l, 97)
	if n.E2E(2).PreviousIndex != secondIndex || len(n.sessions.e2eIndices) != 2 {
		t.Fatal("next rekey kept the wrong previous generation")
	}
	before = n.Status().Counters.NoSession
	injectE2E(t, n, link, l, oldKeepalive, &out)
	releaseActions(out)
	out = nil
	if n.Status().Counters.NoSession != before+1 {
		t.Fatal("third generation retained the oldest receive keys")
	}
	// The second generation expires 30 seconds after the third activation.
	n.now = 160 * Second
	l.current.lastMTU, l.lastReceive = n.now, n.now
	oldKeepalive = remoteE2EFrame(t, secondRemote, secondIndex, wire.TypeControl, []byte{0, 0, 0, 0})
	before = n.Status().Counters.NoSession
	injectE2E(t, n, link, l, oldKeepalive, &out)
	defer releaseActions(out)
	if n.E2E(2).PreviousIndex != 0 || n.Status().Counters.NoSession != before+1 {
		t.Fatal("previous keys survived their grace period")
	}
}

func TestE2EHardKeyAgesDuringUnansweredRekey(t *testing.T) {
	n, link, remote, l, _ := unitE2E(t)
	n.now = 179 * Second
	l.current.born, l.current.lastMTU, l.lastReceive = n.now-Second, n.now, n.now
	body := unitOutboundIP(t, n)
	b, _ := n.env.Pool.Acquire()
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	var out []Action
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	releaseActions(out)
	out = nil
	if n.Status().Counters.DataSent != 1 || !n.E2E(2).Pending {
		t.Fatal("working keys stopped sending during rekey")
	}
	// Seal before the sender's age limit, then delay delivery until receive expiry.
	incoming := bytes.Clone(body)
	source, dest := [4]byte(incoming[12:16]), [4]byte(incoming[16:20])
	copy(incoming[12:16], dest[:])
	copy(incoming[16:20], source[:])
	delayed := remoteE2EFrame(t, remote, n.E2E(2).Index, wire.TypeData, incoming)
	n.now = 180 * Second
	l.current.lastMTU, l.lastReceive = n.now, n.now
	b, _ = n.env.Pool.Acquire()
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	releaseActions(out)
	out = nil
	if n.E2E(2).CanSend || n.Status().Counters.DataSent != 1 || n.E2E(2).QueuedPackets != 1 {
		t.Fatal("DATA used keys past their send lifetime")
	}
	n.now = 210*Second - 1
	l.current.lastMTU, l.lastReceive = n.now, n.now
	injectE2E(t, n, link, l, delayed, &out)
	accepted := false
	for _, a := range out {
		if a.Kind == WriteTun {
			accepted = true
		}
	}
	releaseActions(out)
	out = nil
	if !accepted {
		t.Fatal("valid delayed DATA was rejected before receive expiry")
	}
	n.now = 210 * Second
	l.current.lastMTU, l.lastReceive = n.now, n.now
	before := n.Status().Counters.NoSession
	injectE2E(t, n, link, l, delayed, &out)
	defer releaseActions(out)
	if n.E2E(2).Confirmed || n.Status().Counters.NoSession != before+1 {
		t.Fatal("receive keys survived 210 seconds")
	}
	for _, a := range out {
		if a.Kind == WriteTun {
			t.Fatal("expired keys delivered DATA")
		}
	}
}

func TestE2EKeepaliveResourceFailureHasFutureDeadline(t *testing.T) {
	n, _, _, l, p := unitE2E(t)
	n.now = 11 * Second
	p.e2e.keepalive = true
	l.current.lastMTU = n.now
	l.lastReceive = n.now
	var held []Action
	for {
		b, ok := n.env.Pool.Acquire()
		if !ok {
			break
		}
		held = append(held, Action{Packet: Packet{Buffer: b}})
	}
	var out []Action
	n.Handle(n.now, Event{Kind: Tick}, &out)
	releaseActions(out)
	defer releaseActions(held)
	if n.NextDeadline() <= n.now {
		t.Fatal("exhausted pool left a due keepalive timer", n.NextDeadline(), n.now)
	}
}

func FuzzAuthenticatedFrameInput(f *testing.F) {
	_, _, remote, _, p := unitE2E(f)
	f.Add(remoteE2EFrame(f, remote, p.e2e.current.index, wire.TypeControl, []byte{0, 0, 0, 0}))
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, frame []byte) {
		if len(frame) > wire.MaxFrame {
			return
		}
		n, link, _, l, _ := unitE2E(t)
		counter, err := link.Send.NextCounter()
		if err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, wire.LinkHeaderSize, wire.LinkHeaderSize+len(frame)+wire.TagSize)
		_ = wire.EncodeLinkDataHeader(raw, l.current.index, counter)
		raw, err = link.Send.Seal(raw, counter, raw, frame)
		if err != nil {
			t.Fatal(err)
		}
		var out []Action
		injectLink(n, 0, unitAddress(0), unitAddress(1), raw, &out)
		releaseActions(out)
		n.Close()
		if n.env.Pool.InUse() != 0 {
			t.Fatal("frame leaked packet lease", n.env.Pool.InUse())
		}
	})
}

func TestPacketQueueAggregateBudgets(t *testing.T) {
	for _, tc := range []struct {
		name       string
		ready      bool
		size, want int
	}{
		{"waiting-packets", false, 64, 63 * 16}, {"waiting-bytes", false, 1280, (1 << 20) / (1280 + 68)},
		{"ready-packets", true, 64, 256}, {"ready-bytes", true, 1280, (256 << 10) / (1280 + 68)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := nodePolicy(t, 64, 0)
			var err error
			env.Pool, err = buffer.NewPool(buffer.MaxBuffers, wire.MaxLinkMessage)
			if err != nil {
				t.Fatal(err)
			}
			n, out := bootNode(t, env)
			releaseActions(out)
			for _, p := range n.sessions.peers {
				if p == nil {
					continue
				}
				s := n.sessions.ensureE2E(p)
				if tc.ready {
					s.current = &e2eGeneration{born: 0}
				}
				for range 65 {
					b, ok := n.env.Pool.Acquire()
					if !ok {
						t.Fatal("unbounded queue")
					}
					b = b.Window(0, tc.size)
					n.sessions.queuePacket(p, queuedPacket{buffer: b, at: 0, typ: wire.TypeData}, nil)
				}
			}
			if n.sessions.queuedPackets != tc.want || n.sessions.queuedBytes != tc.want*(tc.size+68) {
				t.Fatal("aggregate budget wrong", n.sessions.queuedPackets, n.sessions.queuedBytes, tc.want)
			}
			n.Close()
			if n.env.Pool.InUse() != 0 || n.sessions.queuedPackets != 0 || n.sessions.readyBytes != 0 || n.sessions.waitingBytes != 0 {
				t.Fatal("queue charges or leases survived close")
			}
		})
	}
}

func TestE2EWatchdogUsesFirstUsefulSend(t *testing.T) {
	n, _, _, l, p := unitE2E(t)
	g := p.e2e.current
	n.sessions.sentE2EFrame(p, true)
	n.now = 10 * Second
	n.sessions.sentE2EFrame(p, true)
	if p.e2e.watchDeadline != 15*Second {
		t.Fatal("later DATA postponed watchdog")
	}
	l.lastReceive = 15 * Second
	l.current.lastMTU = 15 * Second
	var out []Action
	n.Handle(15*Second, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	if p.e2e.pending == nil || p.e2e.current != g {
		t.Fatal("silence did not start recovery while retaining current keys")
	}
}

func TestE2ENewTrafficResetsBackoff(t *testing.T) {
	n, link, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, link, l)
	s := n.sessions.ensureE2E(l.peer)
	s.retryAt, s.failures, s.slowStep = 100*Second, 10, 6
	body := unitOutboundIP(t, n)
	b, _ := n.env.Pool.Acquire()
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	var out []Action
	n.Handle(0, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	defer releaseActions(out)
	if s.pending == nil || s.failures != 0 || s.slowStep != 0 || s.wantedUntil != 30*Second {
		t.Fatal("new DATA retained E2E background delay")
	}
}

func TestE2EExpiredPacketDoesNotEraseRecentDemand(t *testing.T) {
	n, link, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, link, l)
	body := unitOutboundIP(t, n)
	b, _ := n.env.Pool.Acquire()
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	var out []Action
	n.Handle(0, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	s := l.peer.e2e
	first := s.pending
	var op OpID
	for _, a := range out {
		if record, ok := n.sessions.e2eSends[a.Op]; ok && record.purpose == e2eSendInit {
			op = a.Op
		}
	}
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: op}, &out)
	releaseActions(out)
	out = nil
	l.lastReceive, l.current.lastMTU = 10*Second, 10*Second
	n.Handle(10*Second, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	if s.queue.count != 0 || s.pending == nil || s.pending == first || s.retryAt != 10*Second {
		t.Fatal("packet expiry discarded recent establishment demand")
	}
	n.now = 31 * Second
	n.sessions.e2eFailure(l.peer)
	if n.sessions.e2eNeeded(l.peer) {
		t.Fatal("expired demand kept creating idle sessions")
	}
	n.sessions.ensureE2E(l.peer).recoveryNeeded = true
	s.lastProgress, s.slowStep = 0, 0
	n.now = 300 * Second
	n.sessions.e2eFailure(l.peer)
	if s.retryAt != 360*Second {
		t.Fatal("background delay did not slow after five minutes", s.retryAt)
	}
}

func TestExpiredGenerationsDoNotRetainKeysThroughLateWrites(t *testing.T) {
	n, _, _, l, p := unitE2E(t)
	end, link := p.e2e.current, l.current
	// Holding an identity record models an adapter write whose completion is late.
	endRecord := e2eSend{peer: p, generation: end}
	linkRecord := linkSend{link: l, generation: link}
	p.e2e.lastUseful, p.e2e.useful = 209*Second, true
	n.now = 210 * Second
	n.sessions.expire()
	n.sessions.expireE2E()
	if endRecord.generation.keys != nil || linkRecord.generation.keys != nil {
		t.Fatal("expired traffic keys retained by completion bookkeeping")
	}
}

func TestE2EUnknownIndexRecoversWithReceiveOnlyKeys(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	n.now = 180 * Second
	p.e2e.lastUseful, p.e2e.useful, p.e2e.current.lastReceive = n.now-Second, true, n.now
	// The transport has already rekeyed; only the E2E sending keys expired.
	l.current.born, l.current.lastMTU, l.lastReceive = n.now-Second, n.now, n.now
	current := p.e2e.current
	frame := remoteE2EFrame(t, remote, current.index+1, wire.TypeControl, []byte{0, 0, 0, 0})
	var out []Action
	injectE2E(t, n, link, l, frame, &out)
	defer releaseActions(out)
	if p.e2e.pending == nil || p.e2e.current != current {
		t.Fatal("receive-only keys suppressed recovery or were discarded")
	}
}
