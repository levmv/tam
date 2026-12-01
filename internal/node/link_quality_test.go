package node

import "testing"

func TestUDPProbeQualityReorderAndExpiry(t *testing.T) {
	var q udpQuality
	const interval = Second / 5
	for id := uint64(1); id <= 8; id++ {
		at := Time(id-1) * interval
		q.sent(&probeExchange{id: id, stamp: id + 100, sentAt: at}, Second/50, at)
	}
	now := 2 * Second
	q.update(now)
	if q.count != 8 || q.permille != 1000 || q.deadline != probeSampleMaxAge {
		t.Fatalf("did not count the expired writes: %d samples, %d loss, deadline %v", q.count, q.permille, q.deadline)
	}
	// Replies for newer probes were delivered to the engine first. Their
	// receive timestamps are earlier than the deadline in both orders.
	for _, id := range []uint64{5, 8, 2, 7, 6} {
		at := Time(id-1)*interval + Second/10
		if _, ok := q.reply(id, id+100, 0, at, now); !ok {
			t.Fatalf("probe %d did not match", id)
		}
		if _, ok := q.reply(id, id+100, 0, at, now); ok {
			t.Fatalf("duplicate probe %d contributed another sample", id)
		}
	}
	if _, ok := q.reply(4, 105, 0, 4*interval, now); ok {
		t.Fatal("mismatched stamp counted as a reply")
	}
	if _, ok := q.reply(3, 103, 0, 2*interval+Second/2, now); !ok || q.permille != 375 {
		t.Fatal("late reply did not retain the loss", q.permille)
	}
	q.reply(4, 104, 0, 3*interval+Second/10, now)
	if q.permille != 250 || q.count != 8 {
		t.Fatal("timely queued reply did not correct the loss", q.permille)
	}
	for id := uint64(9); id <= 9+probeLossWindow; id++ {
		now := Time(id) * Second
		q.sent(&probeExchange{id: id, stamp: id + 100, sentAt: now}, Second/50, now)
		q.reply(id, id+100, 0, now+Second/50, now+Second/50)
	}
	if q.count != probeLossWindow || q.permille != 0 || q.deadline != Never {
		t.Fatalf("old losses stayed in the window: %d/%d deadline=%v", q.permille, q.count, q.deadline)
	}
}

func TestUDPProbeQualityExpiresStaleIdleSamples(t *testing.T) {
	// Idle keepalive probes (20-25 s cadence) must never accumulate a stale
	// loss ratio across minutes from isolated dropped probes.
	var idle udpQuality
	const idleStep = 22 * Second
	for id := uint64(1); id <= 12; id++ {
		at := Time(id) * idleStep
		idle.sent(&probeExchange{id: id, stamp: id, sentAt: at}, 20*Second/1000, at)
		if id != 6 {
			idle.reply(id, id, 0, at+20*Second/1000, at+20*Second/1000)
		}
	}
	idle.update(12*idleStep + 2*Second)
	if idle.permille != 0 || idle.count >= probeLossMin {
		t.Fatalf("idle cadence built a stale loss window: permille=%d count=%d", idle.permille, idle.count)
	}

	// An active burst that suffered loss and then went idle clears its penalty
	// automatically once its oldest samples pass probeSampleMaxAge.
	var burst udpQuality
	const activeStep = 300 * Second / 1000
	for id := uint64(1); id <= probeLossWindow; id++ {
		at := Time(id) * activeStep
		burst.sent(&probeExchange{id: id, stamp: id, sentAt: at}, 20*Second/1000, at)
		if id != 10 {
			burst.reply(id, id, 0, at+20*Second/1000, at+20*Second/1000)
		}
	}
	now := Time(probeLossWindow)*activeStep + Second
	burst.update(now)
	if burst.permille == 0 || burst.deadline == Never {
		t.Fatalf("expected active loss and expiry deadline: permille=%d deadline=%v", burst.permille, burst.deadline)
	}
	for burst.deadline != Never {
		now = burst.deadline
		burst.update(now)
	}
	if burst.permille != 0 {
		t.Fatalf("stale active loss did not expire: permille=%d count=%d at %v", burst.permille, burst.count, now)
	}
	if now > Time(probeLossWindow)*activeStep+probeSampleMaxAge {
		t.Fatalf("stale loss took too long to clear: %v", now)
	}
}

func TestUDPCostSelectsUsableFamily(t *testing.T) {
	n := &Node{}
	e := sessionEngine{node: n, policy: &Policy{}, self: 1}
	peer := &peerState{}
	for i := range tcpSlot {
		peer.links[i] = &linkState{current: &linkGeneration{addressOK: true, mtuOK: true, remoteRevision: Revision{Version: 1}}}
	}
	short, long := peer.links[0], peer.links[1]
	short.current.rtt, long.current.rtt = Second/100, Second/50
	if e.bestLink(peer) != short || short.cost() != Second/100 {
		t.Fatal("cleaner link should start with the shorter RTT")
	}
	short.quality = &udpQuality{permille: 100}
	if e.bestLink(peer) != long || short.cost() != 60*Second/1000 {
		t.Fatal("loss penalty did not move the choice to the other UDP family")
	}
	long.current.mtuOK = false
	short.quality.permille = 301
	if e.bestLink(peer) != nil || !e.pathConfirmed(short) {
		t.Fatal("excessive loss should remove DATA eligibility and keep the probe path")
	}
}

func TestUDPProbeShortBurstProfile(t *testing.T) {
	var q udpQuality
	const interval = Second / 5
	for id := range uint64(24) {
		at := Time(id) * interval
		q.sent(&probeExchange{id: id + 1, sentAt: at}, Second/50, at)
		if id < 21 {
			q.reply(id+1, 0, 0, at+Second/50, at+Second/50)
		}
	}
	q.update(5*Second + Second/2)
	t.Logf("three consecutive lost probes: %d‰ (%d samples, excluded=%v)", q.permille, q.count, q.permille > maxLossPermille)
	if want := uint16(3000 / probeLossWindow); q.permille != want {
		t.Fatalf("expected %d‰ for the burst", want)
	}
}

func TestUDPRTTStepProfile(t *testing.T) {
	var g linkGeneration
	const interval = Second / 5
	g.updateRTT(0, Second/10)
	at := interval
	for g.rtt < 370*Second/1000 {
		g.updateRTT(at, at+400*Second/1000)
		at += interval
		if at > 10*Second {
			t.Fatal("RTT estimate did not follow the new path")
		}
	}
	t.Logf("100 to 400 ms step, 90%% of change after %d samples", at/interval-1)
	before := g.rtt
	g.updateRTT(interval, interval+Second/20)
	if g.rtt != before {
		t.Fatal("an earlier write changed the RTT estimate")
	}
}
