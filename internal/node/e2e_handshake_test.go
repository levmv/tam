package node

import (
	"bytes"
	"testing"

	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestE2EResponseValidationIsTransactional(t *testing.T) {
	for _, field := range []string{"epoch", "sender", "receiver", "version"} {
		t.Run(field, func(t *testing.T) {
			n, link, l, p, out := startUnitE2E(t)
			releaseActions(out)
			out = nil
			a := p.e2e.pending
			knownEpoch := uint64(1)
			if field == "epoch" {
				knownEpoch = 2
				p.epoch = knownEpoch
			}
			bad, _ := unitE2EResponse(t, n, a, 1, 78, func(v *wire.RespPayload) {
				switch field {
				case "epoch":
					v.BootEpoch = 1
				case "sender":
					v.SenderIndex++
				case "receiver":
					v.ReceiverIndex++
				case "version":
					v.SelectedVersion++
				}
			})
			injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, bad), &out)
			releaseActions(out)
			out = nil
			if a.generation != nil || p.epoch != knownEpoch {
				t.Fatal("invalid response changed state")
			}
			good, _ := unitE2EResponse(t, n, a, knownEpoch, 79, nil)
			injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, good), &out)
			defer releaseActions(out)
			if a.generation == nil {
				t.Fatal("invalid response consumed the Noise transcript")
			}
		})
	}
}

func TestE2EConfirmationRolesAndRetries(t *testing.T) {
	n, link, l, p, out := startUnitE2E(t)
	var initOp OpID
	for _, a := range out {
		if a.Report {
			initOp = a.Op
		}
	}
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: initOp}, &out)
	releaseActions(out)
	out = nil
	response, remote := unitE2EResponse(t, n, p.e2e.pending, 1, 80, nil)
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, response), &out)
	a := p.e2e.pending
	g := a.generation
	var confirmOp OpID
	for _, action := range out {
		if send, ok := n.sessions.e2eSends[action.Op]; ok && send.purpose == e2eSendConfirmation {
			confirmOp = action.Op
		}
	}
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: confirmOp}, &out)
	releaseActions(out)
	out = nil
	before, _ := g.keys.Send.NextCounter()
	for _, plain := range [][]byte{{0, 0, 0, 0}, {1, 1, 0, 0}, {2, 0, 0, 0}} {
		frame := remoteE2EFrame(t, remote, g.index, wire.TypeE2EConfirm, plain)
		injectE2E(t, n, link, l, frame, &out)
		releaseActions(out)
		out = nil
		if n.E2E(2).Confirmed {
			t.Fatal("wrong role or malformed confirm firstActivatedAt")
		}
	}
	// Keep the physical link alive; only the E2E confirmation is unanswered.
	l.lastReceive = Second * 3 / 10
	n.Handle(Second*3/10, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	after, _ := g.keys.Send.NextCounter()
	if after <= before || p.e2e.pending != a || a.deadline != 10*Second {
		t.Fatal("confirmation retry reused counter, attempt or deadline", before, after, a.deadline)
	}
	frame := remoteE2EFrame(t, remote, g.index, wire.TypeE2EConfirm, []byte{1, 0, 0, 0})
	injectE2E(t, n, link, l, frame, &out)
	if !n.E2E(2).Confirmed {
		t.Fatal("matching confirmation did not activate")
	}
}

func TestE2ECachedResponseAndConfirmation(t *testing.T) {
	n, link, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, link, l)
	frame, h := remoteE2EInit(t, n, 1, 1, 81)
	var out []Action
	injectE2E(t, n, link, l, frame, &out)
	p := l.peer
	a := p.e2e.pending
	if a == nil || a.initiator {
		t.Fatal("no responder attempt")
	}
	var op OpID
	for _, action := range out {
		if record, ok := n.sessions.e2eSends[action.Op]; ok && record.purpose == e2eSendResponse {
			op = action.Op
		}
	}
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: op}, &out)
	releaseActions(out)
	out = nil
	deadline := a.deadline
	saved := a.response
	n.now = Second
	l.lastReceive = n.now
	frame[1] = 1
	injectE2E(t, n, link, l, frame, &out)
	if p.e2e.pending != a || a.response != saved || a.deadline != deadline || !a.inFlight {
		t.Fatal("cached retransmission changed attempt or deadline")
	}
	releaseActions(out)
	out = nil
	m, err := wire.DecodeHandshake(saved[wire.FrameHeaderSize:], true)
	if err != nil {
		t.Fatal(err)
	}
	_, remote, err := h.Read(m.Noise)
	if err != nil {
		t.Fatal(err)
	}
	confirm := remoteE2EFrame(t, remote, a.index, wire.TypeE2EConfirm, []byte{0, 0, 0, 0})
	injectE2E(t, n, link, l, confirm, &out)
	if !n.E2E(2).Confirmed || p.e2e.pending != nil {
		t.Fatal("responder did not activate")
	}
	releaseActions(out)
	out = nil
	// Repeated requests get one reply, while replies never elicit another reply.
	confirm = remoteE2EFrame(t, remote, a.index, wire.TypeE2EConfirm, []byte{0, 0, 0, 0})
	injectE2E(t, n, link, l, confirm, &out)
	found := false
	for _, action := range out {
		if action.Kind == Send && action.Packet.Buffer.Len() == 72 {
			found = true
		}
	}
	if !found {
		t.Fatal("duplicate confirmation did not repeat reply")
	}
	releaseActions(out)
	out = nil
	confirm = remoteE2EFrame(t, remote, a.index, wire.TypeE2EConfirm, []byte{1, 0, 0, 0})
	injectE2E(t, n, link, l, confirm, &out)
	defer releaseActions(out)
	for _, action := range out {
		if action.Kind == Send && action.Packet.Buffer.Len() == 72 {
			t.Fatal("confirmation reply cycle")
		}
	}
}

func TestE2EHigherEpochResetsBothLayersAfterAuthentication(t *testing.T) {
	n, link, _, l, p := unitE2E(t)
	old := p.e2e.current.index
	linkIndex := l.current.index
	raw, _ := remoteE2EInit(t, n, 2, 1, 82)
	forged := bytes.Clone(raw)
	forged[len(forged)-1] ^= 1
	var out []Action
	injectE2E(t, n, link, l, forged, &out)
	releaseActions(out)
	out = nil
	if p.epoch != 1 || p.e2e.current == nil || l.current == nil {
		t.Fatal("forged epoch changed live keys")
	}
	b, _ := n.env.Pool.Acquire()
	b = b.Window(0, 64)
	n.sessions.queuePacket(p, queuedPacket{buffer: b, at: 0, typ: wire.TypeData}, nil)
	injectE2E(t, n, link, l, raw, &out)
	defer releaseActions(out)
	if p.epoch != 2 || p.e2e.current != nil || l.current != nil || n.sessions.e2eIndices[old] != nil || n.sessions.linkIndices[linkIndex] != nil {
		t.Fatal("proved epoch retained lost keys")
	}
	if p.e2e.queue.count != 1 || p.e2e.queue.packets[p.e2e.queue.head].at != 0 {
		t.Fatal("epoch reset lost queue or refreshed age")
	}
}

func TestE2EPendingInitiatorReceivesEarlyData(t *testing.T) {
	n, link, l, p, out := startUnitE2E(t)
	releaseActions(out)
	out = nil
	response, remote := unitE2EResponse(t, n, p.e2e.pending, 1, 91, nil)
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, response), &out)
	releaseActions(out)
	out = nil
	source, _ := n.sessions.pins.Address(2, false, false)
	dest, _ := n.sessions.pins.Address(1, false, false)
	body := testnet.UDPPacket(source, dest, 64)
	injectE2E(t, n, link, l, remoteE2EFrame(t, remote, p.e2e.pending.index, wire.TypeData, body), &out)
	defer releaseActions(out)
	delivered := false
	for _, action := range out {
		if action.Kind == WriteTun {
			delivered = true
			if !bytes.Equal(action.Packet.Buffer.Bytes(), body) {
				t.Fatal("decrypted DATA corrupted")
			}
		}
	}
	if !delivered || p.e2e.current != nil || p.e2e.pending == nil {
		t.Fatal("early DATA firstActivatedAt or failed to receive")
	}
}

func TestE2EFailedRekeyPreservesWorkingGeneration(t *testing.T) {
	n, link, remote, _, p := unitE2E(t)
	current := p.e2e.current
	p.e2e.recoveryNeeded = true
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	var op OpID
	for _, action := range out {
		if record, ok := n.sessions.e2eSends[action.Op]; ok && record.purpose == e2eSendInit {
			op = action.Op
		}
	}
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: op, Err: ErrExpired}, &out)
	releaseActions(out)
	out = nil
	if p.e2e.current != current || !n.sessions.e2eCanSend(p.e2e) {
		t.Fatal("failed rekey removed working keys")
	}

	body := unitOutboundIP(t, n)
	b, _ := n.env.Pool.Acquire()
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	n.Handle(0, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	defer releaseActions(out)
	sent := false
	for _, a := range out {
		if a.Kind != Send {
			continue
		}
		raw := a.Packet.Buffer.Bytes()
		m, err := wire.DecodeLink(raw)
		if err != nil {
			t.Fatal(err)
		}
		if m.Kind != wire.KindData {
			continue
		}
		frame, err := link.Receive.Open(make([]byte, 0, len(m.Payload)), m.Counter, raw[:wire.LinkHeaderSize], m.Payload)
		if err != nil {
			t.Fatal(err)
		}
		f, err := wire.DecodeFrame(frame)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type == wire.TypeData {
			sent = true
			if !bytes.Equal(openUnitE2E(t, remote, frame), body) {
				t.Fatal("DATA after failed rekey did not use the working keys")
			}
		}
	}
	if !sent {
		t.Fatal("failed rekey stopped ordinary DATA")
	}
}

func TestE2EIndexAllocationStopsAfterSixteenCollisions(t *testing.T) {
	n, _, _, _, p := unitE2E(t)
	reader := &fixedIndexReader{Reader: n.env.Rand}
	n.env.Rand = reader
	n.sessions.e2eIndices[123] = p
	p.e2e.recoveryNeeded = true
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	defer releaseActions(out)
	if reader.calls != 16 || n.Status().SessionErr != ErrIndex || p.e2e.pending != nil {
		t.Fatal("collision search did not stop", reader.calls, n.Status())
	}
}

func TestE2EOldResponseAfterIndexReuse(t *testing.T) {
	n, link, l := confirmedUnitLink(t)
	confirmUnitMTU(t, n, link, l)
	p := l.peer
	n.env.Rand = &fixedIndexReader{Reader: n.env.Rand}
	n.sessions.ensureE2E(p).recoveryNeeded = true
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	releaseActions(out)
	out = nil
	first := p.e2e.pending
	old, _ := unitE2EResponse(t, n, first, 1, 92, nil)
	n.sessions.cancelE2E(p, false)
	n.Handle(0, Event{Kind: Tick}, &out)
	releaseActions(out)
	out = nil
	second := p.e2e.pending
	if second == nil || second.index != first.index || second.sequence <= first.sequence {
		t.Fatal("test did not reuse an index in a fresh attempt")
	}
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, old), &out)
	releaseActions(out)
	out = nil
	if second.generation != nil || p.e2e.pending != second {
		t.Fatal("old response changed new attempt")
	}
	good, _ := unitE2EResponse(t, n, second, 1, 93, nil)
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, link, l.current.index, wire.TypeE2EResp, good), &out)
	defer releaseActions(out)
	if second.generation == nil {
		t.Fatal("old response consumed the new transcript")
	}
}
