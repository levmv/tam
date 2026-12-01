package node

import (
	"testing"

	"tam/internal/wire"
)

func TestDataAfterIdleStartsActiveProbing(t *testing.T) {
	n, link, _, l, _ := unitE2E(t)
	l.lastReceive, l.current.lastMTU = 10*Second, 10*Second
	var out []Action
	n.Handle(10*Second, Event{Kind: Tick}, &out)
	releaseActions(out)
	out = nil
	if n.NextDeadline() <= n.now {
		t.Fatal("idle setup left immediate work")
	}

	body := unitOutboundIP(t, n)
	b, ok := n.env.Pool.Acquire()
	if !ok {
		t.Fatal("missing packet buffer")
	}
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	defer releaseActions(out)
	probes := probesFromActions(t, link, out)
	if n.Status().Counters.DataSent != 1 || len(probes) != 1 {
		t.Fatal("first DATA after idle did not start an active probe")
	}
}

func TestDataReceiveSendsDueKeepaliveWithoutWaitingForTick(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	l.lastReceive, l.current.lastMTU = 10*Second, 10*Second
	var out []Action
	// Activate the link without sending an E2E frame: its last send is still
	// at zero, so useful input now makes KEEPALIVE immediately eligible.
	n.Handle(10*Second, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	if n.NextDeadline() <= n.now {
		t.Fatal("link setup left immediate work")
	}
	body := unitOutboundIP(t, n)
	source := [4]byte(body[12:16])
	copy(body[12:16], body[16:20])
	copy(body[16:20], source[:])
	injectE2E(t, n, link, l, remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeData, body), &out)
	defer releaseActions(out)
	controls := controlsFromActions(t, link, remote, out)
	if n.Status().Counters.DataReceived != 1 || len(controls) != 1 || controls[0].Op != wire.ControlKeepalive {
		t.Fatal("useful DATA did not dispatch the due keepalive", controls)
	}
}

func TestDataStartsDueE2ERekeyOnActiveLink(t *testing.T) {
	n, _, _, l, p := unitE2E(t)
	at := p.e2e.current.rekeyAt
	l.current.born, l.current.rekeyAt, l.lastReceive, l.current.lastMTU = at-Second, After(at, 120*Second), at, at
	var out []Action
	n.Handle(at, Event{Kind: ControlRequest, Control: Control{Kind: ControlConnect, Peer: 2}}, &out)
	releaseActions(out)
	out = nil
	if p.e2e.pending != nil || n.NextDeadline() <= n.now {
		t.Fatal("idle E2E session started a rekey")
	}
	body := unitOutboundIP(t, n)
	b, ok := n.env.Pool.Acquire()
	if !ok {
		t.Fatal("missing packet buffer")
	}
	b = b.Window(0, len(body))
	copy(b.Bytes(), body)
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	defer releaseActions(out)
	if n.Status().Counters.DataSent != 1 || p.e2e.pending == nil {
		t.Fatal("new DATA did not start the due E2E rekey")
	}
}
