package node

import (
	"testing"

	"tam/internal/wire"
)

func TestRouteReplyChecksCurrentGrantAndSharesDiagnosticQuota(t *testing.T) {
	env, _ := nodePolicy(t, 4, 0)
	n := bootRosterNode(t, env)
	e, target := n.sessions, uint8(3)
	p := e.peers[2]
	s := e.ensureE2E(p)
	g := &e2eGeneration{born: n.now}
	s.current = g
	e.lsa.grants[2].remove(target)
	receive := func(op wire.ControlOp, target uint8, tag byte) bool {
		t.Helper()
		b, ok := env.Pool.Acquire()
		if !ok {
			t.Fatal("buffer pool exhausted")
		}
		const offset = wire.LinkHeaderSize + wire.FrameHeaderSize + wire.ProtectedHeaderSize
		size := wire.RouteRequestSize
		c := wire.Control{Op: op, RequestID: [16]byte{tag}, Route: wire.RouteReport{Target: target}}
		if op == wire.ControlEchoRequest {
			size = wire.EchoShortSize
			c.Padding = make([]byte, size-20)
		}
		b = b.Window(0, offset+size+2*wire.TagSize)
		plain := b.Bytes()[offset : offset+size]
		if _, err := wire.EncodeControl(plain, c); err != nil {
			t.Fatal(err)
		}
		var out []Action
		owned := e.receiveControl(p, g, Packet{Buffer: b}, plain, n.now, &out)
		if !owned {
			b.Release()
		}
		if len(out) != 0 {
			t.Fatal("an unavailable link emitted a reply")
		}
		return owned
	}
	before := p.diagnosticIncoming.credit
	if receive(wire.ControlRouteRequest, target, 1) || receive(wire.ControlRouteRequest, 50, 2) || p.diagnosticIncoming.credit != before {
		t.Fatal("hidden or absent target entered the diagnostic queue")
	}
	e.lsa.grants[2].add(target)
	if !receive(wire.ControlRouteRequest, target, 3) || s.queue.count != 1 {
		t.Fatal("allowed request for an unreachable peer did not queue a report")
	}
	e.lsa.grants[2].remove(target)
	var out []Action
	e.driveE2E(&out)
	if len(out) != 0 || s.queue.count != 0 || env.Pool.InUse() != 0 {
		t.Fatal("queued report survived a revoked grant")
	}
	e.lsa.authors[e.self].Relay = false
	if !receive(wire.ControlRouteRequest, 2, 4) || !receive(wire.ControlEchoRequest, 0, 5) ||
		!receive(wire.ControlRouteRequest, 2, 6) || receive(wire.ControlEchoRequest, 0, 7) {
		t.Fatal("ROUTE back to its source and ECHO did not share the same quota")
	}
}

func TestRouteReplyMatchesPeerOperationAndTarget(t *testing.T) {
	env, _ := nodePolicy(t, 4, 0)
	n := bootRosterNode(t, env)
	e := n.sessions
	p, other := e.peers[2], e.peers[3]
	g := &e2eGeneration{}
	e.ensureE2E(p).current = g
	e.diagnostic[0] = diagnosticRequest{phase: diagnosticSent, peer: p, requestID: [16]byte{12},
		deadline: Second, target: e.lsa.authors[4].Identity}
	reply := wire.Control{Op: wire.ControlRouteReply, RequestID: [16]byte{12}, Route: wire.RouteReport{Target: 4}}
	var out []Action
	e.diagnosticReply(other, g, reply, wire.RouteReplySize, 0, &out)
	reply.Op = wire.ControlEchoReply
	e.diagnosticReply(p, g, reply, wire.EchoShortSize, 0, &out)
	reply.Op, reply.Route.Target = wire.ControlRouteReply, 3
	e.diagnosticReply(p, g, reply, wire.RouteReplySize, 0, &out)
	if len(out) != 0 {
		t.Fatal("wrong reporter, operation or target completed the request")
	}
	reply.Route.Target = 4
	e.diagnosticReply(p, g, reply, wire.RouteReplySize, 0, &out)
	e.diagnosticReply(p, g, reply, wire.RouteReplySize, 0, &out)
	if len(out) != 1 || out[0].Err != nil {
		t.Fatal("valid reply did not complete exactly one request")
	}
	if report, ok := out[0].Target.(wire.RouteReport); !ok || report.Target != 4 {
		t.Fatal("valid route report was lost")
	}
}
