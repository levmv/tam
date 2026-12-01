package sim

import (
	"bytes"
	"io"
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestStreamLinksExchangeAndReconnect(t *testing.T) {
	for _, p := range []struct {
		endpoint  roster.Endpoint
		transport uint8
	}{
		{roster.Endpoint{Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"),
			Addresses: []netip.AddrPort{sessionAddress(1)}, Envelope: envelope.KeySet{Current: envelope.Secret{4}}}, wire.TransportTCP},
		{roster.Endpoint{Name: "wss", Profile: roster.WSS, WSSSocket: "/run/tam/ws.sock",
			WSSURL: "wss://example.test/sim-stream"}, wire.TransportWSS},
	} {
		t.Run(string(p.endpoint.Profile), func(t *testing.T) {
			s := newSessionWorldN(t, 281, 2, false, func(f *testnet.Network) {
				f.Source.Nodes[0].Endpoints = nil
				f.Source.Nodes[1].Endpoints = []roster.Endpoint{p.endpoint}
			})
			w := s.world
			for i, id := range s.hosts {
				if err := w.SetStreamDelay(id, s.hosts[1-i], p.endpoint.Profile, node.Time(1+i)*node.Second/50); err != nil {
					t.Fatal(err)
				}
			}
			runSession(t, s, node.Second/5)
			ping := func(from int, id uint64) {
				t.Helper()
				h := s.hosts[from]
				if err := w.Control(h, node.Control{Kind: node.ControlPing, ID: id, Peer: uint8(2 - from), Size: wire.EchoFullSize}); err != nil {
					t.Fatal(err)
				}
				runSession(t, s, w.Now()+2*node.Second)
				replies := w.Responses(h)
				if len(replies) != 1 || replies[0].ID != id || replies[0].Err != nil ||
					replies[0].Echo.Transport != p.transport || replies[0].Echo.ReturnTransport != p.transport {
					t.Fatalf("node %d full stream echo: %+v", from+1, replies)
				}
				w.ClearCaptures(h)
			}
			ping(0, 1)
			ping(1, 2)
			if len(w.streams) != 2 {
				t.Fatalf("expected one bidirectional connection, got %d ends", len(w.streams))
			}
			var old *streamPair
			for _, pair := range w.streams {
				old = pair
			}
			if err := w.Crash(s.hosts[1]); err != nil {
				t.Fatal(err)
			}
			if len(w.streams) != 0 || !old.ends[0].handle.Closed() || !old.ends[1].handle.Closed() {
				t.Fatal("crash left one side of the stream open")
			}
			if err := w.Restart(s.hosts[1]); err != nil {
				t.Fatal(err)
			}
			ping(0, 3)
			if len(w.streams) != 2 {
				t.Fatalf("expected a new connection, got %d ends", len(w.streams))
			}
		})
	}
}

func tcpOnly(f *testnet.Network) {
	f.Source.Nodes[0].Endpoints = nil
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{{
		Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"),
		Addresses: []netip.AddrPort{sessionAddress(1)}, Envelope: envelope.KeySet{Current: envelope.Secret{4}},
	}}
}

func udpAndTCP(f *testnet.Network) {
	tcpOnly(f)
	udp := sessionAddress(1)
	tcp := netip.AddrPortFrom(udp.Addr(), udp.Port()+1)
	f.Source.Nodes[0].Endpoints = []roster.Endpoint{{
		Name: "udp4", Profile: roster.UDP, Listen: netip.AddrPortFrom(netip.IPv4Unspecified(), udp.Port()),
	}}
	tcpEndpoint := &f.Source.Nodes[1].Endpoints[0]
	tcpEndpoint.Listen = netip.AddrPortFrom(tcpEndpoint.Listen.Addr(), tcp.Port())
	tcpEndpoint.Addresses = []netip.AddrPort{tcp}
	f.Source.Nodes[1].Endpoints = append(f.Source.Nodes[1].Endpoints, roster.Endpoint{
		Name: "udp4", Profile: roster.UDP, Listen: netip.AddrPortFrom(netip.IPv4Unspecified(), udp.Port()),
		Addresses: []netip.AddrPort{udp},
	})
}

func TestTransportFallbackWaitsForActualINITWrite(t *testing.T) {
	udp := sessionAddress(1)
	tcp := netip.AddrPortFrom(udp.Addr(), udp.Port()+1)
	s := newSessionWorldN(t, 538, 2, false, udpAndTCP)
	w, from := s.world, s.hosts[0]
	if err := w.SetPath(sessionAddress(0), udp, Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := w.PlanSend(from, SendPlan{Delay: 2 * node.Second, CompletionDelay: 3 * node.Second / 10}); err != nil {
		t.Fatal(err)
	}
	const due = 26 * node.Second / 10
	runSession(t, s, due-1)
	initiations := packetsOfKind(s.sent[0], wire.KindInit)
	if len(initiations) != 1 || initiations[0].remote != udp {
		t.Fatalf("started %d link attempts before the fallback deadline", len(initiations))
	}
	runSession(t, s, due)
	initiations = packetsOfKind(s.sent[0], wire.KindInit)
	if len(initiations) != 2 || initiations[1].remote != tcp || initiations[1].at != due {
		t.Fatal("TCP fallback did not start 600ms after the UDP write")
	}
}

func TestTransportFallbackAfterLocalINITWriteFailure(t *testing.T) {
	udp := sessionAddress(1)
	tcp := netip.AddrPortFrom(udp.Addr(), udp.Port()+1)
	s := newSessionWorldN(t, 539, 2, false, func(f *testnet.Network) {
		udpAndTCP(f)
		f.Source.Nodes[0].ConnectRelays = roster.RelaySelection{}
	})
	runSession(t, s, node.Second/10)
	if err := s.world.PlanSend(s.hosts[0], SendPlan{Err: ErrWrite}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 2, Size: wire.EchoFullSize}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, node.Second/5)
	initiations := packetsOfKind(s.sent[0], wire.KindInit)
	if len(initiations) != 2 || initiations[0].remote != udp || initiations[1].remote != tcp || initiations[0].at != initiations[1].at {
		t.Fatal("local UDP write failure did not immediately advance to TCP")
	}
	replies := s.world.Responses(s.hosts[0])
	if len(replies) != 1 || replies[0].Err != nil || replies[0].Echo.Transport != wire.TransportTCP {
		t.Fatalf("full-size TCP echo: %+v", replies)
	}
}

func TestTransportFallbackAfterLostEarlyConfirmedPath(t *testing.T) {
	s := newSessionWorldN(t, 543, 2, false, udpAndTCP)
	w := s.world
	if err := w.PlanSend(s.hosts[0], SendPlan{CompletionDelay: node.Never}); err != nil {
		t.Fatal(err)
	}
	const cutAt = node.Second / 5
	runSession(t, s, cutAt)
	if !s.link(0).Usable || len(w.streams) != 0 {
		t.Fatal("UDP should be ready before its local INIT completion and TCP dial")
	}
	for i := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Control(s.hosts[0], node.Control{Kind: node.ControlPing, ID: 1, Peer: 2, Size: wire.EchoFullSize}); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 2*node.Second)
	if s.link(0).Usable || s.nodes[0].Status().UsableLinks != 1 || len(w.streams) != 2 {
		t.Fatal("loss of the early-confirmed UDP path should unblock TCP even before the INIT completion")
	}
}

func TestUnresponsiveUDPBacksOffWhileTCPWorks(t *testing.T) {
	s := newSessionWorldN(t, 544, 2, false, udpAndTCP)
	w, source := s.world, s.hosts[0]
	for i := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, 2*node.Second)
	if len(w.streams) != 2 || s.nodes[0].Status().UsableLinks != 1 {
		t.Fatal("expected one usable TCP connection")
	}
	for at := 4 * node.Second; at <= 200*node.Second; at += 2 * node.Second {
		if err := w.Control(source, node.Control{Kind: node.ControlConnect, Peer: 2}); err != nil {
			t.Fatal(err)
		}
		runSession(t, s, at)
	}
	var previous sentPacket
	var attempts int
	var longest node.Time
	for _, packet := range packetsOfKind(s.sent[0], wire.KindInit) {
		if packet.stream || bytes.Equal(previous.data, packet.data) {
			continue
		}
		if attempts != 0 {
			longest = max(longest, packet.at-previous.at)
		}
		attempts++
		previous = packet
	}
	if attempts < 7 || attempts > 9 || longest < 65*node.Second {
		t.Fatalf("expected UDP retry backoff despite repeated demand: %d attempts, largest gap %d ms", attempts, longest/(node.Second/1000))
	}
	runSession(t, s, 206*node.Second)
	for i := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.SetStreamDelay(source, s.hosts[1], roster.TCP, 5*node.Second); err != nil {
		t.Fatal(err)
	}
	w.closeStream(onlyTCPConnection(t, w))
	runSession(t, s, 208*node.Second)
	if !s.link(0).Usable {
		var recent []node.Time
		for _, packet := range packetsOfKind(s.sent[0], wire.KindInit) {
			if !packet.stream && packet.at >= 190*node.Second {
				recent = append(recent, packet.at/node.Second)
			}
		}
		t.Fatalf("losing TCP did not wake UDP: link %+v, recent INIT times %v, streams %d", s.link(0), recent, len(w.streams))
	}
}

func TestTransportBackupCancelsSurplusDial(t *testing.T) {
	s := newSessionWorldN(t, 540, 2, false, udpTCPAndWSS)
	w := s.world
	for i, from := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{MaxDatagram: 300}); err != nil {
			t.Fatal(err)
		}
		if err := w.SetStreamDelay(from, s.hosts[1-i], roster.TCP, 180*node.Second/1000); err != nil {
			t.Fatal(err)
		}
		if err := w.SetStreamDelay(from, s.hosts[1-i], roster.WSS, 5*node.Second); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, 125*node.Second/100)
	if len(w.streams) != 4 || s.link(0).Usable || s.link(0).Index == 0 {
		t.Fatal("missing overlapping TCP and WSS attempts while UDP lacks full MTU")
	}
	var surplus *node.Stream
	for stream, pair := range w.streams {
		if pair.profile == roster.WSS {
			surplus = stream
			break
		}
	}
	if surplus == nil {
		t.Fatal("WSS did not start")
	}
	for i := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{}); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, 4*node.Second)
	if !surplus.Closed() || s.nodes[0].Status().UsableLinks != 2 || s.nodes[1].Status().UsableLinks != 2 {
		t.Fatal("ready UDP and TCP should release the still-pending WSS dial")
	}
	backup := onlyTCPConnection(t, w)
	udpGeneration := s.link(0).Index
	initiations := len(packetsOfKind(s.sent[0], wire.KindInit))
	const cutAt = 145 * node.Second
	// Keep the links active through rekey so the engine refreshes UDP MTU.
	data := meshPacket(t, s.fixture.Service, 1, 2, 1280, false)
	for at := 5 * node.Second; at < cutAt; at += 5 * node.Second {
		runSession(t, s, at)
		if err := w.InjectTun(s.hosts[0], data); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, cutAt)
	if onlyTCPConnection(t, w) != backup || s.nodes[0].Status().UsableLinks != 2 || s.link(0).Index == udpGeneration {
		t.Fatalf("ready links after rekey: %d, UDP: %+v", s.nodes[0].Status().UsableLinks, s.link(0))
	}
	if n := len(packetsOfKind(s.sent[0], wire.KindInit)) - initiations; n != 2 {
		t.Fatalf("expected one rekey per ready link and no WSS retry, got %d INITs", n)
	}
	w.ClearCaptures(s.hosts[1])
	for i := range s.hosts {
		if err := w.SetPath(sessionAddress(i), sessionAddress(1-i), Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	const deadline = cutAt + 3*node.Second/2
	for at := cutAt; at < deadline; at += node.Second / 10 {
		runSession(t, s, at)
		if err := w.InjectTun(s.hosts[0], data); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, deadline)
	if len(w.Tun(s.hosts[1])) == 0 || s.link(0).Usable || backup.ends[0].handle.Closed() {
		t.Fatal("full-size DATA did not switch to the ready TCP connection within 1.5s")
	}
}

func udpTCPAndWSS(f *testnet.Network) {
	udpAndTCP(f)
	f.Source.Nodes[1].Endpoints = append(f.Source.Nodes[1].Endpoints, roster.Endpoint{
		Name: "wss", Profile: roster.WSS, WSSSocket: "/run/tam/ws.sock",
		WSSURL: "wss://example.test/sim-stream",
	})
}

func TestTCPRotationPreservesConnectionUntilExpiry(t *testing.T) {
	s := newRosterWorldWith(t, 2, tcpOnly)
	s.sendData(t, 0)
	s.run(t, 4*node.Second)
	initial := onlyTCPConnection(t, s.w)
	if len(s.w.Tun(s.hosts[1])) != 1 {
		t.Fatal("initial TCP data did not arrive")
	}
	const until = 12
	keys := &s.f.Source.Nodes[1].Endpoints[0].Envelope
	*keys = envelope.KeySet{Current: envelope.Secret{9}, Previous: keys.Current, PreviousUntil: wallOriginUnix + until}
	raw, revision := s.publish(t, 2, s.initial)
	if err := s.w.PlanStorage(s.hosts[1], StoragePlan{CompletionDelay: 2 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.w.ClearCaptures(s.hosts[1])
	s.sendData(t, 0)
	s.run(t, 5*node.Second)
	if s.status(0).Accepted != revision || s.status(1).Accepted != s.initial ||
		len(s.w.Tun(s.hosts[1])) != 1 || onlyTCPConnection(t, s.w) != initial {
		t.Fatal("TCP lost its only path while the listener was still on the old roster")
	}
	s.run(t, until*node.Second-1)
	if s.status(1).Accepted != revision || onlyTCPConnection(t, s.w) != initial {
		t.Fatal("the listener did not learn the new roster over the existing connection")
	}
	s.run(t, until*node.Second)
	if !initial.ends[0].handle.Closed() || !initial.ends[1].handle.Closed() {
		t.Fatal("connection retained the retired key after the signed deadline")
	}
	s.sendData(t, 0)
	s.run(t, (until+3)*node.Second)
	if new := onlyTCPConnection(t, s.w); new == initial || new.secret != keys.Current {
		t.Fatal("reconnect did not use the current endpoint key")
	}
}

func TestTCPDialFallsBackWhileListenerHasOldRoster(t *testing.T) {
	s := newRosterWorldWith(t, 2, tcpOnly)
	listener := s.hosts[1]
	if err := s.w.Crash(listener); err != nil {
		t.Fatal(err)
	}
	keys := &s.f.Source.Nodes[1].Endpoints[0].Envelope
	*keys = envelope.KeySet{Current: envelope.Secret{9}, Previous: keys.Current, PreviousUntil: wallOriginUnix + 15}
	raw, revision := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 2*node.Second)
	if s.status(0).Accepted != revision {
		t.Fatal("dialer did not load the new roster")
	}
	if err := s.w.Restart(listener); err != nil {
		t.Fatal(err)
	}
	s.sendData(t, 0)
	s.run(t, 7*node.Second)
	conn := onlyTCPConnection(t, s.w)
	if conn.secret != keys.Previous || s.status(1).Accepted != revision || len(s.w.Tun(listener)) == 0 {
		t.Fatal("previous-key fallback did not carry both data and the new roster")
	}
}

func TestStreamBothWindowsFillAndDrain(t *testing.T) {
	s := newRosterWorldWith(t, 2, tcpOnly)
	for _, i := range []int{0, 1} {
		s.sendData(t, i)
	}
	s.run(t, 2*node.Second)
	initial := onlyTCPConnection(t, s.w)
	receiver := s.w.Engine(s.hosts[1]).(*node.Node)
	initialCost := receiver.LinkStateGraph().EdgeCost(1, 2)
	const count = 36
	var sentBefore [2]uint64
	for i, h := range s.hosts {
		sentBefore[i] = s.status(i).Counters.DataSent
		s.w.ClearCaptures(h)
		if err := s.w.SetStreamDelay(h, s.hosts[1-i], roster.TCP, node.Second/10); err != nil {
			t.Fatal(err)
		}
		packet := meshPacket(t, s.f.Service, uint8(i+1), uint8(2-i), wire.MaxPacket, false)
		for range count {
			if err := s.w.InjectTun(h, packet); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.run(t, 2*node.Second+node.Second/20)
	for i := range s.hosts {
		sent := s.status(i).Counters.DataSent - sentBefore[i]
		if sent == 0 || sent >= count || s.status(i).QueuedPackets == 0 {
			t.Fatalf("host %d did not retain queued data while its stream window filled: %d sent", i+1, sent)
		}
	}
	s.f.Source.Nodes[0].Name = "stream-renamed"
	raw, revision := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 3*node.Second)
	for i, h := range s.hosts {
		if len(s.w.Tun(h)) != count || s.status(i).QueuedPackets != 0 {
			t.Fatalf("host %d did not drain both windows: %d packets received", i+1, len(s.w.Tun(h)))
		}
	}
	s.run(t, 6*node.Second)
	if s.status(1).Accepted != revision {
		t.Fatal("roster exchange did not finish after both queues filled")
	}
	if cost := receiver.LinkStateGraph().EdgeCost(1, 2); cost <= initialCost || initialCost == 0 {
		t.Fatalf("updated LSA cost did not reach the receiver: before=%d after=%d", initialCost, cost)
	}
	if onlyTCPConnection(t, s.w) != initial {
		t.Fatal("simultaneous full windows replaced the connection")
	}
}

func TestStreamAckBeforeCompletionAndAmbiguousWrite(t *testing.T) {
	s := newSessionWorldN(t, 541, 2, false, tcpOnly)
	w, from, to := s.world, s.hosts[0], s.hosts[1]
	packet := meshPacket(t, s.fixture.Service, 1, 2, wire.MaxPacket, false)
	runSession(t, s, node.Second)
	if err := w.InjectTun(from, packet); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 2*node.Second)
	w.ClearCaptures(to)
	initial := onlyTCPConnection(t, w)
	before := s.nodes[0].Status().Counters
	if err := w.PlanSend(from, SendPlan{CompletionDelay: node.Second / 5}); err != nil {
		t.Fatal(err)
	}
	if err := w.InjectTun(from, packet); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 2*node.Second+node.Second/10)
	st := s.nodes[0].Status()
	if len(w.Tun(to)) != 1 || st.Pending == 0 || st.Counters.StreamBytesAcked <= before.StreamBytesAcked ||
		st.Counters.StreamBytesSent != st.Counters.StreamBytesAcked {
		t.Fatal("confirmed bytes did not advance before the delayed completion")
	}
	runSession(t, s, 3*node.Second)
	if s.nodes[0].Status().Pending != 0 {
		t.Fatal("delayed completion did not release its operation")
	}
	w.ClearCaptures(to)
	if err := w.PlanSend(from, SendPlan{Err: io.ErrUnexpectedEOF, CompletionDelay: node.Second / 2}); err != nil {
		t.Fatal(err)
	}
	if err := w.InjectTun(from, packet); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 4*node.Second)
	if !initial.ends[0].handle.Closed() || !initial.ends[1].handle.Closed() || len(w.Tun(to)) != 0 {
		t.Fatal("ambiguous write retained its connection or retransmitted the handed-off packet")
	}
	if err := w.InjectTun(from, packet); err != nil {
		t.Fatal(err)
	}
	runSession(t, s, 5*node.Second)
	if len(w.Tun(to)) != 1 || onlyTCPConnection(t, w) == initial {
		t.Fatal("a new packet could not use the replacement connection")
	}
}

func TestTCPRekeyKeepsTheWindowUnderLoad(t *testing.T) {
	s := newSessionWorldWithOptions(t, 545, 2, false, Options{StreamWindowCap: 32 << 10}, tcpOnly)
	w, from, to := s.world, s.hosts[0], s.hosts[1]
	for _, pair := range [][2]HostID{{from, to}, {to, from}} {
		if err := w.SetStreamDelay(pair[0], pair[1], roster.TCP, node.Second/10); err != nil {
			t.Fatal(err)
		}
	}
	runSession(t, s, 119*node.Second)
	initial := onlyTCPConnection(t, w)
	packet := meshPacket(t, s.fixture.Service, 1, 2, wire.MaxPacket, false)
	var initiation, response, delivered int
	for now := w.Now(); now < 132*node.Second; now += node.Second / 20 {
		w.ClearTrace()
		w.ClearCaptures(to)
		s.sent[0], s.sent[1] = s.sent[0][:0], s.sent[1][:0]
		for range max(0, 32-s.nodes[0].Status().QueuedPackets) {
			if err := w.InjectTun(from, packet); err != nil {
				t.Fatal(err)
			}
		}
		runSession(t, s, now+node.Second/20)
		initiation += len(packetsOfKind(s.sent[0], wire.KindInit))
		response += len(packetsOfKind(s.sent[1], wire.KindResp))
		delivered += len(w.Tun(to))
	}
	st := s.nodes[0].Status()
	if initiation == 0 || response == 0 || delivered < 100 || st.Counters.StreamBytesAcked == 0 ||
		onlyTCPConnection(t, w) != initial || st.Counters.Authentication != 0 {
		t.Fatalf("rekey under load: INIT=%d RESP=%d delivered=%d ACKed=%d", initiation, response, delivered, st.Counters.StreamBytesAcked)
	}
}

func onlyTCPConnection(t *testing.T, w *World) *streamPair {
	t.Helper()
	if len(w.streams) != 2 {
		t.Fatalf("expected one TCP connection, got %d ends", len(w.streams))
	}
	for _, pair := range w.streams {
		return pair
	}
	panic("unreachable")
}
