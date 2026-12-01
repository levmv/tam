package node

import (
	"bytes"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"tam/internal/buffer"
	"tam/internal/ipcheck"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestIPv4RouteEditPurgesOnlyChangedRequests(t *testing.T) {
	n, _, _, link, peer := unitE2E(t)
	e := n.sessions
	self, _ := e.pins.Address(e.self, false, false)
	changed := netip.MustParseAddr("8.8.8.8")
	retained := netip.MustParseAddr("8.8.8.9")
	prefix := netip.MustParsePrefix("8.8.8.0/24")
	narrow := IPv4Route{Prefix: netip.PrefixFrom(retained, 32), Via: peer.identity.Ref()}
	replacement := peer.identity.Ref()
	replacement.NodeID++
	edit := IPv4RouteChange{Prefix: prefix,
		Before: []IPv4Route{narrow, {Prefix: prefix, Via: peer.identity.Ref()}},
		After:  []IPv4Route{narrow, {Prefix: prefix, Via: replacement}}}
	packet := func(destination netip.Addr) buffer.Buffer {
		t.Helper()
		b, ok := n.env.Pool.Acquire()
		if !ok {
			t.Fatal("packet pool exhausted")
		}
		raw := testnet.UDPPacket(self, destination, 64)
		b = b.Window(0, len(raw))
		copy(b.Bytes(), raw)
		return b
	}
	var out []Action
	used := n.env.Pool.InUse()
	for _, addr := range []netip.Addr{changed, retained, changed} {
		e.queuePacket(peer, queuedPacket{buffer: packet(addr), typ: wire.TypeData}, &out)
		// Use the same flow label to cover collisions: a flow queue can
		// contain packets to both destinations.
		e.enqueueLocalData(peer, link, queuedPacket{buffer: packet(addr), typ: wire.TypeData, flow: 1})
	}
	e.discardRoutePackets(edit.Scope())
	if e.queuedPackets != 2 || peer.e2e.queue.count != 1 || peer.e2e.readyData.packets != 1 || n.env.Pool.InUse() != used+2 ||
		n.Status().Counters.PolicyPaused != 4 {
		t.Fatal("route edit changed independent queues or lost packet accounting")
	}
	q := &peer.e2e.queue
	got := q.packets[q.head].buffer.Bytes()
	if netip.AddrFrom4([4]byte(got[16:20])) != retained {
		t.Fatal("changed destination survived in the local queue")
	}
	e.data.visitFlows(func(_ *dataLinkQueue, _ *dataPeerQueue, f *dataFlowQueue) {
		got := f.front().buffer.Bytes()
		if netip.AddrFrom4([4]byte(got[16:20])) != retained {
			t.Error("changed destination survived in the scheduler")
		}
	})
	e.dropQueue(peer)
	releaseActions(out)
}

func TestExpectedIPv4Exit(t *testing.T) {
	env, f := nodePolicy(t, 3, 0)
	second, third := f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[2].Identity.Ref()
	env.Policy.View.Outbound = []roster.Grant{{Node: second, Rights: roster.Rights{Exit: true}}, {Node: third, Rights: roster.Rights{Exit: true}}}
	broad := IPv4Route{Prefix: netip.MustParsePrefix("8.0.0.0/8"), Via: second}
	narrow := IPv4Route{Prefix: netip.MustParsePrefix("8.8.8.0/24"), Via: third}
	env.IPv4Routes = []IPv4Route{broad, narrow}
	env.VPN = VPNSettings{On: true, Exit: second}
	n, out := bootNode(t, env)
	releaseActions(out)
	env.IPv4Routes[1] = broad // The engine owns its copy.
	for _, tc := range []struct {
		addr string
		id   uint8
	}{{"8.0.3.4", 2}, {"8.8.8.8", 3}, {"9.9.9.9", 2}, {"10.77.0.2", 0}, {"192.168.0.1", 0}} {
		p := n.sessions.expectedExit(netip.MustParseAddr(tc.addr))
		if p == nil && tc.id != 0 || p != nil && p.identity.NodeID != tc.id {
			t.Fatalf("%s selected wrong exit, want %d", tc.addr, tc.id)
		}
	}
	target := netip.MustParseAddr("8.8.8.8")
	self, _ := env.Policy.Service.Address(1, false, false)
	for _, from := range []roster.NodeRef{second, third} {
		p := n.sessions.peers[from.NodeID]
		d := ipcheck.Datagram{Addresses: ipcheck.Addresses{Source: target, Destination: self}}
		if n.sessions.acceptsData(p, d) != (from == third) {
			t.Fatalf("reply from node %d was classified by the wrong route", from.NodeID)
		}
		// An exit cannot bypass the route check by signing an ICMP error
		// whose outer source is its own mesh address.
		d.Source, _ = env.Policy.Service.Address(from.NodeID, false, false)
		d.QuotedDestination = target
		if n.sessions.acceptsData(p, d) != (from == third) {
			t.Fatalf("quoted reply from node %d bypassed the route", from.NodeID)
		}
	}
	// Revocation and reuse of the same NodeID each leave the narrow route
	// closed. They must not move it to the less-specific exit.
	next := *env.Policy
	next.View.Outbound = slices.Clone(env.Policy.View.Outbound[:1])
	var actions []Action
	n.Handle(n.now, Event{Kind: PolicyChanged, Policy: &next}, &actions)
	releaseActions(actions)
	if n.Status().SessionErr != nil || n.sessions.expectedExit(target) != nil {
		t.Fatal("revoked route still has an exit", n.Status().SessionErr)
	}
	n.env.VPN = VPNSettings{Exit: third}
	if routes := n.ipv4RouteStatus(); routes[0].ViaName != "host-003" || routes[0].State != "exit_denied" {
		t.Fatalf("revoked route status = %+v, want host-003 exit_denied", routes[0])
	}
	if vpn := n.vpnStatus(); vpn.ExitName != "host-003" {
		t.Fatalf("vpn exit name = %q, want host-003", vpn.ExitName)
	}
	n.sessions.exitGrants[3].outbound = true
	n.sessions.peers[3].identity.DHPublic[0] ^= 1
	if n.sessions.expectedExit(target) != nil {
		t.Fatal("replacement key inherited the route")
	}
	if routes := n.ipv4RouteStatus(); routes[0].Via != 3 || routes[0].ViaName != "" || routes[0].State != "exit_denied" {
		t.Fatalf("reassigned NodeID route status = %+v, want unnamed node 3 exit_denied", routes[0])
	}
	if vpn := n.vpnStatus(); vpn.Exit != 3 || vpn.ExitName != "" {
		t.Fatalf("reassigned NodeID vpn status = %+v, want unnamed exit 3", vpn)
	}
}

func TestIPv4RouteValidation(t *testing.T) {
	env, f := nodePolicy(t, 2, 0)
	valid := IPv4Route{Prefix: netip.MustParsePrefix("8.8.8.0/24"), Via: f.Source.Nodes[1].Identity.Ref()}
	for _, tc := range [][]IPv4Route{
		{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Via: valid.Via}},
		{{Prefix: netip.MustParsePrefix("8.8.8.8/24"), Via: valid.Via}},
		{{Prefix: netip.MustParsePrefix("127.0.0.0/8"), Via: valid.Via}},
		{{Prefix: netip.MustParsePrefix("224.0.0.0/3"), Via: valid.Via}},
		{{Prefix: netip.MustParsePrefix("2001:db8::/32"), Via: valid.Via}},
		{{Prefix: valid.Prefix, Via: roster.NodeRef{NodeID: 2}}},
		{valid, valid},
	} {
		env.IPv4Routes = tc
		if err := New(env, LoadedState{}).Err(); !errors.Is(err, ErrIPv4Route) {
			t.Fatalf("invalid route accepted: %+v, %v", tc, err)
		}
	}
}

func TestClientIPv4DataThroughSelectedExit(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	self, _ := n.sessions.pins.Address(1, false, false)
	meshExit, _ := n.sessions.pins.Address(2, false, false)
	target := netip.MustParseAddr("8.8.8.8")
	router := netip.MustParseAddr("9.9.9.9")
	n.env.IPv4Routes = []IPv4Route{{Prefix: netip.MustParsePrefix("8.8.8.0/24"), Via: p.identity.Ref()}}
	policy := *n.sessions.policy
	policy.View.Outbound = []roster.Grant{{Node: p.identity.Ref(), Rights: roster.Rights{Exit: true}}}
	var out []Action
	n.Handle(n.now, Event{Kind: PolicyChanged, Policy: &policy}, &out)
	releaseActions(out)
	if err := n.Status().SessionErr; err != nil {
		t.Fatal(err)
	}

	echo := func(source, destination netip.Addr, kind byte) []byte {
		raw := testnet.UDPPacket(source, destination, 28)
		raw[9] = 1
		clear(raw[20:])
		raw[20] = kind
		return raw
	}
	tcp := func(source, destination netip.Addr) []byte {
		raw := testnet.UDPPacket(source, destination, 40)
		raw[9], raw[32] = 6, 5<<4
		return raw
	}
	for _, tc := range []struct {
		raw  []byte
		want bool
	}{
		{testnet.UDPPacket(self, target, 64), true},
		{tcp(self, target), true},
		{echo(self, target, 8), true},
		{echo(self, target, 0), false},
		{testnet.UDPPacket(router, target, 64), false},
		{testnet.UDPPacket(self, router, 64), false},
	} {
		b, ok := n.env.Pool.Acquire()
		if !ok {
			t.Fatal("missing packet buffer")
		}
		b = b.Window(wire.ProtectedPayloadOffset, len(tc.raw))
		copy(b.Bytes(), tc.raw)
		out = nil
		beforeSend := n.Status().Counters.DataSent
		n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
		releaseActions(out)
		if sent := n.Status().Counters.DataSent != beforeSend; sent != tc.want {
			t.Fatalf("external protocol %d was sent=%t, want %t", tc.raw[9], sent, tc.want)
		}
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"udp", testnet.UDPPacket(target, self, 64), true},
		{"tcp", tcp(target, self), true},
		{"mesh-udp", testnet.UDPPacket(meshExit, self, 64), true},
		{"echo-reply", echo(target, self, 0), true},
		{"echo-request", echo(target, self, 8), false},
		{"unrouted-udp", testnet.UDPPacket(router, self, 64), false},
		{"intermediate-icmp", dataICMPError(router, self, self, target), true},
		{"mesh-icmp", dataICMPError(meshExit, self, self, target), true},
		{"unrouted-icmp", dataICMPError(meshExit, self, self, router), false},
		{"wrong-quoted-source", dataICMPError(router, self, meshExit, target), false},
		{"wrong-recipient", testnet.UDPPacket(target, meshExit, 64), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := []Action(nil)
			frame := remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeData, tc.raw)
			injectE2E(t, n, link, l, frame, &out)
			defer releaseActions(out)
			wrote := false
			for _, action := range out {
				if action.Kind == WriteTun {
					wrote = true
					if !bytes.Equal(action.Packet.Buffer.Bytes(), tc.raw) {
						t.Error("TUN payload changed")
					}
				}
			}
			if wrote != tc.want {
				t.Fatalf("TUN write = %t, want %t", wrote, tc.want)
			}
		})
	}
}

func TestIPv4ExitChecksDataInBothDirections(t *testing.T) {
	n, link, remote, l, p := unitE2E(t)
	n.env.IPv4Exit = true
	policy := *n.sessions.policy
	policy.View.Self.Functions.Exit = true
	policy.View.Inbound = []roster.Grant{{Node: p.identity.Ref(), Rights: roster.Rights{Exit: true}}}
	var out []Action
	n.Handle(n.now, Event{Kind: PolicyChanged, Policy: &policy}, &out)
	releaseActions(out)
	if err := n.Status().SessionErr; err != nil {
		t.Fatal(err)
	}
	self, _ := n.sessions.pins.Address(1, false, false)
	client, _ := n.sessions.pins.Address(2, false, false)
	external := netip.MustParseAddr("45.1.2.2")
	request := testnet.UDPPacket(client, external, 64)
	checkRequest := func(raw []byte, want bool) {
		t.Helper()
		var out []Action
		frame := remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeData, raw)
		injectE2E(t, n, link, l, frame, &out)
		defer releaseActions(out)
		wrote := slices.ContainsFunc(out, func(a Action) bool { return a.Kind == WriteTun })
		if wrote != want {
			t.Fatalf("exit wrote request to TUN = %t, want %t", wrote, want)
		}
	}
	checkReply := func(raw []byte, want bool) {
		t.Helper()
		b, ok := n.env.Pool.Acquire()
		if !ok {
			t.Fatal("missing buffer")
		}
		b = b.Window(wire.ProtectedPayloadOffset, len(raw))
		copy(b.Bytes(), raw)
		var out []Action
		before := n.Status().Counters.DataSent
		n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
		defer releaseActions(out)
		if sent := before != n.Status().Counters.DataSent; sent != want {
			t.Fatalf("exit sent reply to client = %t, want %t", sent, want)
		}
	}
	checkRequest(request, true)
	checkRequest(testnet.UDPPacket(self, external, 64), false)
	checkRequest(testnet.UDPPacket(client, netip.MustParseAddr("192.168.1.2"), 64), false)
	reply := testnet.UDPPacket(external, client, 64)
	checkReply(reply, true)
	checkReply(dataICMPError(self, client, client, external), true)
	checkReply(testnet.UDPPacket(external, self, 64), false)

	blocked := policy
	blocked.View.Inbound = nil
	out = nil
	n.Handle(n.now, Event{Kind: PolicyChanged, Policy: &blocked}, &out)
	releaseActions(out)
	if err := n.Status().SessionErr; err != nil {
		t.Fatal(err)
	}
	checkRequest(request, false)
	checkReply(reply, false)
}

func TestClientAndExitIPv6VPNData(t *testing.T) {
	// Client side: IPv6 VPN traffic only flows when selected exit advertises ExitIPv6.
	n, link, remote, l, p := unitE2E(t)
	self6, _ := n.sessions.pins.Address(1, true, false)
	meshExit6, _ := n.sessions.pins.Address(2, true, false)
	serviceExit6, _ := n.sessions.pins.Address(2, true, true)
	target6 := netip.MustParseAddr("2606:4700:4700::1111")
	router6 := netip.MustParseAddr("2606:4700:1::1")
	private6 := netip.MustParseAddr("fd42:99::1")
	n.env.VPN = VPNSettings{On: true, Exit: p.identity.Ref()}
	n.env.SOCKS = true

	setPolicy := func(exitIPv6 bool) {
		policy := *n.sessions.policy
		policy.View.Outbound = []roster.Grant{{Node: p.identity.Ref(), Rights: roster.Rights{Exit: true}}}
		policy.View.Peers = slices.Clone(policy.View.Peers)
		for i := range policy.View.Peers {
			if policy.View.Peers[i].Identity.NodeID == p.identity.NodeID {
				policy.View.Peers[i].ExitIPv6 = exitIPv6
			}
		}
		var out []Action
		n.Handle(n.now, Event{Kind: PolicyChanged, Policy: &policy}, &out)
		releaseActions(out)
		if err := n.Status().SessionErr; err != nil {
			t.Fatal(err)
		}
	}

	// Without ExitIPv6, VPN is IPv4-only: public IPv6 must be denied in both directions.
	setPolicy(false)
	if n.vpnStatus().IPv6 || n.sessions.expectedExit(target6) != nil {
		t.Fatalf("IPv4-only exit enabled IPv6 VPN: status=%+v", n.vpnStatus())
	}

	// Enable ExitIPv6 on the selected exit.
	setPolicy(true)
	if !n.vpnStatus().IPv6 || n.sessions.expectedExit(target6) != p {
		t.Fatalf("ExitIPv6 exit did not enable IPv6 VPN: status=%+v", n.vpnStatus())
	}
	if n.sessions.expectedExit(private6) != nil || n.sessions.expectedExit(meshExit6) != nil {
		t.Fatal("non-public or mesh IPv6 selected an exit")
	}

	echo6 := func(source, destination netip.Addr, kind byte) []byte {
		raw := testnet.UDPPacket(source, destination, 48)
		raw[6] = 58
		clear(raw[40:])
		raw[40] = kind
		return raw
	}
	tcp6 := func(source, destination netip.Addr) []byte {
		raw := testnet.UDPPacket(source, destination, 60)
		raw[6], raw[52] = 6, 5<<4
		return raw
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"udp", testnet.UDPPacket(self6, target6, 64), true},
		{"tcp", tcp6(self6, target6), true},
		{"echo-request", echo6(self6, target6, 128), true},
		{"echo-reply", echo6(self6, target6, 129), false},
		{"non-public", testnet.UDPPacket(self6, private6, 64), false},
		{"foreign-source", testnet.UDPPacket(router6, target6, 64), false},
		{"proxy-service-tcp", tcp6(self6, serviceExit6), true},
	} {
		t.Run("client-out/"+tc.name, func(t *testing.T) {
			b, ok := n.env.Pool.Acquire()
			if !ok {
				t.Fatal("missing packet buffer")
			}
			b = b.Window(wire.ProtectedPayloadOffset, len(tc.raw))
			copy(b.Bytes(), tc.raw)
			var out []Action
			before := n.Status().Counters.DataSent
			n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
			releaseActions(out)
			if sent := n.Status().Counters.DataSent != before; sent != tc.want {
				t.Fatalf("sent=%t, want %t", sent, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"udp", testnet.UDPPacket(target6, self6, 64), true},
		{"tcp", tcp6(target6, self6), true},
		{"echo-reply", echo6(target6, self6, 129), true},
		{"echo-request", echo6(target6, self6, 128), false},
		{"non-public", testnet.UDPPacket(private6, self6, 64), false},
		{"intermediate-icmp6", dataICMPError(router6, self6, self6, target6), true},
		{"mesh-icmp6", dataICMPError(meshExit6, self6, self6, target6), true},
		{"unrouted-icmp6", dataICMPError(meshExit6, self6, self6, private6), false},
		{"proxy-service-tcp", tcp6(serviceExit6, self6), true},
		{"spoofed-service-udp", testnet.UDPPacket(serviceExit6, self6, 64), false},
	} {
		t.Run("client-in/"+tc.name, func(t *testing.T) {
			var out []Action
			frame := remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeData, tc.raw)
			injectE2E(t, n, link, l, frame, &out)
			defer releaseActions(out)
			wrote := slices.ContainsFunc(out, func(a Action) bool { return a.Kind == WriteTun })
			if wrote != tc.want {
				t.Fatalf("TUN write=%t, want %t", wrote, tc.want)
			}
		})
	}

	// Exit side: verify IPv6Exit + Self.Functions.ExitIPv6 enforces both directions.
	ex, exLink, exRemote, exL, exPeer := unitE2E(t)
	ex.env.IPv6Exit = true
	exPolicy := *ex.sessions.policy
	exPolicy.View.Self.Functions.Exit = true
	exPolicy.View.Self.Functions.ExitIPv6 = true
	exPolicy.View.Inbound = []roster.Grant{{Node: exPeer.identity.Ref(), Rights: roster.Rights{Exit: true}}}
	var out []Action
	ex.Handle(ex.now, Event{Kind: PolicyChanged, Policy: &exPolicy}, &out)
	releaseActions(out)
	if err := ex.Status().SessionErr; err != nil {
		t.Fatal(err)
	}
	exSelf6, _ := ex.sessions.pins.Address(1, true, false)
	exClient6, _ := ex.sessions.pins.Address(2, true, false)
	checkExitReq := func(raw []byte, want bool) {
		t.Helper()
		var out []Action
		frame := remoteE2EFrame(t, exRemote, exPeer.e2e.current.index, wire.TypeData, raw)
		injectE2E(t, ex, exLink, exL, frame, &out)
		defer releaseActions(out)
		if wrote := slices.ContainsFunc(out, func(a Action) bool { return a.Kind == WriteTun }); wrote != want {
			t.Fatalf("exit wrote IPv6 request to TUN=%t, want %t", wrote, want)
		}
	}
	checkExitRep := func(raw []byte, want bool) {
		t.Helper()
		b, ok := ex.env.Pool.Acquire()
		if !ok {
			t.Fatal("missing buffer")
		}
		b = b.Window(wire.ProtectedPayloadOffset, len(raw))
		copy(b.Bytes(), raw)
		var out []Action
		before := ex.Status().Counters.DataSent
		ex.Handle(ex.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
		defer releaseActions(out)
		if sent := before != ex.Status().Counters.DataSent; sent != want {
			t.Fatalf("exit sent IPv6 reply to client=%t, want %t", sent, want)
		}
	}
	req6 := testnet.UDPPacket(exClient6, target6, 64)
	rep6 := testnet.UDPPacket(target6, exClient6, 64)
	checkExitReq(req6, true)
	checkExitReq(echo6(exClient6, target6, 128), true)
	checkExitReq(echo6(exClient6, target6, 129), false)
	checkExitReq(testnet.UDPPacket(exClient6, private6, 64), false)
	checkExitRep(rep6, true)
	checkExitRep(dataICMPError(router6, exClient6, exClient6, target6), true)
	checkExitRep(dataICMPError(exSelf6, exClient6, exClient6, target6), true)
	checkExitRep(echo6(target6, exClient6, 128), false)

	disabled := exPolicy
	disabled.View.Self.Functions.ExitIPv6 = false
	out = nil
	ex.Handle(ex.now, Event{Kind: PolicyChanged, Policy: &disabled}, &out)
	releaseActions(out)
	checkExitReq(req6, false)
	checkExitRep(rep6, false)
}
