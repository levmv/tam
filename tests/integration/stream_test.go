//go:build linux && integration

package integration

import (
	"context"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestLinuxTCPTransport(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{142}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Groups[1].Members = append(f.Source.Groups[1].Members, f.Source.Nodes[1].Identity.Ref())
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{{
		Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"),
		Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:10000")},
		Envelope:  envelope.KeySet{Current: envelope.Secret{23}},
	}}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	for i := len(hosts) - 1; i >= 0; i-- {
		hosts[i].start(t, i+1)
		waitStatus(t, hosts[i], func(s *ctl.Status) bool { return s.DataReady })
	}
	fullTransportEcho(t, hosts, 0, wire.TransportTCP)
	fullTransportEcho(t, hosts, 1, wire.TransportTCP)
	waitStreamAccounting(t, hosts)
	t.Run("ack-progress", func(t *testing.T) {
		checkTCPProgress(t, hosts, f.Service)
	})
	hosts[1].stop()
	waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.UsableLinks == 0 })
	hosts[1].start(t, 2)
	waitStatus(t, hosts[1], func(s *ctl.Status) bool { return s.DataReady })
	fullTransportEcho(t, hosts, 0, wire.TransportTCP)
}

func checkTCPProgress(t *testing.T, hosts [2]*cliHost, service roster.Service) {
	t.Helper()
	var traffic [2]<-chan recoveryPacket
	for i := range hosts {
		addr, err := service.Address(uint8(i+1), false, false)
		if err != nil {
			t.Fatal(err)
		}
		traffic[i] = startRecoveryTraffic(t, [2]*cliHost{hosts[i], hosts[1-i]}, netip.AddrPortFrom(addr, 4243))
	}
	waitTraffic := func(since time.Time, timeout time.Duration) time.Time {
		t.Helper()
		var last time.Time
		for _, samples := range traffic {
			reply := waitRecoveryTraffic(t, samples, since, since.Add(timeout))[1].at
			if reply.After(last) {
				last = reply
			}
		}
		return last
	}
	waitTraffic(time.Now(), 2*time.Second)

	dialer, listener := hosts[0], hosts[1]
	outerSockets := func() []string {
		t.Helper()
		return establishedTCP(t, dialer.testHost, "dport = :10000")
	}
	initial := outerSockets()
	if len(initial) != 1 {
		t.Fatalf("expected one outer TCP socket, got %v", initial)
	}
	applyStreamRules(t, listener.testHost, `
add table inet stream_progress
add chain inet stream_progress input { type filter hook input priority -10; policy accept; }
add chain inet stream_progress output { type filter hook output priority -10; policy accept; }
`)
	blackout := func() time.Time {
		t.Helper()
		applyStreamRules(t, listener.testHost, `
add rule inet stream_progress input iifname veth2 tcp dport 10000 drop
add rule inet stream_progress output oifname veth2 tcp sport 10000 drop
`)
		return time.Now()
	}
	restore := func() time.Time {
		t.Helper()
		applyStreamRules(t, listener.testHost, `
flush chain inet stream_progress input
flush chain inet stream_progress output
`)
		return time.Now()
	}
	waitForStall := func() {
		t.Helper()
		for _, h := range hosts {
			waitStatus(t, h, func(s *ctl.Status) bool {
				return s.UsableLinks == 0 && s.StreamBytesAcked < s.StreamBytesSent
			})
		}
	}

	blocked := blackout()
	waitForStall()
	stalled := time.Since(blocked)
	if got := outerSockets(); !slices.Equal(got, initial) {
		t.Fatalf("early ACK timeout closed or replaced the socket: %v -> %v", initial, got)
	}
	restored := restore()
	resumed := waitTraffic(restored, 4*time.Second)
	if got := outerSockets(); !slices.Equal(got, initial) {
		t.Fatalf("stream recovered on a different socket: %v -> %v", initial, got)
	}
	t.Logf("link suspended after %s, same socket carried DATA in both directions %s after restore", stalled, resumed.Sub(restored))

	blocked = blackout()
	waitForStall()
	// Inspect the dialer. The listener may retain a kernel socket while
	// the blackout also drops the dialer's FIN.
	for slices.Contains(outerSockets(), initial[0]) {
		if time.Since(blocked) > 5*time.Second {
			t.Fatal("hard ACK timeout left the original TCP socket established")
		}
		time.Sleep(20 * time.Millisecond)
	}
	closed := time.Since(blocked)
	if closed < 2500*time.Millisecond {
		t.Fatalf("outer TCP socket closed before the hard ACK timeout: %s", closed)
	}
	restored = restore()
	resumed = waitTraffic(restored, 5*time.Second)
	if got := outerSockets(); len(got) != 1 || got[0] == initial[0] {
		t.Fatalf("expected a replacement outer TCP socket: %v -> %v", initial, got)
	}
	t.Logf("stalled socket closed after %s, replacement carried DATA in both directions %s after restore", closed, resumed.Sub(restored))
}

func TestLinuxTCPEnvelopeRotation(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{145}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	listener := roster.Endpoint{
		Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"),
		Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:10000")},
		Envelope:  envelope.KeySet{Current: envelope.Secret{23}},
	}
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{listener}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	for i, h := range hosts {
		h.start(t, i+1)
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady })
	}
	fullTransportEcho(t, hosts, 0, wire.TransportTCP)
	address, err := f.Service.Address(2, false, false)
	if err != nil {
		t.Fatal(err)
	}
	flow := openTCPFlow(t, hosts, netip.AddrPortFrom(address, 4242), "ipv4", netpolicy.AuthorizationMark)
	// Node 1 can initiate connections to node 2 under the fixture's policy.
	packets := startRecoveryTraffic(t, [2]*cliHost{hosts[1], hosts[0]}, netip.AddrPortFrom(address, 4243))
	start := time.Now()
	waitRecoveryTraffic(t, packets, start, start.Add(2*time.Second))

	outerPeers := func() []string {
		t.Helper()
		return establishedTCP(t, hosts[1].testHost, "sport = :"+strconv.Itoa(int(listener.Listen.Port())))
	}
	peers := outerPeers()
	if len(peers) != 1 {
		t.Fatalf("expected a single outer TCP connection, got %v", peers)
	}
	oldPeer := peers[0]

	// Use a short signed overlap so the test exercises expiry on the real
	// sockets. Import on the dialer only. The listener must learn the new
	// revision through the existing connection.
	until := time.Now().Truncate(time.Second).Add(8 * time.Second)
	f.Source.Nodes[1].Endpoints[0].Envelope = envelope.KeySet{
		Current: envelope.Secret{24}, Previous: listener.Envelope.Current, PreviousUntil: until.Unix(),
	}
	next, err := f.Publish(2, []roster.Revision{initial.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	wantCLI(t, hosts[0], ctl.ExitOK, makeImport(f.Service.NetPublic, next), "roster", "import")
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool {
			return s.DataReady && s.Accepted.Version == 2 && !s.PolicyPending
		})
	}
	time.Sleep(time.Until(until.Add(-time.Second)))
	peers = outerPeers()
	if !time.Now().Before(until) {
		t.Fatal("missed the check before the signed deadline")
	}
	if len(peers) != 1 || peers[0] != oldPeer {
		t.Fatalf("outer TCP connection changed during the overlap: %s -> %v", oldPeer, peers)
	}
	flow.echo(t, hosts[0], exchangeTimeout, true)

	deadline := until.Add(5 * time.Second)
	resumed := waitRecoveryTraffic(t, packets, until, deadline)[1]
	for peers = outerPeers(); len(peers) != 1 || peers[0] == oldPeer; peers = outerPeers() {
		if time.Now().After(deadline) {
			t.Fatalf("retired outer TCP connection still present or no replacement: %s -> %v", oldPeer, peers)
		}
		time.Sleep(20 * time.Millisecond)
	}
	fullTransportEcho(t, hosts, 0, wire.TransportTCP)
	flow.echo(t, hosts[0], exchangeTimeout, true)
	if got := flow.conntrackIDs(t, hosts); got != flow.ids {
		t.Fatalf("envelope rotation replaced conntrack for %s: %v -> %v", flow.address, flow.ids, got)
	}
	t.Logf("first delivered echo sent after the signed deadline returned %s after it", resumed.at.Sub(until))
}

func TestLinuxTransportFailover(t *testing.T) {
	for _, tc := range []struct {
		name string
		cold bool
	}{{"prepared", false}, {"cold", true}} {
		t.Run(tc.name, func(t *testing.T) {
			if isolated(t) {
				linuxTransportFailover(t, tc.cold)
			}
		})
	}
}

func linuxTransportFailover(t *testing.T, cold bool) {
	t.Helper()
	f, err := testnet.New([32]byte{144}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	udp := netip.MustParseAddrPort("0.0.0.0:10000")
	f.Source.Nodes[0].Endpoints = []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Listen: udp,
		Envelope: envelope.KeySet{Current: envelope.Secret{11}}}}
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{
		{Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:10001"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:10001")}, Envelope: envelope.KeySet{Current: envelope.Secret{21}}},
		{Name: "udp4", Profile: roster.UDP, Listen: udp,
			Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:10000")}, Envelope: envelope.KeySet{Current: envelope.Secret{22}}},
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	apply := func(rules string) {
		t.Helper()
		applyStreamRules(t, hosts[1].testHost, rules)
	}
	apply(`
add table inet transport_test
add chain inet transport_test in { type filter hook input priority -10; policy accept; }
add chain inet transport_test out { type filter hook output priority -10; policy accept; }
`)
	if cold {
		inHost(t, hosts[0].testHost, "ip", "link", "add", "dummy0", "type", "dummy")
		apply("add rule inet transport_test in iifname veth2 tcp dport 10001 reject with tcp reset\n")
	}
	for i := len(hosts) - 1; i >= 0; i-- {
		hosts[i].start(t, i+1)
		waitStatus(t, hosts[i], func(s *ctl.Status) bool { return s.DataReady })
	}
	fullTransportEcho(t, hosts, 0, wire.TransportUDP)
	wantLinks := 2
	if cold {
		wantLinks = 1
	}
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool { return s.UsableLinks == wantLinks })
	}
	addr, err := f.Service.Address(2, false, false)
	if err != nil {
		t.Fatal(err)
	}
	app := netip.AddrPortFrom(addr, 4242).String()
	if r := hosts[1].request(t, hostCommand{Operation: "listen", Network: "tcp", Address: app}); r.Error != "" {
		t.Fatal(r)
	}
	if r := hosts[0].request(t, hostCommand{Operation: "dial-tcp", Address: app}); r.Error != "" {
		t.Fatal(r)
	}
	echo := func() {
		t.Helper()
		if r := hosts[0].request(t, hostCommand{Operation: "echo-tcp", Address: app, TimeoutMS: 5500}); !r.Connected || r.Error != "" {
			t.Fatalf("existing TCP application connection: %+v", r)
		}
	}
	if cold {
		// With TCP still blocked, small exchanges must keep using UDP.
		// Drop full-size probes so a fresh MTU proof cannot hide a reset.
		apply("add rule inet transport_test in iifname veth2 udp dport 10000 udp length > 1280 drop\n")
		inHost(t, hosts[0].testHost, "ip", "link", "set", "dummy0", "mtu", "1400")
	}
	echo()
	start := time.Now()
	apply(`
flush chain inet transport_test in
add rule inet transport_test in iifname veth2 udp dport 10000 drop
add rule inet transport_test out oifname veth2 udp sport 10000 drop
`)
	echo()
	pause := time.Since(start)
	t.Logf("existing application resumed after %s", pause)
	if !cold && pause > 1500*time.Millisecond {
		t.Fatalf("prepared TCP transport exceeded the application pause budget: %s", pause)
	}
	fullTransportEcho(t, hosts, 0, wire.TransportTCP)
}

func establishedTCP(t *testing.T, host *testHost, filter string) []string {
	t.Helper()
	out := hostOutput(t, host, "ss", "-Htn", "state", "established", filter)
	var sockets []string
	for _, line := range strings.Split(out, "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 {
			sockets = append(sockets, strings.Join(fields[len(fields)-2:], " "))
		}
	}
	return sockets
}

func applyStreamRules(t *testing.T, host *testHost, rules string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(host.command.Process.Pid), "-n", "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("apply transport fixture: %v: %s", err, out)
	}
}

func waitStreamAccounting(t *testing.T, hosts [2]*cliHost) {
	t.Helper()
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool {
			return s.StreamBytesAcked > 0 && s.StreamBytesAcked == s.StreamBytesSent && s.StreamBytesReceived > 0
		})
	}
}

func fullTransportEcho(t *testing.T, hosts [2]*cliHost, from int, transport uint8) {
	t.Helper()
	target := "2"
	if from == 1 {
		target = "1"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	r, err := ctl.Call(ctx, hosts[from].socket, ctl.Request{Op: ctl.PingOp, Target: target, Size: wire.EchoFullSize, Timeout: 5000}, nil)
	if err != nil || r.Error != nil || r.Echo == nil ||
		r.Echo.Transport != transport || r.Echo.ReturnTransport != transport {
		t.Fatalf("node %d full ECHO over transport %d: %+v, %v", from+1, transport, r, err)
	}
}
