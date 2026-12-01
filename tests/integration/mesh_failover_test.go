//go:build linux && integration

package integration

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

const meshWirePort = 10000

func TestMeshTCPFailover(t *testing.T) {
	for _, tc := range []struct {
		name        string
		cold, mixed bool
	}{
		{name: "prepared"},
		{name: "cold", cold: true},
		{name: "mixed-prepared", mixed: true},
		{name: "mixed-cold", cold: true, mixed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if isolated(t) {
				meshTCPFailover(t, tc.cold, tc.mixed)
			}
		})
	}
}

func meshTCPFailover(t *testing.T, cold, mixed bool) {
	f, err := testnet.New([32]byte{91}, 4, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Groups[1].Members = []roster.NodeRef{f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[3].Identity.Ref()}
	relays := []roster.NodeRef{f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[2].Identity.Ref()}
	returnTransport := wire.TransportUDP
	if mixed {
		returnTransport = wire.TransportTCP
	}
	for i := range f.Source.Nodes {
		src := &f.Source.Nodes[i]
		src.Functions.Relay = i == 1 || i == 2
		src.ConnectRelays = roster.RelaySelection{}
		ep := roster.Endpoint{Name: "udp", Profile: roster.UDP, Listen: netip.AddrPortFrom(netip.IPv4Unspecified(), meshWirePort)}
		if src.Functions.Relay {
			ep.Addresses = []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), meshWirePort)}
		} else {
			src.ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: relays}
		}
		if mixed {
			ep.Envelope.Current = envelope.Secret{byte(i + 1)}
		}
		src.Endpoints = []roster.Endpoint{ep}
		if mixed && i == 3 {
			// This endpoint dials the relays' TCP listeners.
			src.Endpoints = nil
		}
		if mixed && src.Functions.Relay {
			tcp := ep
			tcp.Name, tcp.Profile = "tcp", roster.TCP
			tcp.Envelope.Current = envelope.Secret{byte(i + 5)}
			src.Endpoints = []roster.Endpoint{tcp, ep}
		}
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	binaryPath := buildTam(t)
	var hosts [4]*cliHost
	for i := range hosts {
		hosts[i] = prepareCLINode(t, binaryPath, f, raw, i+1)
		if f.Source.Nodes[i].Functions.Relay {
			hosts[i].daemonArgs = []string{"--max-mbps", "1"}
		}
	}
	runIP(t, "link", "add", "meshbr", "type", "bridge")
	runIP(t, "link", "set", "meshbr", "up")
	for i, h := range hosts {
		edge, port := fmt.Sprintf("edge%d", i+1), fmt.Sprintf("port%d", i+1)
		runIP(t, "link", "add", port, "type", "veth", "peer", "name", edge)
		runIP(t, "link", "set", port, "master", "meshbr")
		runIP(t, "link", "set", port, "up")
		runIP(t, "link", "set", edge, "netns", strconv.Itoa(h.command.Process.Pid))
		inHost(t, h.testHost, "ip", "link", "set", "lo", "up")
		inHost(t, h.testHost, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/24", i+1), "dev", edge)
		inHost(t, h.testHost, "ip", "link", "set", edge, "up")
	}
	if mixed {
		// Keep the source's physical link UDP-only. Its TCP application
		// stream still runs over tam0.
		applyStreamRules(t, hosts[0].testHost, `
add table inet uplink_transport
add chain inet uplink_transport out { type filter hook output priority -10; policy accept; }
add rule inet uplink_transport out oifname "edge1" meta l4proto tcp drop
`)
	}
	for _, i := range []int{1, 0, 3} {
		hosts[i].start(t, i+1)
		waitStatus(t, hosts[i], func(s *ctl.Status) bool { return s.DataReady })
	}
	const appPort = 4242
	addr, err := f.Service.Address(4, false, false)
	if err != nil {
		t.Fatal(err)
	}
	destination := netip.AddrPortFrom(addr, appPort).String()
	source, primary, backup, target := hosts[0], hosts[1], hosts[2], hosts[3]
	assertPath := func(relay uint8) {
		t.Helper()
		query, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		reply, err := ctl.Call(query, source.socket, ctl.Request{Op: ctl.PingOp, Target: "4", Size: wire.EchoFullSize, Timeout: 5000}, nil)
		if err != nil || reply.Error != nil || reply.Echo == nil {
			t.Fatalf("full ECHO through relay %d: %+v, %v", relay, reply.Error, err)
		}
		e := reply.Echo
		if e.FirstHop != relay || e.ReturnFirstHop != relay || e.Transport != wire.TransportUDP || e.ReturnTransport != returnTransport {
			t.Fatalf("full ECHO should use relay %d with transports %d/%d: %+v", relay, wire.TransportUDP, returnTransport, e)
		}
	}
	assertPath(2)
	if r := target.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: destination}); r.Error != "" {
		t.Fatal(r)
	}
	if r := source.request(t, hostCommand{Operation: "dial-tcp", Address: destination}); r.Error != "" {
		t.Fatal(r)
	}
	if !cold {
		// Give the backup a higher path cost so it stays in reserve after its
		// links are advertised in both directions.
		inHost(t, backup.testHost, "tc", "qdisc", "add", "dev", "edge3", "root", "netem", "delay", "10ms")
		backup.start(t, 3)
		waitStatus(t, backup, func(s *ctl.Status) bool { return s.DataReady && s.UsableLinks == 2 })
		for _, h := range []*cliHost{source, target} {
			waitStatus(t, h, func(s *ctl.Status) bool { return s.UsableLinks == 2 })
		}
		waitMeshBackup(t, source, target)
		assertPath(2)
	}

	echo := func() time.Time {
		t.Helper()
		r := source.request(t, hostCommand{Operation: "echo-tcp", Address: destination, TimeoutMS: 5500})
		if !r.Connected || r.Error != "" {
			t.Fatalf("existing TCP stream failed: %+v", r)
		}
		return time.Now()
	}
	for range 4 {
		echo()
		time.Sleep(20 * time.Millisecond)
	}
	lastReply := echo()
	type blackout struct {
		before, after time.Time
		err           error
	}
	cut := func() blackout {
		// Drop wire traffic in the primary relay's namespace to simulate a
		// silent relay failure.
		const rules = `
add table inet mesh_blackout
add chain inet mesh_blackout drop_input { type filter hook input priority -10; policy accept; }
add chain inet mesh_blackout drop_output { type filter hook output priority -10; policy accept; }
add rule inet mesh_blackout drop_input udp dport 10000 drop
add rule inet mesh_blackout drop_output udp sport 10000 drop
add rule inet mesh_blackout drop_input tcp dport 10000 drop
add rule inet mesh_blackout drop_output tcp sport 10000 drop
`
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(primary.command.Process.Pid), "-n", "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		before := time.Now()
		out, err := cmd.CombinedOutput()
		if err != nil {
			err = fmt.Errorf("apply blackout: %w: %s", err, out)
		}
		return blackout{before: before, after: time.Now(), err: err}
	}
	cuts := make(chan blackout, 1)
	detected := make(chan time.Time, 1)
	if cold {
		cuts <- cut()
		backup.start(t, 3)
	} else {
		go func() {
			time.Sleep(45 * time.Millisecond)
			b := cut()
			cuts <- b
			if b.err == nil {
				detected <- waitMeshHopDown(t.Context(), source.socket)
			}
		}()
	}
	var b blackout
	var firstReply, until time.Time
	maxGap := time.Duration(0)
	for {
		time.Sleep(20 * time.Millisecond)
		now := echo()
		maxGap = max(maxGap, now.Sub(lastReply))
		lastReply = now
		if b.before.IsZero() {
			select {
			case b = <-cuts:
				if b.err != nil {
					t.Fatal(b.err)
				}
				until = b.after.Add(time.Second)
			default:
			}
		}
		if !b.before.IsZero() && now.After(b.after) && firstReply.IsZero() {
			firstReply = now
		}
		if !until.IsZero() && now.After(until) {
			break
		}
	}
	if !cold {
		select {
		case down := <-detected:
			if down.IsZero() {
				t.Fatal("source did not remove the failed relay link")
			}
			t.Logf("active link excluded after %s", down.Sub(b.before))
		case <-time.After(3 * time.Second):
			t.Fatal("missing link failure observation")
		}
	}
	t.Logf("blackout applied in %s, application resumed after %s, largest TCP reply gap %s",
		b.after.Sub(b.before), firstReply.Sub(b.before), maxGap)
	if !cold && maxGap > 1500*time.Millisecond {
		t.Fatalf("prepared failover exceeded the application pause budget: %s", maxGap)
	}
	assertPath(3)
}

// Local links come up before their advertisements reach both endpoints.
// Require the complete backup path while the primary is still selected.
func waitMeshBackup(t *testing.T, source, target *cliHost) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ready := func(h *cliHost, local, peer uint8) bool {
		reply, err := ctl.Call(ctx, h.socket, ctl.Request{Op: ctl.RoutePlanOp, Target: strconv.Itoa(int(peer))}, nil)
		plan := reply.RoutePlan
		return err == nil && plan != nil && plan.Local.NextHop == 2 && plan.Forward[3] == peer && plan.Backward[3] == local
	}
	for ctx.Err() == nil {
		if ready(source, 1, 4) && ready(target, 4, 1) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("both ends did not converge on the primary route with the backup available")
}

func waitMeshHopDown(parent context.Context, socket string) time.Time {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		reply, err := ctl.Call(ctx, socket, ctl.Request{Op: ctl.StatusOp, Target: "2"}, nil)
		if err == nil && reply.Status != nil && len(reply.Status.Peers) == 1 && reply.Status.Peers[0].UsableLinks == 0 {
			return time.Now()
		}
		time.Sleep(20 * time.Millisecond)
	}
	return time.Time{}
}
