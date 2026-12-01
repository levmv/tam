//go:build linux && integration

package integration

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/testnet"
)

func TestIPv4ExitForwardsAuthorizedTraffic(t *testing.T) {
	if !isolated(t) {
		return
	}
	ctx := t.Context()
	f, err := testnet.New([32]byte{23}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Functions.Exit = true
	exit := f.Source.Nodes[0].Identity.Ref()
	f.Source.Rules = nil
	for _, peer := range f.Source.Nodes[1:] {
		caller := peer.Identity.Ref()
		f.Source.Rules = append(f.Source.Rules, roster.Rule{
			Source: roster.Selector{Kind: "node", Node: &caller}, Destination: roster.Selector{Kind: "node", Node: &exit},
			Rights: roster.Rights{Exit: true},
		})
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	document, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	local, err := rostersync.OpenLocal(document, f.Service, f.Nodes[0])
	if err != nil || local.Err != nil {
		t.Fatal(err, local)
	}

	upstream := startHost(t, t.TempDir(), 4)
	runIP(t, "link", "add", "wan", "type", "veth", "peer", "name", "edge")
	runIP(t, "link", "set", "edge", "netns", strconv.Itoa(upstream.command.Process.Pid))
	runIP(t, "addr", "add", "192.0.2.1/24", "dev", "wan")
	runIP(t, "link", "set", "wan", "up")
	inHost(t, upstream, "ip", "addr", "add", "192.0.2.2/24", "dev", "edge")
	inHost(t, upstream, "ip", "link", "set", "edge", "up")
	inHost(t, upstream, "ip", "link", "set", "lo", "up")
	public := netip.MustParseAddr("45.1.2.2")
	localPublic := netip.MustParseAddr("45.1.2.3")
	inHost(t, upstream, "ip", "addr", "add", public.String()+"/32", "dev", "lo")
	runIP(t, "addr", "add", localPublic.String()+"/32", "dev", "wan")
	localService, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(localPublic, 54321)))
	if err != nil {
		t.Fatal(err)
	}
	defer localService.Close()
	runIP(t, "route", "add", "default", "via", "192.0.2.2")
	for _, address := range []string{public.String(), "192.0.2.2"} {
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: net.JoinHostPort(address, "54321")}); r.Error != "" {
			t.Fatal(r)
		}
	}
	if r := upstream.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: net.JoinHostPort(public.String(), "54321")}); r.Error != "" {
		t.Fatal(r)
	}
	forwarding, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(forwarding)) != "1" {
		if out, err := exec.CommandContext(ctx, "sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput(); err != nil {
			t.Fatalf("enable forwarding in test namespace: %v: %s", err, out)
		}
	}
	if strings.TrimSpace(hostOutput(t, upstream, "sysctl", "-n", "net.ipv4.ip_forward")) != "1" {
		inHost(t, upstream, "sysctl", "-w", "net.ipv4.ip_forward=1")
	}
	behindRouter := netip.MustParseAddr("45.1.2.5")
	inHost(t, upstream, "ip", "link", "add", "outside", "type", "dummy")
	inHost(t, upstream, "ip", "link", "set", "outside", "up")
	inHost(t, upstream, "ip", "route", "add", behindRouter.String()+"/32", "dev", "outside")
	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}
	c := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0", IPv4Exit: true,
		IPv4Routes: []netip.Prefix{netip.MustParsePrefix("45.1.2.0/24")},
		ExitBudget: netpolicy.ExitBudget{
			Peer:    netpolicy.ExitQuota{Active: 128, BytesPerSecond: 1_000_000},
			Gateway: netpolicy.ExitQuota{Active: 256, BytesPerSecond: 2_000_000},
		}}
	generation, err := netpolicy.Apply(ctx, c, local.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Configure(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if _, err := netpolicy.Fingerprint(ctx, generation); err != nil {
		t.Fatal("verify exit filters", err)
	}
	output, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", netpolicy.Table).CombinedOutput()
	if err != nil {
		t.Fatalf("list exit filters: %v: %s", err, output)
	}
	rules := string(output)
	for _, name := range []string{"exit_limit_bytes", "exit_limit_active"} {
		if !strings.Contains(rules, name) {
			t.Fatalf("missing enabled budget stage %s", name)
		}
	}
	for _, name := range []string{"exit_limit_new", "exit_limit_packets", "exit_peer_new_", "exit_peer_packets_",
		"exit_total_new", "exit_total_packets"} {
		if strings.Contains(rules, name) {
			t.Fatalf("disabled budget stage installed %s", name)
		}
	}
	first, _ := f.Service.Address(2, false, false)
	second, _ := f.Service.Address(3, false, false)
	// A local application would use the explicit route. Forwarded traffic
	// must stop when main has no route, rather than enter TUN again.
	if out, err := exec.CommandContext(ctx, "ip", "route", "get", public.String()).CombinedOutput(); err != nil || !strings.Contains(string(out), "dev tam0 ") {
		t.Fatalf("explicit route was not selected for local output: %v: %s", err, out)
	}
	runIP(t, "route", "del", "default", "via", "192.0.2.2")
	lookup := exec.CommandContext(ctx, "ip", "route", "get", public.String(), "from", first.String(), "iif", "tam0")
	lookup.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := lookup.CombinedOutput(); err == nil || !strings.Contains(string(out), "Network is unreachable") {
		t.Fatalf("exit lookup did not stop when main lacked a route: %v: %s", err, out)
	}
	runIP(t, "route", "add", "default", "via", "192.0.2.2")

	readTun := func() ([]byte, error) {
		var reply [1280]byte
		n, err := tun.Read(reply[:])
		return reply[:n], err
	}
	exchange := func(packet []byte) ([]byte, error) {
		t.Helper()
		if err := tun.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
			t.Fatal(err)
		}
		if _, err := tun.Write(packet); err != nil {
			t.Fatal(err)
		}
		return readTun()
	}
	probe := func(source, destination netip.Addr, wantReply bool) {
		t.Helper()
		packet := testnet.UDPPacket(source, destination, 64)
		reply, err := exchange(packet)
		if !wantReply {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("unexpected reply to %s -> %s: %x, %v", source, destination, reply, err)
			}
			return
		}
		addresses, ok := ipcheck.Check(reply)
		if err != nil || !ok || addresses.Source != destination || addresses.Destination != source || len(reply) < 28 || !bytes.Equal(reply[28:], packet[28:]) {
			t.Fatalf("unexpected exit reply to %s -> %s: %v, %x", source, destination, err, reply)
		}
	}
	probe(first, public, true)
	probe(second, public, true)
	for id, source := range map[int]netip.Addr{2: first, 3: second} {
		mark := fmt.Sprintf("%d/%d", netpolicy.ExitAuthorizationMark|id, netpolicy.ExitAuthorizationMask|0xff)
		command := exec.CommandContext(ctx, "conntrack", "-L", "-f", "ipv4", "--mark", mark)
		flows, err := command.Output()
		if err != nil || !strings.Contains(string(flows), "src="+source.String()+" ") {
			t.Fatalf("exit flow lacks node %d's mark: %v: %s", id, err, flows)
		}
	}
	echo := testnet.UDPPacket(first, public, 64)
	echo[9] = 1
	clear(echo[20:])
	echo[20] = 8
	binary.BigEndian.PutUint16(echo[22:24], testnet.PacketChecksum(echo[20:]))
	updateIPv4Checksum(echo)
	if reply, err := exchange(echo); err != nil || len(reply) < 28 || reply[9] != 1 || reply[20] != 0 {
		t.Fatalf("Echo Request did not receive Echo Reply: %v: %x", err, reply)
	}
	closedPort := testnet.UDPPacket(first, public, 64)
	binary.BigEndian.PutUint16(closedPort[22:24], 54322)
	clear(closedPort[26:28]) // The UDP checksum is optional for this IPv4 fixture.
	reply, err := exchange(closedPort)
	d, ok := ipcheck.Inspect(reply)
	if err != nil || !ok || d.Destination != first || d.QuotedDestination != public || reply[20] != 3 || reply[21] != 3 {
		t.Fatalf("ICMP Port Unreachable did not survive NAT: %v: %x", err, reply)
	}
	for _, tc := range []struct {
		target netip.Addr
		ttl    byte
	}{{behindRouter, 2}, {public, 1}} {
		hopLimit := testnet.UDPPacket(first, tc.target, 64)
		hopLimit[8] = tc.ttl
		updateIPv4Checksum(hopLimit)
		reply, err := exchange(hopLimit)
		d, ok := ipcheck.Inspect(reply)
		if err != nil || !ok || d.Destination != first || d.QuotedDestination != tc.target || d.Source == tc.target || reply[20] != 11 {
			t.Fatalf("Time Exceeded for %s (TTL %d): %v: %x", tc.target, tc.ttl, err, reply)
		}
	}
	probe(first, localPublic, false)
	if err := localService.SetReadDeadline(time.Now().Add(exchangeTimeout / 10)); err != nil {
		t.Fatal(err)
	}
	var data [128]byte
	if _, _, err := localService.ReadFromUDP(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("exit request reached a local service: %v", err)
	}
	probe(first, netip.MustParseAddr("192.0.2.2"), false)
	redirect := exec.CommandContext(ctx, "nft", "-f", "-")
	redirect.Stdin = strings.NewReader(`
table ip redirect_exit_test {
  chain ingress {
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr 45.1.2.4 udp dport 54321 dnat to 192.0.2.2
  }
}`)
	if out, err := redirect.CombinedOutput(); err != nil {
		t.Fatalf("install test DNAT: %v: %s", err, out)
	}
	probe(first, netip.MustParseAddr("45.1.2.4"), false)
	exitMarks := strconv.Itoa(netpolicy.ExitAuthorizationMark) + "/" + strconv.FormatUint(netpolicy.ExitAuthorizationMask, 10)
	command := exec.CommandContext(ctx, "conntrack", "-L", "-f", "ipv4", "--mark", exitMarks)
	flows, err := command.Output()
	if err != nil || strings.Contains(string(flows), "dst=45.1.2.4 ") {
		t.Fatalf("DNAT created an exit connection: %v: %s", err, flows)
	}

	next := *local.Policy
	next.View.Inbound = local.Policy.View.Inbound[1:]
	if _, err := netpolicy.Apply(ctx, c, &next); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Cleanup(ctx, c, rostersync.PolicyChange{Before: local.Policy, After: &next}, false, nil, false); err != nil {
		t.Fatal(err)
	}
	command = exec.CommandContext(ctx, "conntrack", "-L", "-f", "ipv4", "--mark", exitMarks)
	flows, err = command.Output()
	if err != nil || strings.Contains(string(flows), "src="+first.String()+" ") ||
		!strings.Contains(string(flows), "src="+second.String()+" ") || !strings.Contains(string(flows), "dst=192.0.2.1 ") {
		t.Fatalf("exit flows after revocation: %v: %s", err, flows)
	}
	probe(first, public, false)
	probe(second, public, true)
	// A bare ACK does not acquire the exit mark even with loose tracking.
	if reply, err := exchange(exitTCPPacket(second, public, 0x10, 0, 0, nil)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("bare TCP ACK passed: %v: %x", err, reply)
	}
	reply, err = exchange(exitTCPPacket(second, public, 2, 0, 0, nil))
	if err != nil || len(reply) < 40 || reply[9] != 6 || reply[33]&0x12 != 0x12 {
		t.Fatalf("TCP SYN did not receive SYN-ACK: %v: %x", err, reply)
	}
	nextServerSequence := binary.BigEndian.Uint32(reply[24:28]) + 1
	payload := []byte("payload through the exit")
	reply, err = exchange(exitTCPPacket(second, public, 0x18, 1, nextServerSequence, payload))
	for {
		d, ok := ipcheck.Check(reply)
		if err != nil || !ok || d.Source != public || d.Destination != second || reply[9] != 6 {
			t.Fatalf("TCP data did not reach the client: %v: %x", err, reply)
		}
		ipHeader := int(reply[0]&15) * 4
		tcpHeader := int(reply[ipHeader+12]>>4) * 4
		if data := reply[ipHeader+tcpHeader:]; len(data) != 0 {
			if !bytes.Equal(data, payload) {
				t.Fatalf("TCP payload changed: %q", data)
			}
			break
		}
		reply, err = readTun()
	}
	// Lower the connection cap and open one tracked UDP flow from node 3.
	c.ExitBudget.Peer = netpolicy.ExitQuota{Active: 1}
	c.ExitBudget.Gateway = netpolicy.ExitQuota{Active: 2}
	if _, err := netpolicy.Apply(ctx, c, &next); err != nil {
		t.Fatal(err)
	}
	probe(second, public, true)
	opening := testnet.UDPPacket(second, public, 64)
	binary.BigEndian.PutUint16(opening[20:22], 41001)
	clear(opening[26:28])
	if reply, err := exchange(opening); err != nil || len(reply) < 28 || reply[9] != 1 || reply[20] != 3 || reply[21] != 13 {
		t.Fatalf("connection quota did not reject a new flow: %v: %x", err, reply)
	}
	// Keep the admitted flow and use up the newly installed bandwidth bucket.
	c.ExitBudget.Gateway.BytesPerSecond = 1
	if _, err := netpolicy.Apply(ctx, c, &next); err != nil {
		t.Fatal(err)
	}
	dataPacket := testnet.UDPPacket(second, public, 1200)
	for range 8 {
		if _, err := tun.Write(dataPacket); err != nil {
			t.Fatal(err)
		}
	}
	for until := time.Now().Add(time.Second); ; {
		got, err := netpolicy.ReadExitRejections(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) == 2 && got[0].NodeID == 3 && got[0].Reason == "active_connections" && got[0].Packets == 1 &&
			got[1].NodeID == 3 && got[1].Reason == "bandwidth" && got[1].Packets > 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("wrong exit quota counters: %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	c.IPv4Exit = false
	if _, err := netpolicy.Apply(ctx, c, &next); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Configure(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
}

func updateIPv4Checksum(raw []byte) {
	clear(raw[10:12])
	binary.BigEndian.PutUint16(raw[10:12], testnet.PacketChecksum(raw[:20]))
}

func exitTCPPacket(source, destination netip.Addr, flags byte, seq, ack uint32, payload []byte) []byte {
	raw := testnet.UDPPacket(source, destination, 40+len(payload))
	raw[9] = 6
	binary.BigEndian.PutUint32(raw[24:28], seq)
	binary.BigEndian.PutUint32(raw[28:32], ack)
	raw[32], raw[33] = 5<<4, flags
	binary.BigEndian.PutUint16(raw[34:36], 4096)
	copy(raw[40:], payload)
	var pseudoHeader = [4]byte{0, 6, 0, 0}
	binary.BigEndian.PutUint16(pseudoHeader[2:], uint16(len(raw)-20))
	binary.BigEndian.PutUint16(raw[36:38], testnet.PacketChecksum(raw[12:20], pseudoHeader[:], raw[20:]))
	updateIPv4Checksum(raw)
	return raw
}

func TestIPv6ExitForwardsAuthorizedTraffic(t *testing.T) {
	if !isolated(t) {
		return
	}
	ctx := t.Context()
	f, err := testnet.New([32]byte{24}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Functions = roster.Functions{Exit: true, ExitIPv6: true}
	exit := f.Source.Nodes[0].Identity.Ref()
	f.Source.Rules = nil
	for _, peer := range f.Source.Nodes[1:] {
		caller := peer.Identity.Ref()
		f.Source.Rules = append(f.Source.Rules, roster.Rule{
			Source: roster.Selector{Kind: "node", Node: &caller}, Destination: roster.Selector{Kind: "node", Node: &exit},
			Rights: roster.Rights{Exit: true},
		})
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	document, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	local, err := rostersync.OpenLocal(document, f.Service, f.Nodes[0])
	if err != nil || local.Err != nil {
		t.Fatal(err, local)
	}

	upstream := startHost(t, t.TempDir(), 4)
	runIP(t, "link", "add", "wan", "type", "veth", "peer", "name", "edge")
	runIP(t, "link", "set", "edge", "netns", strconv.Itoa(upstream.command.Process.Pid))
	runIP(t, "-6", "addr", "add", "2606:4700:dead:1::1/64", "dev", "wan", "nodad")
	runIP(t, "link", "set", "wan", "up")
	inHost(t, upstream, "ip", "-6", "addr", "add", "2606:4700:dead:1::2/64", "dev", "edge", "nodad")
	inHost(t, upstream, "ip", "link", "set", "edge", "up")
	inHost(t, upstream, "ip", "link", "set", "lo", "up")

	public := netip.MustParseAddr("2606:4700:dead:2::2")
	localPublic := netip.MustParseAddr("2606:4700:dead:2::3")
	nonPublic := netip.MustParseAddr("2001:db8::2")
	behindRouter := netip.MustParseAddr("2606:4700:dead:2::5")
	inHost(t, upstream, "ip", "-6", "addr", "add", public.String()+"/128", "dev", "lo", "nodad")
	inHost(t, upstream, "ip", "-6", "addr", "add", nonPublic.String()+"/128", "dev", "lo", "nodad")
	runIP(t, "-6", "addr", "add", localPublic.String()+"/128", "dev", "wan", "nodad")
	localService, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(localPublic, 54321)))
	if err != nil {
		t.Fatal(err)
	}
	defer localService.Close()
	runIP(t, "-6", "route", "add", "default", "via", "2606:4700:dead:1::2", "dev", "wan", "src", "2606:4700:dead:1::1")
	for _, address := range []netip.Addr{public, nonPublic} {
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: net.JoinHostPort(address.String(), "54321")}); r.Error != "" {
			t.Fatal(r)
		}
	}
	if r := upstream.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: net.JoinHostPort(public.String(), "54321")}); r.Error != "" {
		t.Fatal(r)
	}
	inHost(t, upstream, "ip", "link", "add", "outside", "type", "dummy")
	inHost(t, upstream, "ip", "link", "set", "outside", "up")
	inHost(t, upstream, "ip", "-6", "route", "add", behindRouter.String()+"/128", "dev", "outside")

	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}
	c := netpolicy.Config{
		Service: f.Service, SelfID: 1, Interface: "tam0", IPv6Exit: true,
		ExitBudget: netpolicy.ExitBudget{
			Peer:    netpolicy.ExitQuota{Active: 128, BytesPerSecond: 1_000_000},
			Gateway: netpolicy.ExitQuota{Active: 256, BytesPerSecond: 2_000_000},
		},
	}

	// Verify IPv6 forwarding disabled fails closed with KernelConflict.
	forwarding, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/forwarding")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(forwarding)) != "1" {
		if _, err := netpolicy.Apply(ctx, c, local.Policy); !errors.Is(err, netpolicy.ErrConflict) || !strings.Contains(err.Error(), "IPv6 forwarding is disabled") {
			t.Fatalf("Apply with IPv6 forwarding disabled = %v, want ErrConflict(IPv6 forwarding is disabled)", err)
		}
		if out, err := exec.CommandContext(ctx, "sysctl", "-w", "net.ipv6.conf.all.forwarding=1").CombinedOutput(); err != nil {
			t.Skipf("IPv6 forwarding cannot be enabled in this test namespace: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	if strings.TrimSpace(hostOutput(t, upstream, "sysctl", "-n", "net.ipv6.conf.all.forwarding")) != "1" {
		cmd := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(upstream.command.Process.Pid), "-n", "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("IPv6 forwarding cannot be enabled in upstream test namespace: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}

	generation, err := netpolicy.Apply(ctx, c, local.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Configure(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if _, err := netpolicy.Fingerprint(ctx, generation); err != nil {
		t.Fatal("verify ipv6 exit filters", err)
	}

	first, _ := f.Service.Address(2, true, false)
	second, _ := f.Service.Address(3, true, false)

	// Forwarded IPv6 traffic from tam0 must stop with unreachable when main lacks a route.
	runIP(t, "-6", "route", "del", "default", "via", "2606:4700:dead:1::2", "dev", "wan")
	lookup := exec.CommandContext(ctx, "ip", "-6", "route", "get", public.String(), "from", first.String(), "iif", "tam0")
	lookup.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := lookup.CombinedOutput(); err == nil || !strings.Contains(string(out), "Network is unreachable") {
		t.Fatalf("IPv6 exit lookup did not stop when main lacked a route: %v: %s", err, out)
	}
	runIP(t, "-6", "route", "add", "default", "via", "2606:4700:dead:1::2", "dev", "wan", "src", "2606:4700:dead:1::1")

	readTun := func() ([]byte, error) {
		var reply [1280]byte
		n, err := tun.Read(reply[:])
		return reply[:n], err
	}
	exchange := func(packet []byte) ([]byte, error) {
		t.Helper()
		if err := tun.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
			t.Fatal(err)
		}
		if _, err := tun.Write(packet); err != nil {
			t.Fatal(err)
		}
		return readTun()
	}
	probe := func(source, destination netip.Addr, wantReply bool) {
		t.Helper()
		packet := testnet.UDPPacket(source, destination, 64)
		reply, err := exchange(packet)
		if !wantReply {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("unexpected IPv6 reply to %s -> %s: %x, %v", source, destination, reply, err)
			}
			return
		}
		addresses, ok := ipcheck.Check(reply)
		if err != nil || !ok || addresses.Source != destination || addresses.Destination != source || len(reply) < 48 || !bytes.Equal(reply[48:], packet[48:]) {
			t.Fatalf("unexpected IPv6 exit reply to %s -> %s: %v, %x", source, destination, err, reply)
		}
	}

	probe(first, public, true)
	probe(second, public, true)
	for id, source := range map[int]netip.Addr{2: first, 3: second} {
		mark := fmt.Sprintf("%d/%d", netpolicy.ExitAuthorizationMark|id, netpolicy.ExitAuthorizationMask|0xff)
		flows, err := exec.CommandContext(ctx, "conntrack", "-L", "-f", "ipv6", "--mark", mark).Output()
		if err != nil || !strings.Contains(string(flows), "src="+source.String()+" ") {
			t.Fatalf("IPv6 exit flow lacks node %d's mark: %v: %s", id, err, flows)
		}
	}

	// ICMPv6 Echo Request -> Echo Reply.
	if reply, err := exchange(exitICMPv6Echo(first, public)); err != nil || len(reply) < 48 || reply[6] != 58 || reply[40] != 129 || reply[41] != 0 {
		t.Fatalf("ICMPv6 Echo Request did not receive Echo Reply: %v: %x", err, reply)
	}

	// Closed UDP port -> ICMPv6 Port Unreachable (Type 1, Code 4) must survive NAT66.
	closedPort := exitIPv6UDPPacket(first, public, 12345, 54322, 64)
	reply, err := exchange(closedPort)
	d, ok := ipcheck.Inspect(reply)
	if err != nil || !ok || d.Destination != first || d.QuotedDestination != public || reply[6] != 58 || reply[40] != 1 || reply[41] != 4 {
		t.Fatalf("ICMPv6 Port Unreachable did not survive NAT66: %v: %x", err, reply)
	}

	// Hop Limit exceeded at exit router (hop limit 1) and intermediate router (hop limit 2).
	for _, tc := range []struct {
		target   netip.Addr
		hopLimit byte
	}{{behindRouter, 2}, {public, 1}} {
		packet := testnet.UDPPacket(first, tc.target, 64)
		packet[7] = tc.hopLimit
		reply, err := exchange(packet)
		d, ok := ipcheck.Inspect(reply)
		if err != nil || !ok || d.Destination != first || d.QuotedDestination != tc.target || d.Source == tc.target || reply[6] != 58 || reply[40] != 3 {
			t.Fatalf("ICMPv6 Time Exceeded for %s (hop limit %d): %v: %x", tc.target, tc.hopLimit, err, reply)
		}
	}

	// Local WAN public IPv6 and non-public IPv6 (RFC 3849) must be rejected.
	probe(first, localPublic, false)
	if err := localService.SetReadDeadline(time.Now().Add(exchangeTimeout / 10)); err != nil {
		t.Fatal(err)
	}
	var data [128]byte
	if _, _, err := localService.ReadFromUDP(data[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("IPv6 exit request reached a local WAN service: %v", err)
	}
	probe(first, nonPublic, false)

	// IPv6 TCP: bare ACK rejected, SYN receives SYN-ACK with MSS clamped to <= 1220, data echoes.
	if reply, err := exchange(exitTCP6Packet(second, public, 0x10, 0, 0, 0, nil)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("bare IPv6 TCP ACK passed: %v: %x", err, reply)
	}
	reply, err = exchange(exitTCP6Packet(second, public, 2, 0, 0, 1440, nil))
	if err != nil || len(reply) < 60 || reply[6] != 6 || reply[53]&0x12 != 0x12 {
		t.Fatalf("IPv6 TCP SYN did not receive SYN-ACK: %v: %x", err, reply)
	}
	if mss, ok := parseTCPMSS(reply[40:]); !ok || mss > 1220 {
		t.Fatalf("IPv6 SYN-ACK MSS was not clamped to <= 1220: ok=%t mss=%d", ok, mss)
	}
	nextServerSeq := binary.BigEndian.Uint32(reply[44:48]) + 1
	payload := []byte("ipv6 payload through the exit")
	reply, err = exchange(exitTCP6Packet(second, public, 0x18, 1, nextServerSeq, 0, payload))
	for {
		d, ok := ipcheck.Check(reply)
		if err != nil || !ok || d.Source != public || d.Destination != second || reply[6] != 6 {
			t.Fatalf("IPv6 TCP data did not reach the client: %v: %x", err, reply)
		}
		tcpHeader := int(reply[52]>>4) * 4
		if body := reply[40+tcpHeader:]; len(body) != 0 {
			if !bytes.Equal(body, payload) {
				t.Fatalf("IPv6 TCP payload changed: %q", body)
			}
			break
		}
		reply, err = readTun()
	}

	// Revoking node 2 removes only node 2's IPv6 conntrack entries.
	exitMarks := strconv.Itoa(netpolicy.ExitAuthorizationMark) + "/" + strconv.FormatUint(netpolicy.ExitAuthorizationMask, 10)
	next := *local.Policy
	next.View.Inbound = local.Policy.View.Inbound[1:]
	if _, err := netpolicy.Apply(ctx, c, &next); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Cleanup(ctx, c, rostersync.PolicyChange{Before: local.Policy, After: &next}, false, nil, false); err != nil {
		t.Fatal(err)
	}
	flows, err := exec.CommandContext(ctx, "conntrack", "-L", "-f", "ipv6", "--mark", exitMarks).Output()
	if err != nil || strings.Contains(string(flows), "src="+first.String()+" ") || !strings.Contains(string(flows), "src="+second.String()+" ") {
		t.Fatalf("IPv6 exit flows after node 2 revocation: %v: %s", err, flows)
	}
	probe(first, public, false)
	probe(second, public, true)

	// Disabling ExitIPv6 in the roster removes node 3's IPv6 conntrack entries too.
	noV6 := next
	noV6.View.Self.Functions.ExitIPv6 = false
	c.IPv6Exit = false
	if _, err := netpolicy.Apply(ctx, c, &noV6); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Cleanup(ctx, c, rostersync.PolicyChange{Before: &next, After: &noV6}, false, nil, false); err != nil {
		t.Fatal(err)
	}
	flows, err = exec.CommandContext(ctx, "conntrack", "-L", "-f", "ipv6", "--mark", exitMarks).Output()
	if err != nil || strings.Contains(string(flows), "src="+second.String()+" ") {
		t.Fatalf("IPv6 exit flows survived disabling ExitIPv6: %v: %s", err, flows)
	}
	if err := netpolicy.Configure(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
}

func exitIPv6UDPPacket(source, destination netip.Addr, sport, dport uint16, size int) []byte {
	raw := testnet.UDPPacket(source, destination, size)
	udp := raw[40:]
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	clear(udp[6:8])
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[:4], uint32(len(udp)))
	pseudo[7] = 17
	csum := testnet.PacketChecksum(raw[8:40], pseudo[:], udp)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], csum)
	return raw
}

func exitICMPv6Echo(source, destination netip.Addr) []byte {
	raw := testnet.UDPPacket(source, destination, 64)
	raw[6] = 58
	icmp := raw[40:]
	clear(icmp)
	icmp[0] = 128
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[:4], uint32(len(icmp)))
	pseudo[7] = 58
	binary.BigEndian.PutUint16(icmp[2:4], testnet.PacketChecksum(raw[8:40], pseudo[:], icmp))
	return raw
}

func exitTCP6Packet(source, destination netip.Addr, flags byte, seq, ack uint32, mss uint16, payload []byte) []byte {
	tcpLen := 20
	if mss != 0 {
		tcpLen = 24
	}
	raw := testnet.UDPPacket(source, destination, 40+tcpLen+len(payload))
	raw[6] = 6
	tcp := raw[40:]
	clear(tcp)
	binary.BigEndian.PutUint16(tcp[0:2], 12345)
	binary.BigEndian.PutUint16(tcp[2:4], 54321)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12], tcp[13] = byte(tcpLen/4)<<4, flags
	binary.BigEndian.PutUint16(tcp[14:16], 4096)
	if mss != 0 {
		tcp[20], tcp[21] = 2, 4
		binary.BigEndian.PutUint16(tcp[22:24], mss)
	}
	copy(tcp[tcpLen:], payload)
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[:4], uint32(len(tcp)))
	pseudo[7] = 6
	binary.BigEndian.PutUint16(tcp[16:18], testnet.PacketChecksum(raw[8:40], pseudo[:], tcp))
	return raw
}

func parseTCPMSS(tcp []byte) (uint16, bool) {
	if len(tcp) < 20 {
		return 0, false
	}
	headerLen := int(tcp[12]>>4) * 4
	if headerLen < 20 || headerLen > len(tcp) {
		return 0, false
	}
	for opt := tcp[20:headerLen]; len(opt) > 0; {
		switch opt[0] {
		case 0:
			return 0, false
		case 1:
			opt = opt[1:]
		case 2:
			if len(opt) < 4 || opt[1] != 4 {
				return 0, false
			}
			return binary.BigEndian.Uint16(opt[2:4]), true
		default:
			if len(opt) < 2 || opt[1] < 2 || int(opt[1]) > len(opt) {
				return 0, false
			}
			opt = opt[opt[1]:]
		}
	}
	return 0, false
}
