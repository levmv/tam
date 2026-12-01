//go:build linux && integration

package integration

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/rostersync"
	"tam/internal/testnet"
)

func TestVPNKernelRouting(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, policy := fixturePolicy(t)
	upstream := startHost(t, t.TempDir(), 2)
	client := startHost(t, t.TempDir(), 3)
	link := func(host *testHost, iface, here, there string) {
		t.Helper()
		runIP(t, "link", "add", iface, "type", "veth", "peer", "name", "edge")
		runIP(t, "link", "set", "edge", "netns", strconv.Itoa(host.command.Process.Pid))
		runIP(t, "link", "set", iface, "up")
		runIP(t, "addr", "add", here, "dev", iface)
		inHost(t, host, "ip", "link", "set", "lo", "up")
		inHost(t, host, "ip", "link", "set", "edge", "up")
		inHost(t, host, "ip", "addr", "add", there, "dev", "edge")
	}
	link(upstream, "wan", "192.0.2.1/24", "192.0.2.2/24")
	link(client, "lan", "198.51.100.1/24", "198.51.100.2/24")
	runIP(t, "addr", "add", "10.0.0.1/8", "dev", "wan")
	inHost(t, upstream, "ip", "addr", "add", "10.0.0.2/8", "dev", "edge")
	inHost(t, upstream, "ip", "addr", "add", "10.77.0.99/32", "dev", "edge")
	runIP(t, "route", "add", "default", "via", "192.0.2.2")
	runIP(t, "-6", "addr", "add", "2001:db8:1::1/64", "dev", "wan", "nodad")
	inHost(t, upstream, "ip", "-6", "addr", "add", "2001:db8:1::2/64", "dev", "edge", "nodad")
	runIP(t, "-6", "route", "add", "default", "via", "2001:db8:1::2")
	for _, iface := range []string{"wan", "lan"} {
		runIP(t, "-6", "addr", "add", "fe80::1/64", "dev", iface, "nodad")
	}
	for _, host := range []*testHost{upstream, client} {
		inHost(t, host, "ip", "-6", "addr", "add", "fe80::2/64", "dev", "edge", "nodad")
		if r := host.request(t, hostCommand{Operation: "listen", Network: "udp", Address: "[fe80::2%edge]:4242"}); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	inHost(t, client, "ip", "route", "add", "default", "via", "198.51.100.1")
	inHost(t, upstream, "ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.1")
	for _, setting := range [][2]string{{"ip_forward", "1\n"}, {"conf/all/rp_filter", "0\n"}, {"conf/wan/rp_filter", "2\n"}} {
		path := "/proc/sys/net/ipv4/" + setting[0]
		if current, err := os.ReadFile(path); err == nil && string(current) == setting[1] {
			continue
		}
		if err := os.WriteFile(path, []byte(setting[1]), 0); err != nil {
			t.Fatal(err)
		}
	}
	v4 := netip.MustParseAddrPort("45.120.2.9:4242")
	v6 := netip.MustParseAddrPort("[2001:db8:2::2]:4242")
	lan4 := netip.MustParseAddrPort("10.0.0.2:4242")
	lan6 := netip.MustParseAddrPort("[2001:db8:1::2]:4242")
	protected := netip.MustParseAddrPort("10.77.0.99:4242")
	dhcp := netip.AddrPortFrom(v4.Addr(), 67)
	localDHCP := netip.MustParseAddrPort("192.0.2.2:67")
	for _, endpoint := range []netip.AddrPort{v4, v6} {
		address := netip.PrefixFrom(endpoint.Addr(), endpoint.Addr().BitLen())
		inHost(t, upstream, "ip", "addr", "add", address.String(), "dev", "lo")
	}
	for _, endpoint := range []netip.AddrPort{v4, v6, lan4, lan6, protected, dhcp, localDHCP} {
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: endpoint.String()}); r.Error != "" {
			t.Fatal(r.Error)
		}
	}
	exchange := func(network string, endpoint netip.AddrPort, source net.Addr, mark int, want bool) {
		t.Helper()
		dial := net.Dialer{Timeout: exchangeTimeout, LocalAddr: source}
		if mark != 0 {
			dial.Control = func(_, _ string, raw syscall.RawConn) error {
				var optionErr error
				if err := raw.Control(func(fd uintptr) {
					optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
				}); err != nil {
					return err
				}
				return optionErr
			}
		}
		conn, err := dial.DialContext(t.Context(), network, endpoint.String())
		if err == nil {
			err = echoPayload(conn, "probe", exchangeTimeout)
			conn.Close()
		}
		if (err == nil) != want {
			t.Errorf("%s from %v to %s with mark %#x: want success=%t, got %v", network, source, endpoint, mark, want, err)
		}
	}
	probe := func(endpoint netip.AddrPort, mark int, want bool) {
		t.Helper()
		exchange("udp", endpoint, nil, mark, want)
	}
	for _, network := range []string{"udp", "tcp"} {
		for _, port := range []uint16{53, 853} {
			endpoint := netip.AddrPortFrom(lan4.Addr(), port)
			if r := upstream.request(t, hostCommand{Operation: "listen", Network: network, Address: endpoint.String()}); r.Error != "" {
				t.Fatal(r.Error)
			}
			exchange(network, endpoint, nil, 0, true)
		}
	}
	forwarded := func(want bool) {
		t.Helper()
		r := client.request(t, hostCommand{Operation: "exchange", Network: "udp", Address: v4.String()})
		if (r.Error == "") != want {
			t.Errorf("forwarded UDP: want success=%t, got %q", want, r.Error)
		}
	}
	probe(v4, 0, true)
	probe(v6, 0, true)
	probe(protected, 0, true)
	forwarded(true)
	c := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0", VPN: true}
	if err := netpolicy.InstallBootGuard(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	probe(v4, 0, false)
	probe(v4, linuxio.TransportMark, true)
	probe(lan4, 0, false)
	openTUN := func() (*os.File, int) {
		t.Helper()
		file, err := linuxio.OpenTUN("tam0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		iface, err := net.InterfaceByName("tam0")
		if err != nil {
			t.Fatal(err)
		}
		return file, iface.Index
	}
	tun, index := openTUN()
	snapshot, err := netpolicy.ResolveVPNLAN(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	wan, err := net.InterfaceByName("wan")
	if err != nil {
		t.Fatal(err)
	}
	leaseIP := netip.MustParseAddr("192.0.2.1")
	if err := snapshot.ResolveDHCP(t.Context(), c, []netpolicy.DHCPv4Lease{
		{Interface: wan.Name, Index: wan.Index, Address: leaseIP, Server: dhcp.Addr()},
		{Interface: wan.Name, Index: wan.Index, Address: leaseIP, Server: localDHCP.Addr()},
	}); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.DHCPv4) != 1 || snapshot.DHCPv4[0].Server != dhcp.Addr() {
		t.Fatalf("expected one exception for the off-link DHCP server, got %v, issues %v", snapshot.DHCPv4, snapshot.Issues)
	}
	c.VPNLAN, c.VPNDHCP = snapshot.LAN, snapshot.DHCPv4
	runIP(t, "link", "add", "tam-drop", "type", "dummy")
	if err := netpolicy.Configure(t.Context(), c, index); !errors.Is(err, netpolicy.ErrConflict) {
		t.Fatalf("configured a foreign fallback device: %v", err)
	}
	runIP(t, "link", "del", "tam-drop")
	if _, err := netpolicy.Apply(t.Context(), c, policy); err != nil {
		t.Fatal(err)
	}
	configure := func() {
		t.Helper()
		if err := netpolicy.Configure(t.Context(), c, index); err != nil {
			t.Fatal(err)
		}
		if err := netpolicy.CheckNetwork(t.Context(), c, index); err != nil {
			t.Fatal(err)
		}
	}
	configure()
	configure()
	runIP(t, "link", "set", "tam-drop", "down")
	if err := netpolicy.CheckNetwork(t.Context(), c, index); !errors.Is(err, netpolicy.ErrChanged) {
		t.Fatalf("missed the disabled fallback device: %v", err)
	}
	configure()
	if err := tun.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(v4))
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Write([]byte("to TUN"))
	source := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	conn.Close()
	self, _ := f.Service.Address(1, false, false)
	if err != nil || self != source {
		t.Fatalf("send UDP from mesh source %s: got %s, %v", self, source, err)
	}
	var packet [1280]byte
	if n, err := tun.Read(packet[:]); err != nil || n < 28 || netip.AddrFrom4([4]byte(packet[16:20])) != v4.Addr() {
		t.Fatalf("VPN IPv4 did not reach TUN: read %d bytes, %v", n, err)
	}
	runIP(t, "-6", "neigh", "flush", "dev", "wan")
	probe(lan4, 0, true)
	probe(lan6, 0, true)
	probe(netip.MustParseAddrPort("[fe80::2%wan]:4242"), 0, true)
	probe(netip.MustParseAddrPort("[fe80::2%lan]:4242"), 0, true)
	probe(protected, 0, false)
	for _, network := range []string{"udp", "tcp"} {
		for _, port := range []uint16{53, 853} {
			exchange(network, netip.AddrPortFrom(lan4.Addr(), port), nil, 0, false)
		}
	}
	dhcpClient := net.UDPAddrFromAddrPort(netip.AddrPortFrom(leaseIP, 68))
	exchange("udp4", dhcp, dhcpClient, 0, true)
	exchange("udp4", localDHCP, dhcpClient, 0, true)
	probe(dhcp, 0, false)
	c.VPNDHCP = nil
	if err := netpolicy.CheckNetwork(t.Context(), c, index); !errors.Is(err, netpolicy.ErrChanged) {
		t.Fatalf("missed the stale DHCP rule: %v", err)
	}
	if _, err := netpolicy.Apply(t.Context(), c, policy); err != nil {
		t.Fatal(err)
	}
	configure()
	exchange("udp4", dhcp, dhcpClient, 0, false)
	probe(v4, linuxio.TransportMark, true)
	probe(v6, 0, false)
	for _, family := range []string{"-4", "-6"} {
		runIP(t, family, "rule", "add", "pref", "20", "lookup", "main")
	}
	probe(v4, 0, false)
	probe(v6, 0, false)
	probe(protected, 0, false)
	forwarded(false)
	for _, family := range []string{"-4", "-6"} {
		runIP(t, family, "rule", "del", "pref", "20", "lookup", "main")
	}
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	probe(lan4, 0, true)
	// The route is a second barrier even with the test filters removed.
	cmd := exec.CommandContext(t.Context(), "nft", "delete", "table", "inet", netpolicy.Table)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("remove test filters: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "ip", "route", "get", v4.Addr().String()).CombinedOutput(); err != nil ||
		!strings.Contains(string(out), "dev tam-drop ") {
		t.Fatalf("missing fallback after TUN loss: %v: %s", err, out)
	}
	probe(v4, 0, false)
	probe(v6, 0, false)
	forwarded(false)
	probe(v4, linuxio.TransportMark, true)
	runIP(t, "link", "del", "tam-drop")
	probe(v4, 0, false)
	_, index = openTUN()
	if _, err := netpolicy.Apply(t.Context(), c, policy); err != nil {
		t.Fatal(err)
	}
	configure()
	c.VPN = false
	c.VPNLAN = nil
	configure()
	probe(v4, 0, false)
	if _, err := netpolicy.Apply(t.Context(), c, policy); err != nil {
		t.Fatal(err)
	}
	probe(v4, 0, true)
	probe(v6, 0, true)
	forwarded(true)
}

func TestVPNKernelIPv6RoutingAndConntrack(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, policy := fixturePolicy(t)
	upstream := startHost(t, t.TempDir(), 2)
	runIP(t, "link", "add", "wan", "type", "veth", "peer", "name", "edge")
	runIP(t, "link", "set", "edge", "netns", strconv.Itoa(upstream.command.Process.Pid))
	runIP(t, "link", "set", "lo", "up")
	runIP(t, "link", "set", "wan", "up")
	runIP(t, "addr", "add", "192.0.2.1/24", "dev", "wan")
	runIP(t, "-6", "addr", "add", "2606:4700:cafe:1::1/64", "dev", "wan", "nodad")
	runIP(t, "route", "add", "default", "via", "192.0.2.2")
	runIP(t, "-6", "route", "add", "default", "via", "2606:4700:cafe:1::2", "dev", "wan", "src", "2606:4700:cafe:1::1")

	inHost(t, upstream, "ip", "link", "set", "lo", "up")
	inHost(t, upstream, "ip", "link", "set", "edge", "up")
	inHost(t, upstream, "ip", "addr", "add", "192.0.2.2/24", "dev", "edge")
	inHost(t, upstream, "ip", "-6", "addr", "add", "2606:4700:cafe:1::2/64", "dev", "edge", "nodad")

	v4 := netip.MustParseAddrPort("45.120.2.9:4242")
	public6 := netip.MustParseAddrPort("[2606:4700:cafe:9::9]:4242")
	nonPublic6 := netip.MustParseAddrPort("[2001:db8:2::2]:4242")
	inHost(t, upstream, "ip", "addr", "add", v4.Addr().String()+"/32", "dev", "lo")
	inHost(t, upstream, "ip", "-6", "addr", "add", public6.Addr().String()+"/128", "dev", "lo", "nodad")
	inHost(t, upstream, "ip", "-6", "addr", "add", nonPublic6.Addr().String()+"/128", "dev", "lo", "nodad")
	for _, ep := range []netip.AddrPort{v4, public6, nonPublic6} {
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: ep.String()}); r.Error != "" {
			t.Fatal(r.Error)
		}
	}

	probeDirect := func(ep netip.AddrPort, want bool) {
		t.Helper()
		conn, err := net.DialTimeout("udp", ep.String(), exchangeTimeout)
		if err == nil {
			err = echoPayload(conn, "direct", exchangeTimeout)
			_ = conn.Close()
		}
		if (err == nil) != want {
			t.Fatalf("direct UDP to %s: want success=%t, got %v", ep, want, err)
		}
	}
	probeDirect(public6, true)

	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}

	c := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0", VPN: true, VPNIPv6: true}
	snapshot, err := netpolicy.ResolveVPNLAN(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	c.VPNLAN = snapshot.LAN
	applyAndConfigure := func() {
		t.Helper()
		gen, err := netpolicy.Apply(t.Context(), c, policy)
		if err != nil {
			t.Fatal(err)
		}
		if err := netpolicy.Configure(t.Context(), c, iface.Index); err != nil {
			t.Fatal(err)
		}
		if err := netpolicy.CheckNetwork(t.Context(), c, iface.Index); err != nil {
			t.Fatal(err)
		}
		if _, err := netpolicy.Fingerprint(t.Context(), gen); err != nil {
			t.Fatal(err)
		}
	}
	applyAndConfigure()
	applyAndConfigure()

	out, err := exec.CommandContext(t.Context(), "ip", "-6", "route", "show", "table", "17432").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "default dev tam0") || !strings.Contains(string(out), "unreachable default") {
		t.Fatalf("VPNIPv6 table missing tam0 or unreachable fallback: %v\n%s", err, out)
	}

	self4, _ := f.Service.Address(1, false, false)
	self6, _ := f.Service.Address(1, true, false)

	// Send IPv4 and IPv6 UDP requests through TUN and verify mesh source + ClientAuthorizationMark.
	if err := tun.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		t.Fatal(err)
	}
	conn4, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(v4))
	if err != nil {
		t.Fatal(err)
	}
	defer conn4.Close()
	if _, err := conn4.Write([]byte("v4-tun")); err != nil {
		t.Fatal(err)
	}
	var buf [1280]byte
	if n, err := tun.Read(buf[:]); err != nil || n < 28 || netip.AddrFrom4([4]byte(buf[12:16])) != self4 || netip.AddrFrom4([4]byte(buf[16:20])) != v4.Addr() {
		t.Fatalf("VPN IPv4 packet did not reach TUN: n=%d err=%v", n, err)
	}

	conn6, err := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(public6))
	if err != nil {
		t.Fatal(err)
	}
	defer conn6.Close()
	if src := conn6.LocalAddr().(*net.UDPAddr).AddrPort().Addr(); src != self6 {
		t.Fatalf("VPN IPv6 socket bound source %s, want %s", src, self6)
	}
	if _, err := conn6.Write([]byte("v6-tun")); err != nil {
		t.Fatal(err)
	}
	n, err := tun.Read(buf[:])
	if err != nil || n < 48 || buf[0]>>4 != 6 ||
		netip.AddrFrom16([16]byte(buf[8:24])) != self6 ||
		netip.AddrFrom16([16]byte(buf[24:40])) != public6.Addr() {
		t.Fatalf("VPN IPv6 packet did not reach TUN: n=%d err=%v", n, err)
	}
	reqPort := binary.BigEndian.Uint16(buf[40:42])

	// Verify real IPv6 conntrack carries ClientAuthorizationMark.
	markArg := strconv.Itoa(netpolicy.ClientAuthorizationMark)
	ctOut, err := exec.CommandContext(t.Context(), "conntrack", "-L", "-f", "ipv6", "-d", public6.Addr().String(), "--mark", markArg).Output()
	if err != nil || !strings.Contains(string(ctOut), "dst="+public6.Addr().String()) {
		t.Fatalf("IPv6 client flow missing ClientAuthorizationMark: %v: %s", err, ctOut)
	}

	// Inject a real IPv6 UDP reply back through TUN and verify the socket receives it.
	replyPkt := exitIPv6UDPPacket(public6.Addr(), self6, public6.Port(), reqPort, 48+len("v6-reply"))
	copy(replyPkt[48:], "v6-reply")
	// Recompute UDP checksum over the updated payload.
	clear(replyPkt[46:48])
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[:4], uint32(len(replyPkt)-40))
	pseudo[7] = 17
	csum := testnet.PacketChecksum(replyPkt[8:40], pseudo[:], replyPkt[40:])
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(replyPkt[46:48], csum)
	if _, err := tun.Write(replyPkt); err != nil {
		t.Fatal(err)
	}
	if err := conn6.SetReadDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		t.Fatal(err)
	}
	var got [64]byte
	rn, err := conn6.Read(got[:])
	if err != nil || string(got[:rn]) != "v6-reply" {
		t.Fatalf("socket did not receive IPv6 VPN reply from TUN: %q, %v", got[:rn], err)
	}

	// Non-public IPv6 (2001:db8::/32) must be rejected by client_route6 (never enter TUN).
	nonPubConn, err := net.DialUDP("udp6", nil, net.UDPAddrFromAddrPort(nonPublic6))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nonPubConn.Write([]byte("blocked"))
	_ = nonPubConn.Close()
	if err := tun.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := tun.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("non-public IPv6 entered TUN: %d bytes, %v", n, err)
	}

	// Live transition VPNIPv6 true -> false: CheckNetwork flags obsolete route,
	// Configure removes default dev tam0 cleanly, Cleanup removes only IPv6 conntrack,
	// and dialing public IPv6 fails immediately with ENETUNREACH.
	c.VPNIPv6 = false
	if err := netpolicy.CheckNetwork(t.Context(), c, iface.Index); !errors.Is(err, netpolicy.ErrChanged) {
		t.Fatalf("CheckNetwork did not detect obsolete IPv6 VPN route: %v", err)
	}
	if err := netpolicy.Cleanup(t.Context(), c, rostersync.PolicyChange{}, false, func(addr netip.Addr, _ uint8) bool {
		return addr.Is4()
	}, false); err != nil {
		t.Fatal(err)
	}
	ctOut, err = exec.CommandContext(t.Context(), "conntrack", "-L", "-f", "ipv6", "-d", public6.Addr().String(), "--mark", markArg).Output()
	if err != nil || strings.Contains(string(ctOut), "dst="+public6.Addr().String()) {
		t.Fatalf("Cleanup did not remove IPv6 client conntrack: %v: %s", err, ctOut)
	}
	ctOut4, err := exec.CommandContext(t.Context(), "conntrack", "-L", "-f", "ipv4", "-d", v4.Addr().String(), "--mark", markArg).Output()
	if err != nil || !strings.Contains(string(ctOut4), "dst="+v4.Addr().String()) {
		t.Fatalf("Cleanup removed IPv4 client conntrack when only IPv6 dropped: %v: %s", err, ctOut4)
	}
	applyAndConfigure()
	out, err = exec.CommandContext(t.Context(), "ip", "-6", "route", "show", "table", "17432").CombinedOutput()
	if err != nil || strings.Contains(string(out), "dev tam0") || !strings.Contains(string(out), "unreachable default") {
		t.Fatalf("VPNIPv6=false left default dev tam0 in table 17432: %v\n%s", err, out)
	}
	if _, err := net.DialTimeout("tcp6", public6.String(), exchangeTimeout); err == nil || (!errors.Is(err, unix.EHOSTUNREACH) && !errors.Is(err, unix.ENETUNREACH)) {
		t.Fatalf("IPv6 dial with VPNIPv6=false: want EHOSTUNREACH/ENETUNREACH, got %v", err)
	}

	// Switch back VPNIPv6 false -> true and verify restoration.
	c.VPNIPv6 = true
	applyAndConfigure()
	out, err = exec.CommandContext(t.Context(), "ip", "-6", "route", "show", "table", "17432").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "default dev tam0") {
		t.Fatalf("switching VPNIPv6 back on did not restore default dev tam0: %v\n%s", err, out)
	}

	// Turn VPN off: stale socket bound to self6 must NOT escape over wan, while fresh direct IPv6 works.
	if out, err := exec.CommandContext(t.Context(), "nft", "add", "table", "inet", "vpn_stale_v6_test").CombinedOutput(); err != nil {
		t.Fatalf("create stale-v6 counter table: %v\n%s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "nft", "add", "chain", "inet", "vpn_stale_v6_test", "uplink", "{ type filter hook postrouting priority 120; }").CombinedOutput(); err != nil {
		t.Fatalf("create stale-v6 counter chain: %v\n%s", err, out)
	}
	if out, err := exec.CommandContext(t.Context(), "nft", "add", "rule", "inet", "vpn_stale_v6_test", "uplink", "oifname", "wan", "ip6", "saddr", self6.String(), "counter").CombinedOutput(); err != nil {
		t.Fatalf("create stale-v6 counter rule: %v\n%s", err, out)
	}
	c.VPN, c.VPNIPv6, c.VPNLAN = false, false, nil
	applyAndConfigure()
	if err := echoPayload(conn6, "stale-self6", 150*time.Millisecond); !errors.Is(err, unix.EPERM) && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stale socket bound to mesh IPv6 leaked onto wan after VPN off: %v", err)
	}
	if out, err := exec.CommandContext(t.Context(), "nft", "list", "chain", "inet", "vpn_stale_v6_test", "uplink").CombinedOutput(); err != nil || !strings.Contains(string(out), "packets 0 bytes 0") {
		t.Fatalf("stale socket bound to mesh IPv6 escaped over wan: %v\n%s", err, out)
	}
	probeDirect(public6, true)
}
