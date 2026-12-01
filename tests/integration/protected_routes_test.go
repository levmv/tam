//go:build linux && integration

package integration

import (
	"encoding/json/v2"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"tam/internal/daemon"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/node"
)

func TestProtectedRoutesStayClosedWithoutTUN(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, policy := fixturePolicy(t)
	upstream := startHost(t, t.TempDir(), 2)
	lanPeer := startHost(t, t.TempDir(), 3)
	for _, link := range []struct {
		dev, peer, local4, local6, remote4, remote6 string
		host                                        *testHost
	}{
		{"wan", "edge", "192.0.2.1/24", "2001:db8:1::1/64", "192.0.2.2/24", "2001:db8:1::2/64", upstream},
		{"lan", "app", "198.51.100.1/24", "2001:db8:2::1/64", "198.51.100.2/24", "2001:db8:2::2/64", lanPeer},
	} {
		runIP(t, "link", "add", link.dev, "type", "veth", "peer", "name", link.peer)
		runIP(t, "link", "set", "dev", link.peer, "netns", strconv.Itoa(link.host.command.Process.Pid))
		runIP(t, "addr", "add", link.local4, "dev", link.dev)
		runIP(t, "-6", "addr", "add", link.local6, "dev", link.dev, "nodad")
		runIP(t, "link", "set", link.dev, "up")
		inHost(t, link.host, "ip", "addr", "add", link.remote4, "dev", link.peer)
		inHost(t, link.host, "ip", "-6", "addr", "add", link.remote6, "dev", link.peer, "nodad")
		inHost(t, link.host, "ip", "link", "set", link.peer, "up")
		inHost(t, link.host, "ip", "link", "set", "lo", "up")
	}
	forward, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		t.Fatal(err)
	}
	if string(forward) != "1\n" {
		if out, err := exec.CommandContext(t.Context(), "sysctl", "-w", "net.ipv4.ip_forward=1").CombinedOutput(); err != nil {
			t.Fatalf("enable forwarding: %v: %s", err, out)
		}
	}
	runIP(t, "route", "add", "default", "via", "192.0.2.2")
	inHost(t, lanPeer, "ip", "route", "add", "default", "via", "198.51.100.1")
	inHost(t, upstream, "ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.1")
	runIP(t, "-6", "route", "add", "default", "via", "2001:db8:1::2")
	explicit := netip.MustParsePrefix("45.120.2.0/24")
	external := netip.MustParseAddrPort("45.120.2.9:4242")
	inHost(t, upstream, "ip", "addr", "add", external.Addr().String()+"/32", "dev", "lo")
	if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: external.String()}); r.Error != "" {
		t.Fatal(r)
	}
	protected := []string{external.String()}
	var ordinary []string
	for family, wan := range []string{"192.0.2.2", "2001:db8:1::2"} {
		ip, err := f.Service.Address(2, family == 1, false)
		if err != nil {
			t.Fatal(err)
		}
		args := []string{"addr", "add", netip.PrefixFrom(ip, ip.BitLen()).String(), "dev", "lo"}
		if ip.Is6() {
			args = append([]string{"-6"}, append(args, "nodad")...)
		}
		inHost(t, upstream, append([]string{"ip"}, args...)...)
		target := netip.AddrPortFrom(ip, 4242).String()
		other := net.JoinHostPort(wan, "4242")
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: target}); r.Error != "" {
			t.Fatal(r)
		}
		if r := upstream.request(t, hostCommand{Operation: "listen", Network: "udp", Address: other}); r.Error != "" {
			t.Fatal(r)
		}
		protected = append(protected, target)
		ordinary = append(ordinary, other)
	}

	probe := func(address string, want bool) {
		t.Helper()
		conn, err := net.DialTimeout("udp", address, exchangeTimeout)
		if err == nil {
			err = echoPayload(conn, "local exchange", exchangeTimeout)
			conn.Close()
		}
		if (err == nil) != want {
			t.Errorf("local exchange to %s: want success=%t, got %v", address, want, err)
		}
		if target := netip.MustParseAddrPort(address); target.Addr().Is4() {
			if r := lanPeer.request(t, hostCommand{Operation: "exchange", Network: "udp", Address: address}); (r.Error == "") != want {
				t.Errorf("forwarded exchange to %s: want success=%t, got %q", address, want, r.Error)
			}
		}
	}
	for _, target := range protected {
		probe(target, true)
	}
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	writeState := func(name string, data any) {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeState("pins.json", f.Service)
	writeState("ipv4-routes", map[string]any{
		"routes":   []node.IPv4Route{},
		"previous": []node.IPv4Route{{Prefix: explicit, Via: f.Source.Nodes[1].Identity.Ref()}},
		"changing": explicit,
	})
	if err := daemon.ProtectAtBoot(t.Context(), state, "tam0", 0); err != nil {
		t.Fatal(err)
	}
	for _, target := range protected {
		probe(target, false)
	}
	for _, target := range ordinary {
		probe(target, true)
	}
	before, err := netpolicy.Fingerprint(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	writeState("ipv4-routes", "corrupt")
	if err := daemon.ProtectAtBoot(t.Context(), state, "tam0", 0); err == nil {
		t.Fatal("boot guard accepted corrupt routes")
	}
	if after, err := netpolicy.Fingerprint(t.Context(), 0); err != nil || after != before {
		t.Fatalf("boot guard modified the existing filters after a state error: %v", err)
	}
	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}
	config := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0", ProtectedPrefixes: []netip.Prefix{explicit}}
	if _, err := netpolicy.Apply(t.Context(), config, policy); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Configure(t.Context(), config, iface.Index); err != nil {
		t.Fatal(err)
	}
	table := strconv.Itoa(netpolicy.RouteTable)
	for i, family := range []string{"-4", "-6"} {
		runIP(t, family, "route", "add", "blackhole", "default", "table", table)
		probe(ordinary[i], true)
		runIP(t, family, "route", "del", "blackhole", "default", "table", table)
	}

	mark := fmt.Sprintf("%#x", linuxio.TransportMark)
	for _, tc := range []struct {
		family, wanSource, gateway string
		ipv6                       bool
	}{
		{family: "-4", wanSource: "192.0.2.1", gateway: "192.0.2.2"},
		{family: "-6", wanSource: "2001:db8:1::1", gateway: "2001:db8:1::2", ipv6: true},
	} {
		self, err := f.Service.Address(1, tc.ipv6, false)
		if err != nil {
			t.Fatal(err)
		}
		mesh, err := f.Service.Address(2, tc.ipv6, false)
		if err != nil {
			t.Fatal(err)
		}
		get := func(args ...string) (string, error) {
			out, err := exec.CommandContext(t.Context(), "ip", append([]string{tc.family, "route", "get", mesh.String()}, args...)...).CombinedOutput()
			return string(out), err
		}
		if out, err := get(); err != nil || !strings.Contains(out, "dev tam0 ") || !strings.Contains(out, "src "+self.String()+" ") {
			t.Fatalf("ordinary mesh route: %v: %s", err, out)
		}
		if out, err := get("mark", mark); err != nil || !strings.Contains(out, "dev wan ") || !strings.Contains(out, "src "+tc.wanSource+" ") {
			t.Fatalf("marked transport route: %v: %s", err, out)
		}
		if !tc.ipv6 {
			if out, err := get("from", "198.51.100.2", "iif", "lan", "mark", mark); err != nil || !strings.Contains(out, "dev tam0 ") {
				t.Fatalf("forwarded packet with the transport mark: %v: %s", err, out)
			}
		}
		runIP(t, tc.family, "route", "del", "default", "via", tc.gateway)
		if out, err := get("mark", mark); err == nil {
			t.Fatalf("marked transport fell back into the tunnel: %s", out)
		}
		runIP(t, tc.family, "route", "add", "default", "via", tc.gateway)
	}
	runIP(t, "-4", "route", "del", f.Service.IPv4.String(), "dev", "tam0", "table", table)
	runIP(t, "-6", "route", "del", f.Service.IPv6.String(), "dev", "tam0", "table", table)
	for _, target := range protected {
		probe(target, false)
	}
	if err := tun.Close(); err != nil {
		t.Fatal(err)
	}
	for _, target := range protected {
		probe(target, false)
	}
	for _, target := range ordinary {
		probe(target, true)
	}
}
