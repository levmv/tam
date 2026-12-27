package cli

import (
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"tam/internal/acl"
	"tam/internal/ctl"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

func TestSharedTCPAddresses(t *testing.T) {
	var n roster.SourceNode
	apply := func(args ...string) {
		t.Helper()
		var options nodeOptions
		flags := commandFlags("node set")
		options.register(flags, true, true)
		if _, err := parseFlags(flags, args); err != nil {
			t.Fatal(err)
		}
		if err := options.apply(flags, &n, nil); err != nil {
			t.Fatal(err)
		}
		if err := options.applySharedTCP(&n); err != nil {
			t.Fatal(err)
		}
	}
	apply("--addr", "192.0.2.1:40123", "--addr", "[2001:db8::1]:40124", "--tcp")
	if len(n.Endpoints) != 4 {
		t.Fatalf("got %d endpoints, want two per address family", len(n.Endpoints))
	}
	for i := range 2 {
		tcp, udp := n.Endpoints[i], n.Endpoints[i+2]
		if tcp.Profile != roster.TCP || udp.Profile != roster.UDP ||
			tcp.Listen != udp.Listen || !slices.Equal(tcp.Addresses, udp.Addresses) ||
			tcp.Envelope.Current == (envelope.Secret{}) || tcp.Envelope.Current == udp.Envelope.Current {
			t.Fatal("TCP must use the UDP listener's coordinates and its own secret")
		}
	}
	keys := n.Endpoints[0].Envelope
	udp6Keys := n.Endpoints[3].Envelope
	apply("--addr", "192.0.2.2:40200", "--tcp")
	if len(n.Endpoints) != 3 || n.Endpoints[0].Name != "tcp4" || n.Endpoints[0].Envelope != keys ||
		!slices.Equal(n.Endpoints[0].Addresses, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:40200")}) ||
		n.Endpoints[0].Listen != n.Endpoints[1].Listen ||
		n.Endpoints[2].Name != "udp6" || n.Endpoints[2].Profile != roster.UDP ||
		len(n.Endpoints[2].Addresses) != 0 || n.Endpoints[2].Listen != netip.MustParseAddrPort("[::]:40124") ||
		n.Endpoints[2].Envelope != udp6Keys {
		t.Fatalf("updating a shared address did not retain tcp4/udp6 keys or match listeners: %+v", n.Endpoints)
	}
	apply("--no-tcp")
	if len(n.Endpoints) != 2 || n.Endpoints[0].Name != "udp4" || n.Endpoints[1].Name != "udp6" ||
		n.Endpoints[0].Profile != roster.UDP || n.Endpoints[1].Profile != roster.UDP {
		t.Fatalf("--no-tcp changed the UDP endpoints: %+v", n.Endpoints)
	}
	apply("--no-addr")
	if len(n.Endpoints) != 0 {
		t.Fatalf("--no-addr left endpoints: %+v", n.Endpoints)
	}
}

func TestDualStackUDPEndpoints(t *testing.T) {
	unadvertised, err := makeEndpoints(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(unadvertised) != 2 || unadvertised[0].Name != "udp4" || unadvertised[1].Name != "udp6" {
		t.Fatalf("expected unadvertised udp4 and udp6, got %+v", unadvertised)
	}
	for i, want4 := range []bool{true, false} {
		ep := unadvertised[i]
		if ep.Profile != roster.UDP || ep.Listen.Addr().Is4() != want4 || !ep.Listen.Addr().IsUnspecified() ||
			ep.Listen.Port() == 0 || len(ep.Addresses) != 0 || ep.Envelope.Current == (envelope.Secret{}) {
			t.Fatalf("invalid default UDP endpoint %d: %+v", i, ep)
		}
	}
	if unadvertised[0].Envelope.Current == unadvertised[1].Envelope.Current {
		t.Fatal("udp4 and udp6 must not share an envelope secret")
	}

	v4Only, err := makeEndpoints([]string{"192.0.2.1:40123"}, unadvertised)
	if err != nil {
		t.Fatal(err)
	}
	if len(v4Only) != 2 ||
		v4Only[0].Listen != netip.MustParseAddrPort("0.0.0.0:40123") ||
		!slices.Equal(v4Only[0].Addresses, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:40123")}) ||
		v4Only[0].Envelope != unadvertised[0].Envelope ||
		v4Only[1].Listen != unadvertised[1].Listen || len(v4Only[1].Addresses) != 0 ||
		v4Only[1].Envelope != unadvertised[1].Envelope {
		t.Fatalf("IPv4-only --addr did not preserve unadvertised udp6: %+v", v4Only)
	}

	v6Only, err := makeEndpoints([]string{"[2001:db8::1]:40124"}, v4Only)
	if err != nil {
		t.Fatal(err)
	}
	if len(v6Only) != 2 ||
		v6Only[0].Listen != netip.MustParseAddrPort("0.0.0.0:40123") || len(v6Only[0].Addresses) != 0 ||
		v6Only[0].Envelope != v4Only[0].Envelope ||
		v6Only[1].Listen != netip.MustParseAddrPort("[::]:40124") ||
		!slices.Equal(v6Only[1].Addresses, []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:40124")}) ||
		v6Only[1].Envelope != v4Only[1].Envelope {
		t.Fatalf("IPv6-only --addr did not preserve unadvertised udp4 or udp6 envelope: %+v", v6Only)
	}

	same, err := makeEndpoints([]string{"[2001:db8::1]:40124"}, v6Only)
	if err != nil {
		t.Fatal(err)
	}
	if len(same) != len(v6Only) || same[0].Listen != v6Only[0].Listen || same[0].Envelope != v6Only[0].Envelope ||
		len(same[0].Addresses) != 0 || same[1].Listen != v6Only[1].Listen || same[1].Envelope != v6Only[1].Envelope ||
		!slices.Equal(same[1].Addresses, v6Only[1].Addresses) {
		t.Fatalf("repeating the same --addr was not idempotent: %+v", same)
	}

	// TCP stays single-family for advertised addresses only and rejects empty lists.
	tcpOnly, err := makeIPEndpoints(roster.TCP, []string{"192.0.2.1:443"}, nil)
	if err != nil || len(tcpOnly) != 1 || tcpOnly[0].Name != "tcp4" {
		t.Fatalf("TCP should only create advertised families: %+v, %v", tcpOnly, err)
	}
	if _, err := makeIPEndpoints(roster.TCP, nil, nil); err == nil {
		t.Fatal("TCP accepted an empty address list")
	}
}

func TestNodeSetAddrIdempotentAfterRosterDecode(t *testing.T) {
	nodeKey := keys.DeriveNode([32]byte{11})
	defer nodeKey.Close()
	netKey := keys.DeriveNetwork([32]byte{22})
	defer netKey.Close()
	id := roster.Identity{
		NodeID:     1,
		DHPublic:   roster.Key(nodeKey.DHPublic()),
		SignPublic: roster.Key(nodeKey.SignPublic()),
	}
	service := roster.Service{
		NetID:       roster.NetID(netKey.ID()),
		NetPublic:   roster.Key(netKey.SignPublic()),
		AdminPublic: roster.Key(netKey.AdminPublic()),
		IPv4:        netip.MustParsePrefix("10.42.0.0/24"),
		IPv6:        roster.DefaultIPv6(roster.NetID(netKey.ID())),
		Members:     []roster.Member{{NodeID: 1, DHHash: roster.KeyHash(id.DHPublic), SignHash: roster.KeyHash(id.SignPublic)}},
	}
	endpoints, err := makeEndpoints([]string{"192.0.2.1:40123"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := defaultNode(id, "edge")
	n.Endpoints = endpoints
	source := roster.Source{
		PayloadVersion: roster.SourceVersion,
		Nodes:          []roster.SourceNode{n},
	}
	policy, err := acl.Compile(service, source, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := policy.Sign(roster.LocalNetworkKey{Network: netKey}, 1, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := doc.OpenSource(roster.LocalNetworkKey{Network: netKey})
	if err != nil {
		t.Fatal(err)
	}
	before := decoded.Nodes[0]
	if len(before.Endpoints) != 2 || before.Endpoints[1].Addresses != nil {
		t.Fatalf("decoded unadvertised udp6 did not keep canonical nil Addresses: %#v", before.Endpoints)
	}
	var options nodeOptions
	flags := commandFlags("node set")
	options.register(flags, true, true)
	if _, err := parseFlags(flags, []string{"--addr", "192.0.2.1:40123"}); err != nil {
		t.Fatal(err)
	}
	if err := options.apply(flags, &decoded.Nodes[0], decoded); err != nil {
		t.Fatal(err)
	}
	if err := options.applySharedTCP(&decoded.Nodes[0]); err != nil {
		t.Fatal(err)
	}
	after := decoded.Nodes[0]
	if !sameSourceNode(before, after) || !reflect.DeepEqual(before, after) {
		t.Fatalf("repeating --addr after roster decode changed node:\nbefore=%#v\nafter=%#v", before, after)
	}
	// Editing and conflict previews must agree about unadvertised addresses.
	withEmptySlice := before
	withEmptySlice.Endpoints = slices.Clone(before.Endpoints)
	withEmptySlice.Endpoints[1].Addresses = []netip.AddrPort{}
	if !sameSourceNode(withEmptySlice, after) || len(nodeChanges(withEmptySlice, after, nil, nil)) != 0 {
		t.Fatal("empty address list reported as a change")
	}
}

func TestWSSEndpointURLInputs(t *testing.T) {
	const socket = "/var/lib/tam-wss/mesh.sock"
	const directURL = "wss://relay.example.net/mesh"
	const fileURL = "wss://backup.example.net/mesh"
	urlFile := filepath.Join(t.TempDir(), "wss-url")
	if err := os.WriteFile(urlFile, []byte(fileURL+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var n roster.SourceNode
	apply := func(args ...string) error {
		var options nodeOptions
		flags := commandFlags("node set")
		options.register(flags, true, true)
		if _, err := parseFlags(flags, args); err != nil {
			return err
		}
		return options.apply(flags, &n, nil)
	}
	check := func(url string) {
		t.Helper()
		if len(n.Endpoints) != 1 || n.Endpoints[0].Profile != roster.WSS ||
			n.Endpoints[0].WSSSocket != socket || n.Endpoints[0].WSSURL != url {
			t.Fatal("the WSS endpoint did not keep its socket and the selected URL")
		}
	}
	if err := apply("--wss-socket", socket, "--wss-url", directURL); err != nil {
		t.Fatal(err)
	}
	check(directURL)
	if err := apply("--wss-url-file", urlFile); err != nil {
		t.Fatal(err)
	}
	check(fileURL)
	if err := apply("--wss-url", directURL, "--wss-url-file", urlFile); err == nil {
		t.Fatal("accepted two WSS URL sources for one edit")
	}
	if err := apply("--no-wss", "--wss-url", directURL); err == nil {
		t.Fatal("accepted --no-wss combined with --wss-url")
	}
	if err := apply("--no-wss"); err != nil {
		t.Fatal(err)
	}
	if len(n.Endpoints) != 0 {
		t.Fatalf("--no-wss left WSS endpoint: %+v", n.Endpoints)
	}
}

func TestRelayFlagsAvoidNodeNameCollisionsAndValidateExclusions(t *testing.T) {
	allRef := roster.NodeRef{NodeID: 2, DHPublic: roster.Key{2}}
	noneRef := roster.NodeRef{NodeID: 3, DHPublic: roster.Key{3}}
	source := &roster.Source{
		Nodes: []roster.SourceNode{
			{Identity: roster.Identity{NodeID: 1, DHPublic: roster.Key{1}}, Name: "laptop"},
			{Identity: roster.Identity{NodeID: 2, DHPublic: roster.Key{2}}, Name: "all", Functions: roster.Functions{Relay: true}},
			{Identity: roster.Identity{NodeID: 3, DHPublic: roster.Key{3}}, Name: "none", Functions: roster.Functions{Relay: true}},
		},
	}
	apply := func(n *roster.SourceNode, src *roster.Source, args ...string) error {
		var options nodeOptions
		flags := commandFlags("node set")
		options.register(flags, true, true)
		if _, err := parseFlags(flags, args); err != nil {
			return err
		}
		return options.apply(flags, n, src)
	}
	var target roster.SourceNode
	if err := apply(&target, source, "--relays", "all,none"); err != nil {
		t.Fatalf("nodes literally named all/none should work in --relays: %v", err)
	}
	if target.ConnectRelays.Mode != roster.RelayList || !slices.Equal(target.ConnectRelays.Nodes, []roster.NodeRef{allRef, noneRef}) {
		t.Fatalf("unexpected relay list: %+v", target.ConnectRelays)
	}
	if err := apply(&target, source, "--all-relays"); err != nil || target.ConnectRelays.Mode != roster.RelayAll {
		t.Fatalf("--all-relays failed: %v, %+v", err, target.ConnectRelays)
	}
	if err := apply(&target, source, "--no-relays"); err != nil || target.ConnectRelays.Mode != roster.RelayNone {
		t.Fatalf("--no-relays failed: %v, %+v", err, target.ConnectRelays)
	}

	emptySource := &roster.Source{Nodes: source.Nodes[:1]}
	if err := apply(&target, emptySource, "--relays", "none"); err == nil || !strings.Contains(err.Error(), "--no-relays") {
		t.Fatalf("expected --no-relays hint for unknown relay \"none\", got: %v", err)
	}
	for _, bad := range [][]string{
		{"--all-relays", "--no-relays"},
		{"--relays", "all", "--no-relays"},
		{"--no-relays=false"},
		{"--addr", "192.0.2.1", "--no-addr"},
		{"--tcp", "--no-tcp"},
		{"--tcp", "--tcp-addr", "192.0.2.1:443"},
		{"--addr", "none"},
		{"--tcp-addr", "none"},
		{"--wss-socket", "none"},
	} {
		if err := apply(&target, source, bad...); err == nil {
			t.Errorf("expected error for conflicting/legacy flags %v", bad)
		}
	}
}

func TestExitIPv6FlagsAndFormatting(t *testing.T) {
	apply := func(n *roster.SourceNode, args ...string) error {
		var options nodeOptions
		flags := commandFlags("node set")
		options.register(flags, true, true)
		if _, err := parseFlags(flags, args); err != nil {
			return err
		}
		return options.apply(flags, n, nil)
	}
	var n roster.SourceNode
	if err := apply(&n, "--exit-ipv6"); err == nil {
		t.Fatal("--exit-ipv6 without --exit must fail")
	}
	n = roster.SourceNode{}
	if err := apply(&n, "--exit", "--exit-ipv6"); err != nil || !n.Functions.Exit || !n.Functions.ExitIPv6 {
		t.Fatalf("--exit --exit-ipv6 failed: %v, %+v", err, n.Functions)
	}
	if err := apply(&n, "--exit=false", "--exit-ipv6"); err == nil {
		t.Fatal("--exit=false --exit-ipv6 must fail")
	}
	n.Functions = roster.Functions{Exit: true, ExitIPv6: true}
	if err := apply(&n, "--exit=false"); err != nil || n.Functions.Exit || n.Functions.ExitIPv6 {
		t.Fatalf("--exit=false should also clear ExitIPv6: %v, %+v", err, n.Functions)
	}
	n.Functions = roster.Functions{Exit: true, ExitIPv6: true}
	if err := apply(&n, "--exit-ipv6=false"); err != nil || !n.Functions.Exit || n.Functions.ExitIPv6 {
		t.Fatalf("--exit-ipv6=false should keep Exit: %v, %+v", err, n.Functions)
	}

	if got := formatNodeRoles(roster.Functions{Exit: true, ExitIPv6: true}, 0); got != "exit" {
		t.Fatalf("formatNodeRoles(ipv6) = %q, want exit", got)
	}
	if got := formatNodeRoles(roster.Functions{Exit: true, ExitIPv6: true}, 40); got != "exit (40 Mbps)" {
		t.Fatalf("formatNodeRoles(ipv6, 40) = %q, want exit (40 Mbps)", got)
	}
	noName := func(id uint8) string { return fmt.Sprintf("node-%d", id) }
	cardV6 := renderNodeCard(networkNode{ID: 2, Name: "exit-v6", Functions: roster.Functions{Exit: true, ExitIPv6: true}}, noName, true, time.Time{}, false)
	if !strings.Contains(cardV6, "VPN") || !strings.Contains(cardV6, "IPv4 + IPv6") || strings.Contains(cardV6, "exit (ipv6)") {
		t.Fatalf("unexpected IPv6 exit node card:\n%s", cardV6)
	}
	cardV4 := renderNodeCard(networkNode{ID: 3, Name: "exit-v4", Functions: roster.Functions{Exit: true}}, noName, true, time.Time{}, false)
	if !strings.Contains(cardV4, "VPN") || !strings.Contains(cardV4, "IPv4\n") || strings.Contains(cardV4, "IPv4 + IPv6") {
		t.Fatalf("unexpected IPv4 exit node card:\n%s", cardV4)
	}
	cardPlain := renderNodeCard(networkNode{ID: 4, Name: "plain"}, noName, true, time.Time{}, false)
	if strings.Contains(cardPlain, "  VPN") {
		t.Fatalf("non-exit node card should not include VPN row:\n%s", cardPlain)
	}

	var out strings.Builder
	writeVPNStatus(&out, &ctl.Status{VPN: &ctl.VPNStatus{On: true, IPv6: true, Exit: &ctl.ExitStatus{NodeID: 2, Name: "exit-1", State: "reachable"}}})
	if got := out.String(); got != "vpn: on, exit exit-1 (reachable)\npublic IPv6: via exit-1\n" {
		t.Fatalf("writeVPNStatus(v6) = %q", got)
	}
	out.Reset()
	writeVPNStatus(&out, &ctl.Status{VPN: &ctl.VPNStatus{On: true, Exit: &ctl.ExitStatus{NodeID: 2, Name: "exit-1", State: "reachable"}}})
	if got := out.String(); got != "vpn: on, exit exit-1 (reachable)\npublic IPv6: blocked\n" {
		t.Fatalf("writeVPNStatus(v4) = %q", got)
	}
	out.Reset()
	writeVPNStatus(&out, &ctl.Status{VPN: &ctl.VPNStatus{On: false, Exit: &ctl.ExitStatus{NodeID: 2, Name: "exit-1"}}})
	if got := out.String(); got != "vpn: off, exit exit-1\n" {
		t.Fatalf("writeVPNStatus(off) = %q", got)
	}

	status := renderLocalStatus(&ctl.Status{
		DataReady: true,
		VPN:       &ctl.VPNStatus{On: true, IPv6: true, Exit: &ctl.ExitStatus{NodeID: 2, Name: "exit-1", State: "reachable"}},
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "exit-1", Functions: roster.Functions{Exit: true, ExitIPv6: true}, NextHop: 2},
		},
	}, false)
	if !strings.Contains(status, "On · exit exit-1 (reachable)") || strings.Contains(strings.ToLower(status), "ipv6") {
		t.Fatalf("renderLocalStatus should keep concise roles and VPN line:\n%s", status)
	}
	v4Exit := roster.SourceNode{Name: "exit-1", Functions: roster.Functions{Exit: true}}
	v6Exit := roster.SourceNode{Name: "exit-1", Functions: roster.Functions{Exit: true, ExitIPv6: true}}
	if got := nodeChanges(v4Exit, v6Exit, nil, nil); !slices.Equal(got, []string{"Node exit-1 functions changed to relay=false exit=true exit_ipv6=true lan=false"}) {
		t.Fatalf("nodeChanges(enable ExitIPv6) = %q", got)
	}
	if got := nodeChanges(v6Exit, v4Exit, nil, nil); !slices.Equal(got, []string{"Node exit-1 functions changed to relay=false exit=true exit_ipv6=false lan=false"}) {
		t.Fatalf("nodeChanges(disable ExitIPv6) = %q", got)
	}
}

func TestDisableRoleFlags(t *testing.T) {
	apply := func(n *roster.SourceNode, args ...string) error {
		var options nodeOptions
		flags := commandFlags("node set")
		options.register(flags, true, true)
		if _, err := parseFlags(flags, args); err != nil {
			return err
		}
		return options.apply(flags, n, nil)
	}

	n := roster.SourceNode{Functions: roster.Functions{Relay: true, Exit: true, ExitIPv6: true, Lan: true}}
	if err := apply(&n, "--no-relay", "--no-lan"); err != nil {
		t.Fatalf("--no-relay --no-lan failed: %v", err)
	}
	if n.Functions.Relay || n.Functions.Lan || !n.Functions.Exit || !n.Functions.ExitIPv6 {
		t.Fatalf("unexpected functions after --no-relay --no-lan: %+v", n.Functions)
	}
	if err := apply(&n, "--no-exit-ipv6"); err != nil {
		t.Fatalf("--no-exit-ipv6 failed: %v", err)
	}
	if !n.Functions.Exit || n.Functions.ExitIPv6 {
		t.Fatalf("--no-exit-ipv6 should preserve Exit: %+v", n.Functions)
	}
	n.Functions = roster.Functions{Exit: true, ExitIPv6: true}
	if err := apply(&n, "--no-exit"); err != nil {
		t.Fatalf("--no-exit failed: %v", err)
	}
	if n.Functions.Exit || n.Functions.ExitIPv6 {
		t.Fatalf("--no-exit should clear both Exit and ExitIPv6: %+v", n.Functions)
	}
	for _, bad := range [][]string{
		{"--relay", "--no-relay"},
		{"--exit", "--no-exit"},
		{"--exit-ipv6", "--no-exit-ipv6"},
		{"--lan", "--no-lan"},
		{"--no-exit", "--exit-ipv6"},
		{"--no-relay=false"},
		{"--no-exit=false"},
		{"--no-exit-ipv6=false"},
		{"--no-lan=false"},
	} {
		if err := apply(&n, bad...); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}
}
