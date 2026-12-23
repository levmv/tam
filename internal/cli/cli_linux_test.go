package cli

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/keys"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

func TestUsageError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run(t.Context(), []string{"invite", "bad name"}, nil, &stdout, &stderr); code != ctl.ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, ctl.ExitUsage)
	}
	if stdout.Len() != 0 || stderr.String() != "Invalid node name. Use a lowercase name like home-server.\n" {
		t.Fatalf("stdout = %q, stderr = %q", &stdout, &stderr)
	}
}

func TestHelpOutputAndSSHPassthrough(t *testing.T) {
	run := func(args ...string) (int, string, string) {
		t.Helper()
		var out, stderr bytes.Buffer
		code := Run(t.Context(), args, nil, &out, &stderr)
		return code, out.String(), stderr.String()
	}

	if code, out, stderr := run(); code != ctl.ExitOK || !strings.Contains(out, "Daily / Local") ||
		!strings.Contains(out, "Network Administration") || strings.Contains(out, "Global Options") || stderr != "" {
		t.Fatalf("bare tam returned %d: %q %q", code, out, stderr)
	}
	codeH, outH, errH := run("--help")
	codeHelp, outHelp, errHelp := run("help")
	if codeH != ctl.ExitOK || codeHelp != ctl.ExitOK || outH != outHelp || errH != "" || errHelp != "" ||
		!strings.Contains(outH, "Global Options:") {
		t.Fatalf("--help vs help mismatch: %d/%d", codeH, codeHelp)
	}
	if code, out, stderr := run("help", "system"); code != ctl.ExitOK ||
		!strings.Contains(out, "tam daemon") || !strings.Contains(out, "tam boot-guard") || stderr != "" {
		t.Fatalf("help system returned %d: %q %q", code, out, stderr)
	}

	// "tam help <cmd>" and "tam <cmd> --help" must generate identical help.
	for _, path := range [][]string{
		{"status"}, {"network"}, {"node", "set"}, {"node", "show"}, {"node", "rotate-envelope"},
		{"group", "member", "add"}, {"allow", "rm"}, {"mobile", "entry", "set"}, {"mobile", "profile", "export"},
		{"roster", "resolve"}, {"admin", "unlock"}, {"vpn", "on"}, {"exit", "list"}, {"route", "set"},
	} {
		c1, o1, e1 := run(append([]string{"help"}, path...)...)
		c2, o2, e2 := run(append(slices.Clone(path), "--help")...)
		if c1 != ctl.ExitOK || c2 != ctl.ExitOK || o1 != o2 || e1 != "" || e2 != "" {
			t.Errorf("help mismatch for %v: codes %d/%d, errs %q/%q", path, c1, c2, e1, e2)
		}
	}
	if code, _, _ := run("help", "node", "nonexistent"); code != ctl.ExitUsage {
		t.Fatalf("unknown help topic returned %d, want usage", code)
	}
	if code, out, stderr := run("ssh", "--help"); code != ctl.ExitOK || !strings.Contains(out, "tam ssh") || stderr != "" {
		t.Fatalf("tam ssh --help returned %d: %q %q", code, out, stderr)
	}
	if code, out, stderr := run("ping", "--help"); code != ctl.ExitOK || strings.Contains(out, "0 runs until interrupted") || stderr != "" {
		t.Fatalf("tam ping --help should not advertise --count 0: %d %q %q", code, out, stderr)
	}
	if code, out, stderr := run("vpn", "on", "--help"); code != ctl.ExitOK || !strings.Contains(out, "exit code 5") || stderr != "" {
		t.Fatalf("tam vpn on --help should explain DNS exit code 5: %d %q %q", code, out, stderr)
	}
	if code, out, stderr := run("daemon", "--help"); code != ctl.ExitOK || !strings.Contains(out, "--no-system-dns") || stderr != "" {
		t.Fatalf("tam daemon --help should advertise --no-system-dns: %d %q %q", code, out, stderr)
	}
	args := []string{"--socket", filepath.Join(t.TempDir(), "missing.sock"), "ssh", "peer", "echo", "--help"}
	if code, out, stderr := run(args...); code != ctl.ExitLocal || !strings.Contains(stderr, "Cannot reach the local tam daemon") {
		t.Fatalf("SSH with a remote help flag returned %d: %q %q", code, out, stderr)
	}
}

func TestParseFlagsAnywhere(t *testing.T) {
	fs := commandFlags("test")
	count := fs.Int("count", 0, "count")
	flagBool := fs.Bool("all", false, "all")
	name := fs.String("entry", "", "entry")
	pos, err := parseFlags(fs, []string{"--all", "pos1", "--count", "3", "pos2", "--entry=node-1", "--", "--not-a-flag"})
	if err != nil {
		t.Fatal(err)
	}
	if !*flagBool || *count != 3 || *name != "node-1" || !slices.Equal(pos, []string{"pos1", "pos2", "--not-a-flag"}) {
		t.Fatalf("unexpected parse result: all=%t count=%d entry=%q pos=%v", *flagBool, *count, *name, pos)
	}
}

func TestMigrationHints(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"status", "peer"}, "tam node show"},
		{[]string{"status", "--verbose"}, "status does not accept --verbose"},
		{[]string{"invite", "peer", "--replace"}, "tam node replace"},
		{[]string{"node", "set", "peer", "--rotate-envelope", "udp4"}, "tam node rotate-envelope"},
		{[]string{"group", "add", "front", "peer"}, "tam group create"},
		{[]string{"group", "del", "front", "peer"}, "tam group member rm"},
		{[]string{"allow", "del", "a", "to", "b", "--icmp"}, "tam allow rm"},
		{[]string{"allow", "add", "a", "--to", "b", "--icmp"}, "allow add SRC to DST"},
		{[]string{"allow", "list", "--admin"}, "tam allow local"},
		{[]string{"allow", "rm", "a", "to", "b"}, "--all"},
		{[]string{"allow", "rm", "a", "to", "b", "--all", "--icmp"}, "Cannot combine --all"},
		{[]string{"dns", "add", "app.example.net", "--to", "home"}, "tam dns set"},
		{[]string{"dns", "set", "app.example.net", "--to", "home"}, "tam dns set NAME NODE"},
		{[]string{"dns", "del", "app.example.net"}, "tam dns rm"},
		{[]string{"route", "add", "1.2.3.4/32", "--via", "eu"}, "tam route set PREFIX via PEER"},
		{[]string{"route", "set", "1.2.3.4/32", "--via", "eu"}, "tam route set PREFIX via PEER"},
		{[]string{"route", "del", "1.2.3.4/32"}, "tam route rm PREFIX"},
		{[]string{"mobile", "add", "phone", "--entry", "edge"}, "tam mobile profile add"},
		{[]string{"mobile", "set", "phone", "--exit", "edge"}, "tam mobile profile set"},
		{[]string{"mobile", "entry", "edge", "--wss-socket", "/a"}, "tam mobile entry set"},
		{[]string{"mobile", "entry", "set", "edge", "--wss-socket", "none"}, "tam mobile entry rm"},
		{[]string{"mobile", "entry", "set", "edge", "--exit", "exit-1"}, "tam mobile profile add/set"},
		{[]string{"mobile", "entry", "set", "edge", "--no-exit"}, "tam mobile profile add/set"},
		{[]string{"mobile", "profile", "add", "phone", "--entry", "edge"}, "Specify --exit NODE, --mesh, or both"},
		{[]string{"mobile", "profile", "set", "phone"}, "Expected mobile profile set NAME"},
		{[]string{"mobile", "profile", "set", "phone", "--exit", "a", "--no-exit"}, "Use either --exit or --no-exit"},
		{[]string{"mobile", "profile", "set", "phone", "--mesh", "--no-mesh"}, "Use either --mesh or --no-mesh"},
		{[]string{"mobile", "profile", "set", "phone", "--no-mesh=false"}, "boolean --no-* flags cannot be set to false"},
		{[]string{"mobile", "profile", "export", "phone", "--format", "xray"}, "Unsupported export format"},
		{[]string{"admin", "resolve"}, "tam roster resolve"},
	} {
		var out, stderr bytes.Buffer
		if code := Run(t.Context(), tc.args, nil, &out, &stderr); code != ctl.ExitUsage || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("tam %v: got code %d stderr %q, want usage containing %q", tc.args, code, stderr.String(), tc.want)
		}
	}
}

func TestDaemonStartReportsMissingStateDirectory(t *testing.T) {
	var out, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing-state")
	args := []string{"daemon", "--ctl-gid", "0", "--no-system-dns", "--state-dir", missing}
	if code := Run(t.Context(), args, nil, &out, &stderr); code != ctl.ExitLocal || out.Len() != 0 ||
		!strings.Contains(stderr.String(), "Unable to load the prepared node identity") || !strings.Contains(stderr.String(), missing) {
		t.Fatalf("daemon returned %d: %q %q", code, &out, &stderr)
	}
	stderr.Reset()
	if code := Run(t.Context(), append(args, "--json"), nil, &out, &stderr); code != ctl.ExitLocal || stderr.Len() != 0 {
		t.Fatalf("daemon --json returned %d: %q %q", code, &out, &stderr)
	}
	var response ctl.Response
	if err := json.Unmarshal(out.Bytes(), &response); err != nil || response.Error == nil ||
		response.Error.Code != "local_failure" || strings.Contains(response.Error.Message, missing) {
		t.Fatalf("unexpected daemon --json response: %q", &out)
	}
}

func TestSystemDNSStatusOnlyShowsExceptions(t *testing.T) {
	for _, tc := range []struct{ state, want string }{
		{"", ""},
		{"ready", ""},
		{"pending", "system DNS: pending\n"},
		{"manual", "system DNS: manual\n"},
		{"disabled", "system DNS: disabled\n"},
		{"probe_failed", "system DNS: probe failed\n"},
	} {
		var out strings.Builder
		writeSystemDNSStatus(&out, tc.state)
		if out.String() != tc.want {
			t.Errorf("state %q produced %q, want %q", tc.state, out.String(), tc.want)
		}
	}
}

type statusBackend node.Action

func (b statusBackend) Control(_ context.Context, c node.Control) (node.Action, error) {
	if c.Kind != node.ControlStatus {
		return node.Action{}, node.ErrUnsupported
	}
	return node.Action(b), nil
}

func (statusBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func TestStatusShowsDNSFailureWithoutUpstreamAdvisory(t *testing.T) {
	c, out := testCLIWithBackend(t, statusBackend{Status: node.Status{
		DataReady: true, DNSErr: node.ErrExitDNSUpstream, ExitDNSWarning: "System DNS has separate routes for some domains.",
	}})
	c.json = false
	if code := c.run(t.Context(), []string{"status"}); code != ctl.ExitOK ||
		!strings.Contains(out.String(), "External DNS has no usable upstream") || strings.Contains(out.String(), "DNS upstream warning:") {
		t.Fatalf("status returned %d: %s", code, out)
	}
}

type healthStatusBackend struct{ statusBackend }

func (b healthStatusBackend) Control(ctx context.Context, c node.Control) (node.Action, error) {
	if c.Kind == node.ControlHealth {
		switch c.Name {
		case "2":
			return node.Action{Target: wire.HealthReport{
				Traffic: []wire.InterfaceTraffic{{Name: "eth0", RXBytes: 1_500_000, TXBytes: 250_000}},
			}}, nil
		case "3":
			return node.Action{}, node.ErrTimeout
		case "5":
			return node.Action{}, node.ErrPolicy
		}
	}
	return b.statusBackend.Control(ctx, c)
}

func TestNetworkParallelHealthAndNodeCardRendering(t *testing.T) {
	c, _ := testCLIWithBackend(t, healthStatusBackend{})
	age := int64(3 * 60 * 1000)
	revision := ctl.Revision{Version: 1, Hash: strings.Repeat("01", 32)}
	nodes := []networkNode{
		{ID: 1, Name: "here", Self: true, Observed: true, IPv4: netip.MustParseAddr("10.77.0.1"), IPv6: netip.MustParseAddr("fd00::1"), Groups: []string{"trusted"}, Relays: relaySummary{Mode: "all"}},
		{ID: 2, Name: "relay", Observed: true, IPv4: netip.MustParseAddr("10.77.0.2"), IPv6: netip.MustParseAddr("fd00::2"),
			NextHop: 2, LastSeenMS: &age, Functions: roster.Functions{Relay: true, Exit: true}, ExitMaxMbps: 40,
			Transports: []string{"udp", "tcp"},
			Endpoints: []endpointSummary{
				{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:41234"), Addresses: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41234")}},
				{Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:41234"), Addresses: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41234")}},
			},
			Relays: relaySummary{Mode: "none"},
		},
		{ID: 3, Name: "slow", Observed: true, IPv4: netip.MustParseAddr("10.77.0.3"), NextHop: 2, LastSeenMS: &age, Relays: relaySummary{Mode: "list", Nodes: []string{"relay"}}},
		{ID: 4, Name: "offline", Observed: true, IPv4: netip.MustParseAddr("10.77.0.4"), LastSeenMS: &age, Relays: relaySummary{Mode: "all"}},
		{ID: 5, Name: "denied", Observed: true, IPv4: netip.MustParseAddr("10.77.0.5"), NextHop: 5, Relays: relaySummary{Mode: "all"}},
	}
	c.collectNetworkHealth(t.Context(), nodes, revision, &wire.HealthPermit{})
	if got := nodes[1].LastSeenMS; got == nil || *got != 0 || len(nodes[1].Traffic) != 1 {
		t.Fatalf("relay health was not polled: %+v", nodes[1])
	}
	if !nodes[2].HealthTimedOut {
		t.Fatal("slow peer did not record health timeout")
	}
	if nodes[3].HealthTimedOut || nodes[3].LastSeenMS == nil || *nodes[3].LastSeenMS != age {
		t.Fatalf("offline peer should not be polled: %+v", nodes[3])
	}
	if nodes[4].HealthTimedOut {
		t.Fatal("a local rejection was reported as a peer timeout")
	}

	dash := networkDashboard{
		Version:    ctl.Version,
		Revision:   revision,
		IPv4Subnet: netip.MustParsePrefix("10.77.0.0/24"),
		IPv6Subnet: netip.MustParsePrefix("fd00::/48"),
		Status:     &ctl.Status{State: "ready", Accepted: revision, Target: revision},
		Nodes:      nodes,
		Groups:     []groupSummaryRow{{Name: "trusted", Members: []string{"here"}}, {Name: "staging"}},
		RuleCount:  2,
	}
	full := renderNetworkDashboard(dash, false)
	rows := strings.Join(strings.Fields(full), " ")
	for _, want := range []string{
		"Network · Roster 1 (01010101) · 5 nodes (1 relay, 1 exit)",
		"NODE IPv4 PATH ROLES TRANSPORTS GROUPS RX (GB) TX (GB) STATUS",
		"● relay 10.77.0.2 Direct relay, exit (40 Mbps) udp, tcp — <0.1 <0.1",
		"◐ slow 10.77.0.3 via relay — — — No health reply",
		"○ offline 10.77.0.4 No route — — — Last reply 3m ago",
		"● denied 10.77.0.5 Direct",
		"Empty groups @staging",
		"Access rules 2 rules",
	} {
		if !strings.Contains(rows, want) {
			t.Errorf("missing %q in network dashboard:\n%s", want, full)
		}
	}
	if strings.Contains(full, "eth0") {
		t.Errorf("single-interface overview should omit interface name:\n%s", full)
	}
	for _, tc := range []struct {
		bytes uint64
		want  string
	}{
		{0, "0.0"},
		{1, "<0.1"},
		{19_300_000, "<0.1"},
		{50_000_000, "0.1"},
		{137_200_000, "0.1"},
		{859_900_000, "0.9"},
		{511_800_000_000, "511.8"},
	} {
		if got := trafficGB(tc.bytes); got != tc.want {
			t.Errorf("trafficGB(%d) = %q, want %q", tc.bytes, got, tc.want)
		}
	}
	multiDash := dash
	multiDash.Nodes = slices.Clone(dash.Nodes)
	multiDash.Nodes[1].Traffic = []wire.InterfaceTraffic{
		{Name: "eth0", RXBytes: 1_500_000, TXBytes: 250_000},
		{Name: "wg0", RXBytes: 500_000, TXBytes: 100_000},
	}
	multiOut := renderNetworkDashboard(multiDash, false)
	if !strings.Contains(multiOut, "TRAFFIC") || !strings.Contains(multiOut, "eth0 ↓ 1.5 MB ↑ 250.0 kB; wg0 ↓ 500.0 kB ↑ 100.0 kB") {
		t.Errorf("multi-interface dashboard did not fall back to TRAFFIC column:\n%s", multiOut)
	}

	name := func(id uint8) string { return nodes[id-1].Name }
	card := renderNodeCard(nodes[1], name, false, time.Now(), false)
	for _, want := range []string{
		"relay  ·  Node 2  ·  Direct",
		"udp4", "tcp4", "198.51.100.2:41234",
		"Default-route traffic", "eth0", "↓ 1.5 MB", "↑ 250.0 kB",
	} {
		if !strings.Contains(card, want) {
			t.Errorf("missing %q in node card:\n%s", want, card)
		}
	}
}

func TestStatusFormatsIssuesAndIPv4Routes(t *testing.T) {
	age := int64(3 * 60 * 1000)
	s := &ctl.Status{
		State: "error",
		VPN:   &ctl.VPNStatus{Exit: &ctl.ExitStatus{NodeID: 2, State: "exit_denied"}},
		IPv4Routes: []ctl.IPv4Route{
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Via: 2, ViaName: "eu-1", State: "exit_denied"},
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Via: 2, State: "exit_denied"},
		},
		Issues: []ctl.Issue{
			{Component: "dns", Message: "External DNS failed"},
			{Component: "boot", Message: "Boot protection failed"},
		},
		Peers: []ctl.Peer{
			{ID: 1, Name: "here", Self: true},
			{ID: 2, Name: "eu-1", NextHop: 2},
			{ID: 3, Name: "offline", LastSeenMS: &age},
		},
	}
	got := renderLocalStatus(s, false)
	for _, want := range []string{
		"Off · exit node-2 (exit denied)\n",
		"  198.51.100.0/24 via eu-1 (exit denied)\n",
		"  203.0.113.0/24 via node-2 (exit denied)\n",
		"DNS: External DNS failed\n",
		"Boot protection: Boot protection failed\n",
		"Last reply 3m ago",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in status:\n%s", want, got)
		}
	}
}

type vpnRecorderBackend struct {
	statusBackend
	last       node.Control
	proxyState string
}

func (b *vpnRecorderBackend) ChangeVPN(_ context.Context, c node.Control) error {
	b.last = c
	return nil
}

func (b *vpnRecorderBackend) ProxyExitStatus() (uint8, string) {
	if b.proxyState != "" {
		return 2, b.proxyState
	}
	return 2, "ready"
}

func TestVPNOnWithExitAndExitList(t *testing.T) {
	b := &vpnRecorderBackend{
		statusBackend: statusBackend{
			Status: node.Status{DataReady: true},
			VPN:    node.VPNStatus{Exit: 2, ExitName: "eu-1"},
			Peers: []node.PeerStatus{
				{ID: 1, Name: "laptop", Self: true, Functions: roster.Functions{Exit: true}},
				{ID: 2, Name: "eu-1", Functions: roster.Functions{Exit: true, ExitIPv6: true}, NextHop: 2},
				{ID: 3, Name: "us-1", Functions: roster.Functions{Exit: true}, NextHop: 2},
				{ID: 4, Name: "plain", NextHop: 4},
			},
		},
		proxyState: "allowed",
	}
	c, out := testCLIWithBackend(t, b)
	c.json = false
	if code := c.run(t.Context(), []string{"vpn", "on", "--exit", "eu-1"}); code != ctl.ExitOK {
		t.Fatalf("vpn on --exit failed: %d %s", code, out)
	}
	if b.last.Kind != node.ControlVPNOn || b.last.Name != "eu-1" {
		t.Fatalf("unexpected VPN control: %+v", b.last)
	}
	out.Reset()
	if code := c.run(t.Context(), []string{"exit"}); code != ctl.ExitOK {
		t.Fatalf("exit returned %d: %s", code, out)
	}
	text := out.String()
	for _, want := range []string{"VPN", "laptop", "self (proxy only)", "* eu-1", "selected", "IPv4 + IPv6", "us-1", "available", "IPv4", "via eu-1"} {
		if !strings.Contains(text, want) {
			t.Errorf("exit list missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "plain") {
		t.Fatalf("exit list included non-exit peer:\n%s", text)
	}

	// While VPN is on, exit list must show VPN tunnel reachability (e.g.
	// "reachable") rather than only SOCKS proxy permission ("allowed").
	b.statusBackend.VPN = node.VPNStatus{On: true, Exit: 2, ExitName: "eu-1", ExitState: "reachable"}
	out.Reset()
	if code := c.run(t.Context(), []string{"exit", "list"}); code != ctl.ExitOK {
		t.Fatalf("exit list with VPN on returned %d: %s", code, out)
	}
	if !strings.Contains(out.String(), "selected (reachable)") {
		t.Fatalf("exit list dropped VPN reachability state:\n%s", out.String())
	}
	out.Reset()
	if code := c.run(t.Context(), []string{"exit", "list", "--json"}); code != ctl.ExitOK {
		t.Fatalf("exit list --json returned %d: %s", code, out)
	}
	if !strings.Contains(out.String(), `"state":"reachable"`) {
		t.Fatalf("exit list JSON did not report VPN reachable state: %s", out.String())
	}
}

func TestNetworkRedactsWSSPathsAndSeparatesRelayModes(t *testing.T) {
	service := roster.Service{
		IPv4: netip.MustParsePrefix("10.77.0.0/24"),
		IPv6: netip.MustParsePrefix("fd00:77::/48"),
	}
	allNode := roster.Identity{NodeID: 2, DHPublic: roster.Key{2}}
	source := &roster.Source{
		Nodes: []roster.SourceNode{
			{
				Identity:      roster.Identity{NodeID: 1, DHPublic: roster.Key{1}},
				Name:          "auto",
				ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll},
			},
			{
				Identity:      allNode,
				Name:          "all",
				Functions:     roster.Functions{Relay: true, Exit: true},
				ConnectRelays: roster.RelaySelection{Mode: roster.RelayNone},
				Endpoints: []roster.Endpoint{{
					Name:      "wss",
					Profile:   roster.WSS,
					WSSSocket: "/var/lib/tam-wss/mesh.sock",
					WSSURL:    "wss://relay.example.net:8443/_secret_mesh_path",
				}},
			},
			{
				Identity:      roster.Identity{NodeID: 3, DHPublic: roster.Key{3}},
				Name:          "explicit",
				ConnectRelays: roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{allNode.Ref()}},
			},
		},
		MobileEntries: []roster.MobileEntry{{
			Node: allNode.Ref(),
			MobileListener: roster.MobileListener{
				Socket: "/var/lib/tam-wss/mobile.sock",
				URL:    "wss://mobile.example.net/_secret_mobile_path",
			},
		}},
		MobileClients: []roster.MobileClient{
			{Name: "friend", Entry: allNode.Ref(), Exit: allNode.Ref(), Mesh: false, Secret: [16]byte{1}, Salt: [16]byte{2}},
			{Name: "phone", Entry: allNode.Ref(), Exit: allNode.Ref(), Mesh: true, Secret: [16]byte{3}, Salt: [16]byte{4}},
		},
	}
	status := &ctl.Status{NodeID: 1, State: "ready", Peers: []ctl.Peer{{ID: 1, Name: "auto", Self: true}}}

	overviewNodes := buildNetworkNodes(status, service, source, true, false)
	rawOverview, err := json.Marshal(overviewNodes)
	if err != nil {
		t.Fatal(err)
	}
	overviewJSON := string(rawOverview)
	for _, secret := range []string{"_secret_mesh_path", "_secret_mobile_path", "/var/lib/tam-wss/mesh.sock", "/var/lib/tam-wss/mobile.sock"} {
		if strings.Contains(overviewJSON, secret) {
			t.Fatalf("network overview JSON leaked %q:\n%s", secret, overviewJSON)
		}
	}
	for _, want := range []string{`"wss_host":"relay.example.net:8443"`, `"relays":{"mode":"all"}`, `"relays":{"mode":"list","nodes":["all"]}`} {
		if !strings.Contains(overviewJSON, want) {
			t.Fatalf("network overview JSON missing %q:\n%s", want, overviewJSON)
		}
	}

	detailedNodes := buildNetworkNodes(status, service, source, true, true)
	rawDetailed, err := json.Marshal(detailedNodes)
	if err != nil {
		t.Fatal(err)
	}
	detailedJSON := string(rawDetailed)
	if strings.Contains(detailedJSON, "_secret_mesh_path") || strings.Contains(detailedJSON, "_secret_mobile_path") {
		t.Fatalf("node show JSON leaked private WSS path:\n%s", rawDetailed)
	}
	for _, want := range []string{
		`"profiles":["friend","phone"]`,
		`"profile_details":[{"name":"friend","exit":"all","mesh":false},{"name":"phone","exit":"all","mesh":true}]`,
	} {
		if !strings.Contains(detailedJSON, want) {
			t.Fatalf("node show JSON missing %q:\n%s", want, detailedJSON)
		}
	}
	name := func(id uint8) string { return detailedNodes[id-1].Name }
	autoCard := renderNodeCard(detailedNodes[0], name, false, time.Now(), false)
	allCard := renderNodeCard(detailedNodes[1], name, false, time.Now(), false)
	explicitCard := renderNodeCard(detailedNodes[2], name, false, time.Now(), false)
	if !strings.Contains(autoCard, "all relays") {
		t.Fatalf("node card for --all-relays did not show \"all relays\":\n%s", autoCard)
	}
	if !strings.Contains(allCard, "friend (exit: all), phone (exit: all, mesh)") {
		t.Fatalf("node card did not render mobile profile rights:\n%s", allCard)
	}
	if !strings.Contains(explicitCard, "only: all") {
		t.Fatalf("node card for --relays all did not show \"only: all\":\n%s", explicitCard)
	}
}

func TestNetworkRevisionMismatchDoesNotMergeLivePeers(t *testing.T) {
	service := roster.Service{
		IPv4: netip.MustParsePrefix("10.77.0.0/24"),
		IPv6: netip.MustParsePrefix("fd00:77::/48"),
	}
	source := &roster.Source{
		Nodes: []roster.SourceNode{
			{Identity: roster.Identity{NodeID: 1, DHPublic: roster.Key{1}}, Name: "laptop", ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}},
			{Identity: roster.Identity{NodeID: 2, DHPublic: roster.Key{2}}, Name: "replaced", ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}},
		},
	}
	staleStatus := &ctl.Status{
		NodeID: 1,
		State:  "ready",
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "old-host", NextHop: 2, UsableLinks: 1, E2EReady: true},
		},
	}
	nodes := buildNetworkNodes(staleStatus, service, source, false, true)
	for _, n := range nodes {
		if n.Observed || n.NextHop != 0 || n.UsableLinks != 0 || n.Self {
			t.Fatalf("mismatched revision attached stale live peer data: %+v", n)
		}
	}
	dash := networkDashboard{
		Version:         ctl.Version,
		Revision:        ctl.Revision{Version: 2},
		LiveUnavailable: true,
		Status:          staleStatus,
		Nodes:           nodes,
	}
	rendered := renderNetworkDashboard(dash, false)
	if !strings.Contains(rendered, "roster changed while reading") || strings.Contains(rendered, "Direct") || strings.Contains(rendered, "Unknown") {
		t.Fatalf("unexpected mismatched dashboard output:\n%s", rendered)
	}
	card := renderNodeCard(nodes[1], func(uint8) string { return "" }, true, time.Now(), false)
	if !strings.Contains(card, "Live status unavailable") || strings.Contains(card, "Direct") {
		t.Fatalf("unexpected mismatched node card:\n%s", card)
	}
}

type pacedHealthBackend struct {
	statusBackend
	mu        sync.Mutex
	burst     int
	tokens    int
	last      time.Time
	interval  time.Duration
	completed int
}

func (b *pacedHealthBackend) Control(ctx context.Context, c node.Control) (node.Action, error) {
	if c.Kind != node.ControlHealth {
		return b.statusBackend.Control(ctx, c)
	}
	for {
		b.mu.Lock()
		now := time.Now()
		if b.last.IsZero() {
			b.last = now
		}
		if elapsed := now.Sub(b.last); elapsed >= b.interval {
			add := int(elapsed / b.interval)
			b.tokens = min(b.burst, b.tokens+add)
			b.last = b.last.Add(time.Duration(add) * b.interval)
		}
		if b.tokens > 0 {
			b.tokens--
			b.completed++
			b.mu.Unlock()
			return node.Action{Target: wire.HealthReport{}}, nil
		}
		wait := b.interval - now.Sub(b.last)
		b.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return node.Action{}, node.ErrTimeout
		case <-timer.C:
		}
	}
}

func TestCollectNetworkHealthPacesPastDaemonBurst(t *testing.T) {
	// Mirror the engine's 16-burst + 8/s rate limit scaled down in time so the
	// test finishes quickly while verifying all 32 peers answer without timeout.
	oldBurst, oldInterval, oldTimeout := healthProbeBurst, healthProbeInterval, healthProbeTimeout
	t.Cleanup(func() {
		healthProbeBurst, healthProbeInterval, healthProbeTimeout = oldBurst, oldInterval, oldTimeout
	})
	backendInterval := 10 * time.Millisecond
	healthProbeBurst = 16
	healthProbeInterval = 12 * time.Millisecond
	healthProbeTimeout = 100 * time.Millisecond

	backend := &pacedHealthBackend{burst: 16, tokens: 16, interval: backendInterval}
	c, _ := testCLIWithBackend(t, backend)
	revision := ctl.Revision{Version: 1, Hash: strings.Repeat("ab", 32)}
	nodes := make([]networkNode, 33)
	nodes[0] = networkNode{ID: 1, Name: "self", Self: true, Observed: true}
	for i := 1; i < len(nodes); i++ {
		nodes[i] = networkNode{ID: uint8(i + 1), Name: "peer", Observed: true, NextHop: uint8(i + 1)}
	}
	c.collectNetworkHealth(t.Context(), nodes, revision, &wire.HealthPermit{})
	for i := 1; i < len(nodes); i++ {
		if nodes[i].HealthTimedOut || nodes[i].LastSeenMS == nil || *nodes[i].LastSeenMS != 0 {
			t.Fatalf("peer %d timed out under paced health polling: %+v", i+1, nodes[i])
		}
	}
}

type sequenceStatusBackend struct {
	mu      sync.Mutex
	calls   int
	replies []node.Action
}

func (b *sequenceStatusBackend) Control(_ context.Context, c node.Control) (node.Action, error) {
	if c.Kind != node.ControlStatus {
		return node.Action{}, node.ErrUnsupported
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	idx := min(b.calls, len(b.replies)-1)
	b.calls++
	return b.replies[idx], nil
}

func (*sequenceStatusBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func TestRefreshAdminPathsSettlesDirectAndRespectsRevision(t *testing.T) {
	oldTimeout, oldInterval := networkPathSettleTimeout, networkPathSettleInterval
	t.Cleanup(func() {
		networkPathSettleTimeout, networkPathSettleInterval = oldTimeout, oldInterval
	})
	networkPathSettleTimeout = 200 * time.Millisecond
	networkPathSettleInterval = 5 * time.Millisecond

	rev1 := roster.Revision{Version: 1, Hash: roster.Key{0xab}}
	ctlRev1 := ctl.Revision{Version: 1, Hash: strings.Repeat("ab", 1) + strings.Repeat("00", 31)}
	rev2 := roster.Revision{Version: 2, Hash: roster.Key{0xcd}}

	backend := &sequenceStatusBackend{
		replies: []node.Action{
			{
				Status: node.Status{DataReady: true, Accepted: rev1, Target: rev1},
				Peers: []node.PeerStatus{
					{ID: 1, Name: "self", Self: true},
					{ID: 2, Name: "relay", NextHop: 2, UsableLinks: 1, E2EReady: true},
					{ID: 3, Name: "lan", NextHop: 2, UsableLinks: 0, E2EReady: true},
					{ID: 4, Name: "nat-peer", NextHop: 2, UsableLinks: 0, E2EReady: true},
				},
			},
			{
				Status: node.Status{DataReady: true, Accepted: rev1, Target: rev1},
				Peers: []node.PeerStatus{
					{ID: 1, Name: "self", Self: true},
					{ID: 2, Name: "relay", NextHop: 2, UsableLinks: 1, E2EReady: true},
					{ID: 3, Name: "lan", NextHop: 3, UsableLinks: 1, E2EReady: true, LastReplyAge: 150 * node.Second / 1000},
					{ID: 4, Name: "nat-peer", NextHop: 2, UsableLinks: 0, E2EReady: true},
				},
			},
		},
	}
	c, _ := testCLIWithBackend(t, backend)
	zero := int64(0)
	snap := adminSnapshot{
		revision:     ctlRev1,
		liveMatched:  true,
		healthPermit: &wire.HealthPermit{},
		nodes: []networkNode{
			{ID: 1, Name: "self", Self: true, Observed: true},
			{ID: 2, Name: "relay", Observed: true, NextHop: 2, UsableLinks: 1, Transports: []string{"udp"}, LastSeenMS: &zero},
			{ID: 3, Name: "lan", Observed: true, NextHop: 2, UsableLinks: 0, Transports: []string{"udp"}, LastSeenMS: &zero,
				Traffic: []wire.InterfaceTraffic{{Name: "eth0", RXBytes: 100, TXBytes: 50}}},
			{ID: 4, Name: "nat-peer", Observed: true, NextHop: 2, UsableLinks: 0, LastSeenMS: &zero},
		},
	}

	c.refreshAdminPaths(t.Context(), &snap, 0)
	if !snap.liveMatched || snap.nodes[2].NextHop != 3 || snap.nodes[2].UsableLinks != 1 {
		t.Fatalf("lan did not settle to Direct: %+v", snap.nodes[2])
	}
	if snap.nodes[2].LastSeenMS == nil || *snap.nodes[2].LastSeenMS != 0 || len(snap.nodes[2].Traffic) != 1 {
		t.Fatalf("refresh overwrote health metadata: %+v", snap.nodes[2])
	}
	// Once dialable peers settled, nat-peer (no advertised transports on either
	// side) must not keep polling until the timeout.
	if backend.calls != 2 {
		t.Fatalf("status calls = %d, want 2", backend.calls)
	}

	// A revision change during refresh must mark liveMatched false without
	// combining peers from the new roster.
	revBackend := &sequenceStatusBackend{
		replies: []node.Action{{Status: node.Status{DataReady: true, Accepted: rev2, Target: rev2}}},
	}
	c2, _ := testCLIWithBackend(t, revBackend)
	snap2 := adminSnapshot{
		revision:     ctlRev1,
		liveMatched:  true,
		healthPermit: &wire.HealthPermit{},
		nodes: []networkNode{
			{ID: 1, Name: "self", Self: true, Observed: true},
			{ID: 3, Name: "lan", Observed: true, NextHop: 2, Transports: []string{"udp"}},
		},
	}
	c2.refreshAdminPaths(t.Context(), &snap2, 3)
	if snap2.liveMatched {
		t.Fatal("revision mismatch did not clear liveMatched")
	}
	if snap2.nodes[1].NextHop != 2 {
		t.Fatalf("revision mismatch overwrote peer state: %+v", snap2.nodes[1])
	}
}

type flakyHealthBackend struct {
	statusBackend
	mu    sync.Mutex
	calls map[string]int
}

func (b *flakyHealthBackend) Control(ctx context.Context, c node.Control) (node.Action, error) {
	if c.Kind != node.ControlHealth {
		return b.statusBackend.Control(ctx, c)
	}
	b.mu.Lock()
	b.calls[c.Name]++
	call := b.calls[c.Name]
	b.mu.Unlock()
	switch c.Name {
	case "2":
		if call == 1 {
			return node.Action{}, node.ErrTimeout
		}
		return node.Action{Target: wire.HealthReport{
			Traffic: []wire.InterfaceTraffic{{Name: "eth0", RXBytes: 42, TXBytes: 24}},
		}}, nil
	case "3":
		return node.Action{}, node.ErrTimeout
	case "4":
		return node.Action{}, node.ErrPolicy
	default:
		return node.Action{}, node.ErrUnknownPeer
	}
}

func TestCollectSinglePeerHealthRetriesOnceOnTimeout(t *testing.T) {
	backend := &flakyHealthBackend{calls: make(map[string]int)}
	c, _ := testCLIWithBackend(t, backend)
	revision := ctl.Revision{Version: 1, Hash: strings.Repeat("01", 32)}
	permit := &wire.HealthPermit{}

	recovered := networkNode{ID: 2, Name: "flaky", Observed: true, NextHop: 2}
	c.collectSinglePeerHealth(t.Context(), &recovered, revision, permit)
	if recovered.HealthTimedOut || recovered.LastSeenMS == nil || *recovered.LastSeenMS != 0 || len(recovered.Traffic) != 1 {
		t.Fatalf("flaky peer did not recover on retry: %+v", recovered)
	}
	if backend.calls["2"] != 2 {
		t.Fatalf("flaky peer calls = %d, want 2", backend.calls["2"])
	}

	dead := networkNode{ID: 3, Name: "dead", Observed: true, NextHop: 3}
	c.collectSinglePeerHealth(t.Context(), &dead, revision, permit)
	if !dead.HealthTimedOut || backend.calls["3"] != 2 {
		t.Fatalf("dead peer = %+v calls=%d, want timed out after 2 attempts", dead, backend.calls["3"])
	}

	denied := networkNode{ID: 4, Name: "denied", Observed: true, NextHop: 4}
	c.collectSinglePeerHealth(t.Context(), &denied, revision, permit)
	if denied.HealthTimedOut || backend.calls["4"] != 1 {
		t.Fatalf("denied peer = %+v calls=%d, want single attempt without timeout", denied, backend.calls["4"])
	}
}

func TestFlagParseErrorsAreReportedDirectly(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{
			name: "invite unknown flag",
			args: []string{"invite", "edge-1", "--gruops", "exits"},
			want: []string{"Unknown flag --gruops", `tam help invite`},
		},
		{
			name: "daemon bad bridge CIDR",
			args: []string{"daemon", "--bridge", "br0=bad"},
			want: []string{"Invalid value", "--bridge", "ParsePrefix", `tam help daemon`},
		},
		{
			name: "node set unknown flag",
			args: []string{"node", "set", "home", "--bogus"},
			want: []string{"Unknown flag --bogus", `tam help node set`},
		},
		{
			name: "ping bad count",
			args: []string{"ping", "home", "--count", "0"},
			want: []string{"Invalid value", "--count", "positive integer", `tam help ping`},
		},
		{
			name: "missing flag value",
			args: []string{"invite", "edge-1", "--groups"},
			want: []string{"Flag --groups requires a value", `tam help invite`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(t.Context(), tc.args, nil, &stdout, &stderr)
			if code != ctl.ExitUsage {
				t.Fatalf("exit = %d, want %d (stderr=%q)", code, ctl.ExitUsage, stderr.String())
			}
			for _, sub := range tc.want {
				if !strings.Contains(stderr.String(), sub) {
					t.Errorf("stderr = %q, want substring %q", stderr.String(), sub)
				}
			}
		})
	}
}

func TestSSHRejectsInvalidUsername(t *testing.T) {
	for _, bad := range []string{"-oProxyCommand=id@home", "bad user@home", "a:b@home", "a/b@home", "@home", "a@b@home"} {
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), []string{"ssh", bad}, nil, &stdout, &stderr)
		if code != ctl.ExitUsage {
			t.Errorf("ssh %q: exit = %d, want %d (stderr=%q)", bad, code, ctl.ExitUsage, stderr.String())
		}
	}
}

type topologyCLIHelperBackend struct {
	statusBackend
	topology *node.TopologySnapshot
}

func (b topologyCLIHelperBackend) Control(ctx context.Context, c node.Control) (node.Action, error) {
	if c.Kind == node.ControlTopology {
		return node.Action{Target: b.topology}, nil
	}
	return b.statusBackend.Control(ctx, c)
}

func TestNetworkTopologyRelayHealthAndNodeCard(t *testing.T) {
	netPub := roster.Key{1}
	service := roster.Service{
		NetID:       roster.NetID(keys.NetID([32]byte(netPub))),
		NetPublic:   netPub,
		AdminPublic: roster.Key{2},
		IPv4:        netip.MustParsePrefix("10.77.0.0/24"),
		IPv6:        netip.MustParsePrefix("fd00:77::/48"),
	}
	rev := ctl.Revision{Version: 14, Hash: strings.Repeat("aa", 32)}
	higherRev := ctl.Revision{Version: 15, Hash: strings.Repeat("bb", 32)}
	branchRev := ctl.Revision{Version: 14, Hash: strings.Repeat("cc", 32)}
	source := &roster.Source{
		Nodes: []roster.SourceNode{
			{Identity: roster.Identity{NodeID: 1, DHPublic: roster.Key{1}}, Name: "laptop", ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}},
			{Identity: roster.Identity{NodeID: 2, DHPublic: roster.Key{2}}, Name: "vedom", Functions: roster.Functions{Relay: true}, ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll},
				Endpoints: []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Addresses: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.2:41234")}}}},
			{Identity: roster.Identity{NodeID: 3, DHPublic: roster.Key{3}}, Name: "bowie", Functions: roster.Functions{Relay: true}, ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll},
				Endpoints: []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Addresses: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.3:41234")}}}},
			{Identity: roster.Identity{NodeID: 4, DHPublic: roster.Key{4}}, Name: "sina", Functions: roster.Functions{Exit: true}, ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll},
				Endpoints: []roster.Endpoint{
					{Name: "udp4", Profile: roster.UDP, Addresses: []netip.AddrPort{netip.MustParseAddrPort("198.51.100.4:41234")}},
					{Name: "wss", Profile: roster.WSS, WSSURL: "wss://sina.example.test/_secret"},
				}},
			{Identity: roster.Identity{NodeID: 5, DHPublic: roster.Key{5}}, Name: "home", Functions: roster.Functions{Lan: true}, ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}},
			{Identity: roster.Identity{NodeID: 6, DHPublic: roster.Key{6}}, Name: "offline", ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}},
		},
	}

	// Case 1: All reachable nodes healthy -> STATUS/RELAYS hidden, normal UDP stays "Direct".
	statusHealthy := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", NextHop: 2, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 3, Name: "bowie", NextHop: 3, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 4, Name: "sina", NextHop: 4, UsableLinks: 1, Functions: roster.Functions{Exit: true}},
			{ID: 5, Name: "home", NextHop: 2},
		},
	}
	healthyNodes := buildNetworkNodes(statusHealthy, service, source, true, false)[:5]
	healthySource := &roster.Source{Nodes: source.Nodes[:5]}
	applyNetworkTopology(statusHealthy, healthyNodes, healthySource, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}, {Peer: 3, CostMS: 30}, {Peer: 4, CostMS: 50}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}, {Peer: 3, CostMS: 35}, {Peer: 4, CostMS: 40}, {Peer: 5, CostMS: 25}}},
			{ID: 3, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 30}, {Peer: 2, CostMS: 35}, {Peer: 4, CostMS: 45}, {Peer: 5, CostMS: 32}}},
			{ID: 4, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 50}, {Peer: 2, CostMS: 40}, {Peer: 3, CostMS: 45}}},
			{ID: 5, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 25}, {Peer: 3, CostMS: 32}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 3, NextHop: 3, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 4, NextHop: 4, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 5, NextHop: 2, Admitted: true},
		},
	}, 0)
	if len(healthyNodes[4].EstimatedVia) != 0 {
		t.Fatalf("single-hop relayed peer should omit EstimatedVia: %+v", healthyNodes[4].EstimatedVia)
	}
	healthyOut := renderNetworkDashboard(networkDashboard{
		Version: ctl.Version, Revision: rev, IPv4Subnet: service.IPv4, IPv6Subnet: service.IPv6,
		Status: statusHealthy, Nodes: healthyNodes,
	}, false)
	if strings.Contains(healthyOut, "STATUS") || strings.Contains(healthyOut, "RELAYS") || strings.Contains(healthyOut, "(udp)") {
		t.Fatalf("healthy network dashboard unexpectedly showed extra noise:\n%s", healthyOut)
	}
	healthyRows := strings.Join(strings.Fields(healthyOut), " ")
	for _, want := range []string{
		"NODE IPv4 PATH ROLES TRANSPORTS GROUPS",
		"laptop 10.77.0.1 This machine",
		"● vedom 10.77.0.2 Direct relay",
		"● sina 10.77.0.4 Direct exit",
		"● home 10.77.0.5 via vedom lan",
	} {
		if !strings.Contains(healthyRows, want) {
			t.Errorf("healthy dashboard missing %q:\n%s", want, healthyOut)
		}
	}

	// Case 2: Blocked exit (sina) keeps direct WSS link to laptop while losing
	// both online relays; home runs a newer/different roster and routes via 2
	// relays; offline node has a stale cached LSA that must be ignored.
	age := int64(5 * 60 * 1000)
	statusBlocked := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", NextHop: 2, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 3, Name: "bowie", NextHop: 3, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 4, Name: "sina", NextHop: 4, UsableLinks: 1, Functions: roster.Functions{Exit: true}},
			{ID: 5, Name: "home", NextHop: 2},
			{ID: 6, Name: "offline", LastSeenMS: &age},
		},
	}
	blockedTopo := &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}, {Peer: 3, CostMS: 30}, {Peer: 4, CostMS: 62}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}, {Peer: 3, CostMS: 38}}},
			{ID: 3, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 30}, {Peer: 2, CostMS: 38}, {Peer: 5, CostMS: 28}}},
			{ID: 4, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 62}}},
			{ID: 5, HasLSA: true, Revision: higherRev, Links: []node.TopologyLink{{Peer: 3, CostMS: 28}}},
			{ID: 6, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 10}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 3, NextHop: 3, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 4, NextHop: 4, Transport: wire.TransportWSS, UsableLinks: 1, Admitted: true},
			{Peer: 5, NextHop: 2, Admitted: true},
		},
		Candidates: []node.CandidateStatus{{
			Name: "udp4", Profile: roster.UDP, IPFamily: 4,
			Address: netip.MustParseAddrPort("198.51.100.4:41234"),
			Latest:  &node.ProbeObservation{Stage: node.ProbeNoise, Result: node.ProbeTimeout, AgeMS: 4000},
		}},
	}
	blockedNodes := buildNetworkNodes(statusBlocked, service, source, true, true)
	blockedStatusCopy := *statusBlocked
	blockedStatusCopy.Peers = slices.Clone(statusBlocked.Peers)
	applyNetworkTopology(&blockedStatusCopy, blockedNodes, source, rev, blockedTopo, 0)
	blockedOut := renderNetworkDashboard(networkDashboard{
		Version: ctl.Version, Revision: rev, IPv4Subnet: service.IPv4, IPv6Subnet: service.IPv6,
		Status: &blockedStatusCopy, Nodes: blockedNodes,
	}, false)
	blockedRows := strings.Join(strings.Fields(blockedOut), " ")
	for _, want := range []string{
		"● vedom 10.77.0.2 Direct relay",
		"◐ sina 10.77.0.4 Direct (wss) exit udp, wss — Missing relays: vedom, bowie",
		"◐ home 10.77.0.5 via vedom -> bowie (est.) lan — — Missing relay: vedom; Different roster: 15 (bbbbbbbb)",
		"○ offline 10.77.0.6 No route — — — Last reply 5m ago",
	} {
		if !strings.Contains(blockedRows, want) {
			t.Errorf("blocked dashboard missing %q:\n%s", want, blockedOut)
		}
	}
	if !slices.Equal(blockedNodes[4].EstimatedVia, []string{"bowie"}) {
		t.Fatalf("multi-hop peer EstimatedVia = %v, want [bowie]", blockedNodes[4].EstimatedVia)
	}
	rawBlocked, err := json.Marshal(blockedNodes[4])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawBlocked), `"estimated_via":["bowie"]`) {
		t.Fatalf("multi-hop node JSON did not mark estimated hops: %s", rawBlocked)
	}
	if strings.Contains(blockedOut, "stale") {
		t.Errorf("higher remote roster version must not be labeled stale:\n%s", blockedOut)
	}
	if blockedNodes[5].HasLSA || blockedNodes[5].RelayHealth != nil || len(blockedNodes[5].LiveLinks) != 0 {
		t.Fatalf("offline peer inherited cached LSA data: %+v", blockedNodes[5])
	}

	// Targeted apply (node show for sina=4) attaches candidates for sina and does
	// not waste work computing relay chains for unrelated peer home=5.
	targetedNodes := buildNetworkNodes(statusBlocked, service, source, true, true)
	applyNetworkTopology(nil, targetedNodes, source, rev, blockedTopo, 4)
	if len(targetedNodes[4].EstimatedVia) != 0 {
		t.Fatalf("targeted node show computed EstimatedVia for unrelated peer home: %+v", targetedNodes[4].EstimatedVia)
	}
	nameOf := func(id uint8) string { return targetedNodes[id-1].Name }
	sinaCard := renderNodeCard(targetedNodes[3], nameOf, false, time.Now(), false)
	for _, want := range []string{
		"sina  ·  Node 4  ·  Direct (wss)",
		"all relays (0/2 connected)",
		"Missing relays: vedom, bowie",
		"Live links",
		"62 ms",
		"missing",
		"Local transport candidates",
		"UDP IPv4 udp4 198.51.100.4:41234",
		"noise timeout 4s ago",
	} {
		if !strings.Contains(sinaCard, want) {
			t.Errorf("sina node card missing %q:\n%s", want, sinaCard)
		}
	}
	homeCard := renderNodeCard(blockedNodes[4], nameOf, false, time.Now(), false)
	if !strings.Contains(homeCard, "15 (bbbbbbbb) · different") {
		t.Errorf("different-roster node card did not report revision mismatch:\n%s", homeCard)
	}
	// Same version number with a different hash must also report Different roster.
	branchNodes := buildNetworkNodes(statusBlocked, service, source, true, false)
	branchTopo := *blockedTopo
	branchTopo.Nodes = slices.Clone(blockedTopo.Nodes)
	branchTopo.Nodes[4].Revision = branchRev
	applyNetworkTopology(nil, branchNodes, source, rev, &branchTopo, 0)
	if !branchNodes[4].DifferentRoster || !strings.Contains(networkNodeNote(branchNodes[4]), "Different roster: 14 (cccccccc)") {
		t.Fatalf("same-version branch conflict was not labeled Different roster: %+v %q", branchNodes[4], networkNodeNote(branchNodes[4]))
	}

	// Case 3: Offline relay (bowie) stays offline without false Missing alarms;
	// a reachable relay whose LSA has not arrived yet is Pending ("awaiting LSA"),
	// not Offline.
	statusRelayDown := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", NextHop: 2, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 3, Name: "bowie", LastSeenMS: &age, Functions: roster.Functions{Relay: true}},
			{ID: 4, Name: "sina", NextHop: 2, Functions: roster.Functions{Exit: true}},
		},
	}
	relayDownNodes := buildNetworkNodes(statusRelayDown, service, &roster.Source{Nodes: source.Nodes[:4]}, true, true)
	applyNetworkTopology(statusRelayDown, relayDownNodes, &roster.Source{Nodes: source.Nodes[:4]}, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}, {Peer: 4, CostMS: 40}}},
			{ID: 4, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 40}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 4, NextHop: 2, Admitted: true},
		},
	}, 4)
	if relayDownNodes[0].degraded() || relayDownNodes[1].degraded() || relayDownNodes[3].degraded() {
		t.Fatalf("offline relay triggered false degradation on healthy nodes: %+v", relayDownNodes)
	}
	if got := relayDownNodes[3].RelayHealth; got == nil || got.Connected != 1 || got.Expected != 2 || len(got.Missing) != 0 || !slices.Equal(got.Offline, []string{"bowie"}) {
		t.Fatalf("unexpected sina relay health when bowie is offline: %+v", got)
	}
	sinaOfflineRelayCard := renderNodeCard(relayDownNodes[3], nameOf, false, time.Now(), false)
	if !strings.Contains(sinaOfflineRelayCard, "offline") || strings.Contains(sinaOfflineRelayCard, "missing") {
		t.Errorf("sina card should mark offline relay as offline, not missing:\n%s", sinaOfflineRelayCard)
	}

	// Reachable relay bowie (Direct) without an accepted LSA yet must show
	// "awaiting LSA", never "offline" or "missing".
	statusPendingLSA := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", NextHop: 2, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 3, Name: "bowie", NextHop: 3, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
		},
	}
	pendingNodes := buildNetworkNodes(statusPendingLSA, service, &roster.Source{Nodes: source.Nodes[:3]}, true, true)
	applyNetworkTopology(statusPendingLSA, pendingNodes, &roster.Source{Nodes: source.Nodes[:3]}, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 3, NextHop: 3, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
		},
	}, 1)
	if pendingNodes[0].degraded() {
		t.Fatalf("relay awaiting LSA triggered false degradation: %+v", pendingNodes[0])
	}
	if got := pendingNodes[0].RelayHealth; got == nil || !slices.Equal(got.Pending, []string{"bowie"}) || len(got.Offline) != 0 || len(got.Missing) != 0 {
		t.Fatalf("reachable relay without LSA should be Pending, got %+v", got)
	}
	laptopPendingCard := renderNodeCard(pendingNodes[0], nameOf, false, time.Now(), false)
	if !strings.Contains(laptopPendingCard, "awaiting LSA") || strings.Contains(laptopPendingCard, "offline") {
		t.Errorf("card for reachable relay without LSA should show awaiting LSA:\n%s", laptopPendingCard)
	}

	// Direct link between Self and relay bowie is already usable AND both sides
	// published LSAs, but the mutual edge 1 <-> 3 has not appeared in LSAs yet:
	// must be Pending ("awaiting LSA"), not a false "Missing relay".
	directPendingNodes := buildNetworkNodes(statusPendingLSA, service, &roster.Source{Nodes: source.Nodes[:3]}, true, true)
	applyNetworkTopology(statusPendingLSA, directPendingNodes, &roster.Source{Nodes: source.Nodes[:3]}, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}, {Peer: 3, CostMS: 38}}},
			{ID: 3, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 38}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 3, NextHop: 3, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
		},
	}, 1)
	if directPendingNodes[0].degraded() {
		t.Fatalf("usable direct link awaiting mutual LSA triggered false Missing relay: %+v", directPendingNodes[0])
	}
	if got := directPendingNodes[0].RelayHealth; got == nil || !slices.Equal(got.Pending, []string{"bowie"}) || len(got.Missing) != 0 {
		t.Fatalf("direct link awaiting mutual LSA should be Pending, got %+v", got)
	}

	// Case 4: Unadmitted transit relay (bowie=3 not in Status.Peers, reached via
	// vedom=2 in topo.Routes) must be classified as online (Missing when absent
	// from home=5), never Offline.
	statusTransitRelay := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", NextHop: 2, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 5, Name: "home", NextHop: 2},
		},
	}
	transitSource := &roster.Source{Nodes: []roster.SourceNode{source.Nodes[0], source.Nodes[1], source.Nodes[2], source.Nodes[4]}}
	transitNodes := buildNetworkNodes(statusTransitRelay, service, transitSource, true, true)
	applyNetworkTopology(statusTransitRelay, transitNodes, transitSource, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}, {Peer: 3, CostMS: 30}, {Peer: 5, CostMS: 25}}},
			{ID: 3, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 30}}},
			{ID: 5, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 25}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 3, NextHop: 2, Admitted: false},
			{Peer: 5, NextHop: 2, Admitted: true},
		},
	}, 5)
	if transitNodes[2].Observed {
		t.Fatalf("unadmitted transit relay should stay Observed=false: %+v", transitNodes[2])
	}
	if got := transitNodes[3].RelayHealth; got == nil || !slices.Equal(got.Missing, []string{"bowie"}) || len(got.Offline) != 0 {
		t.Fatalf("home should classify reachable transit relay bowie as Missing, not Offline: %+v", got)
	}

	// Case 5: Atomic route reconciliation updates both nodes and status.peers
	// (plus status.usable_links) when a direct link comes up between StatusOp
	// and TopologyOp.
	statusBeforeLink := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", Functions: roster.Functions{Relay: true}},
		},
	}
	reconcileSource := &roster.Source{Nodes: source.Nodes[:2]}
	reconcileNodes := buildNetworkNodes(statusBeforeLink, service, reconcileSource, true, true)
	applyNetworkTopology(statusBeforeLink, reconcileNodes, reconcileSource, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 18}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 18}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportWSS, UsableLinks: 1, Admitted: true},
		},
	}, 0)
	if !reconcileNodes[1].hasRoute() || networkNodePath(reconcileNodes[1], nameOf) != "Direct (wss)" {
		t.Fatalf("newly established direct link was not reconciled from TopologyOp: %+v", reconcileNodes[1])
	}
	if statusBeforeLink.UsableLinks != 1 || statusBeforeLink.Peers[1].NextHop != 2 || statusBeforeLink.Peers[1].UsableLinks != 1 {
		t.Fatalf("status.peers disagreed with nodes after reconciliation: status=%+v", statusBeforeLink)
	}
	if got := reconcileNodes[0].RelayHealth; got == nil || got.Connected != 1 || got.Expected != 1 {
		t.Fatalf("self relay health after reconciliation = %+v, want 1/1", got)
	}

	// If a peer reported a daemon issue during health polling and then lost its
	// route before TopologyOp, STATUS must keep the issue alongside Last reply
	// so the "!" mark is explained.
	zeroAge := int64(0)
	lostAfterHealth := networkNode{
		ID:         2,
		Name:       "vedom",
		Observed:   true,
		LastSeenMS: &zeroAge,
		Issues:     []string{"DNS failed"},
	}
	if got := networkNodeMark(lostAfterHealth); got != "!" {
		t.Fatalf("mark for lost peer with issue = %q, want !", got)
	}
	if got := networkNodeNote(lostAfterHealth); got != "DNS failed; Last reply <1s ago" {
		t.Fatalf("note for lost peer with issue = %q, want %q", got, "DNS failed; Last reply <1s ago")
	}

	// Case 6: Isolated Self with HasLSA=false must keep HasLSA=false and nil
	// LSARevision; isolated Self with an older signed LSA keeps that LSA revision.
	statusIsolated := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", Functions: roster.Functions{Relay: true}},
		},
	}
	isoNodes := buildNetworkNodes(statusIsolated, service, reconcileSource, true, false)
	applyNetworkTopology(statusIsolated, isoNodes, reconcileSource, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{{ID: 1, HasLSA: false}},
	}, 0)
	if isoNodes[0].HasLSA || isoNodes[0].LSARevision != nil {
		t.Fatalf("isolated self with HasLSA=false was marked HasLSA=true: %+v", isoNodes[0])
	}
	if got := isoNodes[0].RelayHealth; got == nil || got.Connected != 0 || got.Expected != 1 || !slices.Equal(got.Offline, []string{"vedom"}) {
		t.Fatalf("isolated self relay health mismatch: %+v", got)
	}
	olderRev := ctl.Revision{Version: 13, Hash: strings.Repeat("dd", 32)}
	isoSignedNodes := buildNetworkNodes(statusIsolated, service, reconcileSource, true, false)
	applyNetworkTopology(statusIsolated, isoSignedNodes, reconcileSource, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{{ID: 1, HasLSA: true, Revision: olderRev}},
	}, 0)
	if !isoSignedNodes[0].HasLSA || isoSignedNodes[0].LSARevision == nil || *isoSignedNodes[0].LSARevision != olderRev || isoSignedNodes[0].DifferentRoster {
		t.Fatalf("isolated self with signed LSA rev 13 reported wrong revision/status: %+v", isoSignedNodes[0])
	}

	// Case 7: Self missing an online relay is highlighted on This machine.
	statusSelfDegraded := &ctl.Status{
		NodeID: 1, State: "ready", DataReady: true, Accepted: rev, Target: rev,
		Peers: []ctl.Peer{
			{ID: 1, Name: "laptop", Self: true},
			{ID: 2, Name: "vedom", NextHop: 2, UsableLinks: 1, Functions: roster.Functions{Relay: true}},
			{ID: 3, Name: "bowie", NextHop: 2, Functions: roster.Functions{Relay: true}},
		},
	}
	selfDegradedNodes := buildNetworkNodes(statusSelfDegraded, service, &roster.Source{Nodes: source.Nodes[:3]}, true, false)
	applyNetworkTopology(statusSelfDegraded, selfDegradedNodes, &roster.Source{Nodes: source.Nodes[:3]}, rev, &ctl.Topology{
		Self: 1, Revision: rev,
		Nodes: []ctl.TopologyNode{
			{ID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}}},
			{ID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 20}, {Peer: 3, CostMS: 38}}},
			{ID: 3, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 38}}},
		},
		Routes: []node.TopologyRoute{
			{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
			{Peer: 3, NextHop: 2, Admitted: true},
		},
	}, 0)
	if got := networkNodeMark(selfDegradedNodes[0]); got != "◐" {
		t.Fatalf("degraded self mark = %q, want ◐", got)
	}
	if got := networkNodeNote(selfDegradedNodes[0]); got != "Missing relay: bowie" {
		t.Fatalf("degraded self note = %q, want Missing relay: bowie", got)
	}

	// Case 8: Truncation when >3 relays are missing.
	if got := formatMissingRelays([]string{"r1", "r2", "r3", "r4", "r5"}); got != "Missing relays: r1, r2, r3 (+2 more)" {
		t.Fatalf("formatMissingRelays = %q", got)
	}

	// Case 9: collectNetworkTopology rejects mismatched roster revisions.
	c, _ := testCLIWithBackend(t, topologyCLIHelperBackend{
		topology: &node.TopologySnapshot{Self: 1, Revision: roster.Revision{Version: 15, Hash: roster.Key{0xcc}}},
	})
	snap := adminSnapshot{
		live:        ctl.Response{Status: statusHealthy},
		revision:    rev,
		liveMatched: true,
		source:      healthySource,
		nodes:       buildNetworkNodes(statusHealthy, service, healthySource, true, false),
	}
	c.collectNetworkTopology(t.Context(), &snap, 0)
	if snap.liveMatched {
		t.Fatal("collectNetworkTopology did not clear liveMatched on revision mismatch")
	}
}

func TestRelayChainExcludesSelfAndEnforcesMaxTTL(t *testing.T) {
	// Even when Self (1) has Relay=true and a stale edge 1 <-> 4 appears in a
	// topology snapshot, relayChain must never route "via 2 -> 1" back through Self.
	topoWithStaleSelfEdge := &ctl.Topology{
		Self: 1,
		Nodes: []ctl.TopologyNode{
			{ID: 1, Relay: true, HasLSA: true, Links: []node.TopologyLink{{Peer: 2, CostMS: 5}, {Peer: 4, CostMS: 5}}},
			{ID: 2, Relay: true, HasLSA: true, Links: []node.TopologyLink{{Peer: 1, CostMS: 5}, {Peer: 3, CostMS: 20}}},
			{ID: 3, Relay: true, HasLSA: true, Links: []node.TopologyLink{{Peer: 2, CostMS: 20}, {Peer: 4, CostMS: 20}}},
			{ID: 4, HasLSA: true, Links: []node.TopologyLink{{Peer: 1, CostMS: 5}, {Peer: 3, CostMS: 20}}},
		},
	}
	g := buildDiagnosticGraph(topoWithStaleSelfEdge)
	if got := relayChain(g, 1, 2, 4); !slices.Equal(got, []uint8{2, 3}) {
		t.Fatalf("relayChain routed back through Self or missed valid relay path: got %v, want [2 3]", got)
	}

	// Build a linear relay chain of length k between self=1 and dest=k+2:
	// k=7 relays -> 8 hops (== wire.MaxTTL) is valid;
	// k=8 relays -> 9 hops (> wire.MaxTTL) exceeds TTL and falls back to [firstHop].
	buildChain := func(relays int) (*ctl.Topology, uint8) {
		dest := uint8(relays + 2)
		nodes := make([]ctl.TopologyNode, 0, relays+2)
		for id := uint8(1); id <= dest; id++ {
			var links []node.TopologyLink
			if id > 1 {
				links = append(links, node.TopologyLink{Peer: id - 1, CostMS: 10})
			}
			if id < dest {
				links = append(links, node.TopologyLink{Peer: id + 1, CostMS: 10})
			}
			nodes = append(nodes, ctl.TopologyNode{ID: id, Relay: id > 1 && id < dest, HasLSA: true, Links: links})
		}
		return &ctl.Topology{Self: 1, Nodes: nodes}, dest
	}

	topo7, dest7 := buildChain(wire.MaxTTL - 1)
	want7 := []uint8{2, 3, 4, 5, 6, 7, 8}
	if got := relayChain(buildDiagnosticGraph(topo7), 1, 2, dest7); !slices.Equal(got, want7) {
		t.Fatalf("MaxTTL-1 relay chain = %v, want %v", got, want7)
	}

	topo8, dest8 := buildChain(wire.MaxTTL)
	if got := relayChain(buildDiagnosticGraph(topo8), 1, 2, dest8); !slices.Equal(got, []uint8{2}) {
		t.Fatalf("over-TTL (%d relays, %d hops) chain = %v, want fallback [2]", wire.MaxTTL, wire.MaxTTL+1, got)
	}
}
