package netpolicy

import (
	"net/netip"
	"testing"

	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/testnet"
)

// policyWithRights compiles one directed rule between node 1 and node 2 for the
// mesh-flow tests. The fixture starts with host 1 as the local node.
func policyWithRights(t *testing.T, f *testnet.Network, rights roster.Rights) *rostersync.Policy {
	t.Helper()
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &from},
		Destination: roster.Selector{Kind: "node", Node: &to},
		Rights:      rights,
	}}
	return publishedPolicy(t, f, 1, nil)
}

func meshFlow(t *testing.T, f *testnet.Network, from, to uint8, ipv6 bool, protocol uint8, port uint16) flow {
	t.Helper()
	source, err := f.Service.Address(from, ipv6, false)
	if err != nil {
		t.Fatal(err)
	}
	destination, err := f.Service.Address(to, ipv6, false)
	if err != nil {
		t.Fatal(err)
	}
	return flow{source: source, destination: destination, protocol: protocol, port: port}
}

// keep decides which established mesh flows survive a policy change. Port
// intervals are compared at their boundaries, and the protocol selects which
// interval list applies.
func TestKeepMatchesProtocolAndPortBoundaries(t *testing.T) {
	f, err := testnet.New([32]byte{91}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	policy := policyWithRights(t, f, roster.Rights{TCP: []roster.Interval{{1000, 2000}}})
	p := newFlowPolicy(Config{Service: f.Service, SelfID: 1, Interface: "tam0"}, rostersync.PolicyChange{Before: policy, After: policy})
	for _, tc := range []struct {
		name     string
		protocol uint8
		port     uint16
		keep     bool
	}{
		{"tcp below range", 6, 999, false},
		{"tcp first port", 6, 1000, true},
		{"tcp last port", 6, 2000, true},
		{"tcp above range", 6, 2001, false},
		{"udp has no grants", 17, 1000, false},
		{"echo is not granted", 1, 0, false},
		{"other protocol is dropped", 47, 1000, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.keep(meshFlow(t, f, 1, 2, false, tc.protocol, tc.port), AuthorizationMark); got != tc.keep {
				t.Fatalf("keep(%d/%d) = %t, want %t", tc.protocol, tc.port, got, tc.keep)
			}
		})
	}
}

func TestKeepSeparatesUDPAndEchoRights(t *testing.T) {
	f, err := testnet.New([32]byte{92}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	policy := policyWithRights(t, f, roster.Rights{UDP: []roster.Interval{{5353, 5353}}, Echo: true})
	p := newFlowPolicy(Config{Service: f.Service, SelfID: 1}, rostersync.PolicyChange{Before: policy, After: policy})
	for _, tc := range []struct {
		name     string
		ipv6     bool
		protocol uint8
		port     uint16
		keep     bool
	}{
		{"udp granted port", false, 17, 5353, true},
		{"udp other port", false, 17, 5354, false},
		{"tcp is not granted", false, 6, 5353, false},
		{"icmpv4 echo", false, 1, 0, true},
		{"icmpv6 echo", true, 58, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.keep(meshFlow(t, f, 1, 2, tc.ipv6, tc.protocol, tc.port), AuthorizationMark); got != tc.keep {
				t.Fatalf("keep(%d/%d) = %t, want %t", tc.protocol, tc.port, got, tc.keep)
			}
		})
	}
}

func TestKeepRejectsPeerWithoutGrant(t *testing.T) {
	f, err := testnet.New([32]byte{93}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	policy := policyWithRights(t, f, roster.Rights{TCP: []roster.Interval{{1, 65535}}})
	p := newFlowPolicy(Config{Service: f.Service, SelfID: 1}, rostersync.PolicyChange{Before: policy, After: policy})
	if !p.keep(meshFlow(t, f, 1, 2, false, 6, 4242), AuthorizationMark) {
		t.Fatal("granted peer lost its flow")
	}
	if p.keep(meshFlow(t, f, 1, 3, false, 6, 4242), AuthorizationMark) {
		t.Fatal("peer outside the rules kept a flow")
	}
}

func TestKeepExitRequiresRightFunctionAndPublicDestination(t *testing.T) {
	f, err := testnet.New([32]byte{94}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Functions.Exit = true
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &to},
		Destination: roster.Selector{Kind: "node", Node: &from},
		Rights:      roster.Rights{Exit: true},
	}}
	policy := publishedPolicy(t, f, 1, nil)
	p := newFlowPolicy(Config{Service: f.Service, SelfID: 1, IPv4Exit: true}, rostersync.PolicyChange{Before: policy, After: policy})
	public := netip.MustParseAddr("1.1.1.1")
	caller := meshFlow(t, f, 2, 1, false, 6, 443).source
	flowTo := func(destination netip.Addr) flow {
		return flow{source: caller, destination: destination, protocol: 6, port: 443}
	}
	if !p.keepExit(flowTo(public)) {
		t.Fatal("granted exit dropped a public flow")
	}
	if p.keepExit(flowTo(netip.MustParseAddr("10.0.0.1"))) {
		t.Fatal("exit kept a non-public destination")
	}
	if p.keepExit(flow{source: netip.MustParseAddr("2606:4700::1"), destination: public, protocol: 6, port: 443}) {
		t.Fatal("exit kept an IPv6 caller")
	}
	noFunction := newFlowPolicy(Config{Service: f.Service, SelfID: 1}, rostersync.PolicyChange{Before: policy, After: policy})
	if noFunction.keepExit(flowTo(public)) {
		t.Fatal("flow survived a missing IPv4 exit function")
	}
	revoked := *policy
	revoked.View.Inbound = nil
	noGrant := newFlowPolicy(p.config, rostersync.PolicyChange{Before: policy, After: &revoked})
	if noGrant.keepExit(flowTo(public)) {
		t.Fatal("flow survived revocation of its exit grant")
	}
}

func TestKeepProxyEgressAllowsPublicIPv4AndIPv6(t *testing.T) {
	f, err := testnet.New([32]byte{95}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Functions.Exit = true
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &to},
		Destination: roster.Selector{Kind: "node", Node: &from},
		Rights:      roster.Rights{Exit: true},
	}}
	policy := publishedPolicy(t, f, 1, nil)
	dns := netip.MustParseAddrPort("198.51.100.2:53")
	cfg := Config{Service: f.Service, SelfID: 1, ProxyExit: true, ProxyDNS: []netip.AddrPort{dns}}
	p := newFlowPolicy(cfg, rostersync.PolicyChange{Before: policy, After: policy})
	for _, tc := range []struct {
		name     string
		owner    uint8
		dest     string
		protocol uint8
		port     uint16
		keep     bool
	}{
		{"public ipv4 tcp for peer", 2, "1.1.1.1", 6, 443, true},
		{"public ipv6 tcp for peer", 2, "2606:4700:4700::1111", 6, 443, true},
		{"public ipv6 tcp for self", 1, "2a11:6c7:1202:7007::2", 6, 443, true},
		{"public ipv6 udp rejected", 2, "2606:4700:4700::1111", 17, 443, false},
		{"ipv6 loopback rejected", 2, "::1", 6, 443, false},
		{"ipv6 doc range rejected", 2, "2001:db8::1", 6, 443, false},
		{"ipv6 ula rejected", 2, "fd42:44::2", 6, 443, false},
		{"ipv6 link-local rejected", 2, "fe80::1", 6, 443, false},
		{"configured dns udp kept", 2, "198.51.100.2", 17, 53, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := flow{destination: netip.MustParseAddr(tc.dest), protocol: tc.protocol, port: tc.port}
			if got := p.keepProxyEgress(f, tc.owner); got != tc.keep {
				t.Fatalf("keepProxyEgress(%s) = %t, want %t", tc.dest, got, tc.keep)
			}
		})
	}
	revoked := *policy
	revoked.View.Inbound = nil
	noGrant := newFlowPolicy(cfg, rostersync.PolicyChange{Before: policy, After: &revoked})
	if noGrant.keepProxyEgress(flow{destination: netip.MustParseAddr("2606:4700:4700::1111"), protocol: 6, port: 443}, 2) {
		t.Fatal("IPv6 proxy egress flow survived exit grant revocation")
	}
	if !noGrant.keepProxyEgress(flow{destination: netip.MustParseAddr("2606:4700:4700::1111"), protocol: 6, port: 443}, 1) {
		t.Fatal("self IPv6 proxy egress flow was dropped when peer grant was revoked")
	}
}

func TestKeepExitIPv6RequiresCapabilityAndPublicDestination(t *testing.T) {
	f, err := testnet.New([32]byte{96}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Functions = roster.Functions{Exit: true, ExitIPv6: true}
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &to},
		Destination: roster.Selector{Kind: "node", Node: &from},
		Rights:      roster.Rights{Exit: true},
	}}
	policy := publishedPolicy(t, f, 1, nil)
	p := newFlowPolicy(Config{Service: f.Service, SelfID: 1, IPv4Exit: true, IPv6Exit: true}, rostersync.PolicyChange{Before: policy, After: policy})
	public6 := netip.MustParseAddr("2606:4700:4700::1111")
	caller6 := meshFlow(t, f, 2, 1, true, 6, 443).source
	flowTo := func(dest netip.Addr) flow {
		return flow{source: caller6, destination: dest, protocol: 6, port: 443}
	}
	if !p.keepExit(flowTo(public6)) {
		t.Fatal("granted IPv6 exit dropped a public flow")
	}
	if p.keepExit(flowTo(netip.MustParseAddr("fd42:99::1"))) || p.keepExit(flowTo(netip.MustParseAddr("2001:db8::1"))) {
		t.Fatal("IPv6 exit kept a non-public destination")
	}
	disabledConfig := newFlowPolicy(Config{Service: f.Service, SelfID: 1, IPv4Exit: true}, rostersync.PolicyChange{Before: policy, After: policy})
	if disabledConfig.keepExit(flowTo(public6)) {
		t.Fatal("IPv6 exit flow survived disabled IPv6Exit config")
	}
	noIPv6 := *policy
	noIPv6.View.Self.Functions.ExitIPv6 = false
	revoked := newFlowPolicy(p.config, rostersync.PolicyChange{Before: policy, After: &noIPv6})
	if revoked.keepExit(flowTo(public6)) {
		t.Fatal("IPv6 exit flow survived ExitIPv6 disable in roster")
	}
}
