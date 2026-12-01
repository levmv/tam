package acl_test

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"tam/internal/acl"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
)

func fixture(t *testing.T, count int, restricted bool) *testnet.Network {
	t.Helper()
	n, err := testnet.New([32]byte{42}, count, restricted)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	return n
}

func compile(t *testing.T, n *testnet.Network) *acl.Policy {
	t.Helper()
	p, err := acl.Compile(n.Service, n.Source, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func view(t *testing.T, p *acl.Policy, id uint8) *roster.NodeView {
	t.Helper()
	v, ok := p.View(id)
	if !ok {
		t.Fatalf("missing view %d", id)
	}
	return v
}

func nodeSelector(n roster.SourceNode) roster.Selector {
	ref := n.Identity.Ref()
	return roster.Selector{Kind: "node", Node: &ref}
}

func sortRules(rules []roster.Rule) {
	selector := func(a, b roster.Selector) int {
		if c := cmp.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		if a.Kind == "node" {
			return cmp.Compare(a.Node.NodeID, b.Node.NodeID)
		}
		return cmp.Compare(a.Group, b.Group)
	}
	slices.SortFunc(rules, func(a, b roster.Rule) int {
		if c := selector(a.Source, b.Source); c != 0 {
			return c
		}
		return selector(a.Destination, b.Destination)
	})
}

func TestDefaultRulesAndFunctions(t *testing.T) {
	for _, restricted := range []bool{false, true} {
		t.Run(fmt.Sprint(restricted), func(t *testing.T) {
			n := fixture(t, 4, restricted)
			n.Source.Nodes[1].Functions = roster.Functions{Exit: true, Lan: true, Relay: true}
			n.Source.Nodes[2].Functions.Exit = true // Private exit, outside exits.
			n.Source.Groups[0].Members = []roster.NodeRef{n.Source.Nodes[1].Identity.Ref()}
			p := compile(t, n)
			checkOracle(t, n, p)
			first, other := view(t, p, 1), view(t, p, 4)
			if restricted && len(first.Outbound) != 1 || !restricted && len(first.Outbound) != 3 {
				t.Fatal("trusted membership did not control default access")
			}
			if len(other.Outbound) != 1 || other.Outbound[0].Node.NodeID != 2 || !other.Outbound[0].Rights.Exit {
				t.Fatal("ordinary new member inherited broad or private exit access")
			}
			before, err := roster.EncodeSource(n.Source, n.Service, roster.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			n.Source.Nodes[1].Functions = roster.Functions{}
			off := compile(t, n)
			checkOracle(t, n, off)
			if len(view(t, off, 4).Outbound) != 0 || len(view(t, off, 4).Background) != 0 {
				t.Fatal("disabled service retained effective access")
			}
			n.Source.Nodes[1].Functions = roster.Functions{Exit: true, Lan: true, Relay: true}
			after, _ := roster.EncodeSource(n.Source, n.Service, roster.DefaultLimits())
			if !bytes.Equal(before, after) {
				t.Fatal("compilation edited source groups or rules")
			}
			if !reflect.DeepEqual(view(t, p, 4), view(t, compile(t, n), 4)) {
				t.Fatal("re-enabling functions did not restore grants")
			}
		})
	}
}

func TestVisibilityAndTransport(t *testing.T) {
	n := fixture(t, 5, true)
	for i := range n.Source.Nodes {
		n.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayNone}
		n.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "public", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:40123"),
			Addresses: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 40123)}}}
	}
	n.Source.Rules = []roster.Rule{{Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[1]), Rights: roster.Rights{TCP: []roster.Interval{{22, 22}}}}}
	n.Source.Nodes[2].Functions.Relay = true // LSA-only identity, no admission.
	p := compile(t, n)
	checkOracle(t, n, p)
	server := view(t, p, 2)
	if len(server.Names) != 1 || len(server.Dial) != 0 || len(server.Admissions) != 1 || len(server.Peers) != 2 {
		t.Fatal("incoming server received client directory or LSA key granted a session")
	}
	if v := view(t, p, 3); len(v.Peers) != 4 || len(v.Names) != 1 || len(v.Admissions) != 0 {
		t.Fatal("relay technical graph disclosed names or granted sessions")
	}
	// A relay selection admits both ends but shares dial data only with the selector.
	n.Source.Nodes[0].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{n.Source.Nodes[2].Identity.Ref()}}
	p = compile(t, n)
	checkOracle(t, n, p)
	n.Source.Rules = append(n.Source.Rules, roster.Rule{Source: nodeSelector(n.Source.Nodes[1]), Destination: nodeSelector(n.Source.Nodes[2]), Rights: roster.Rights{Echo: true}})
	sortRules(n.Source.Rules)
	checkOracle(t, n, compile(t, n))
}

func TestUDPReceiveCredentialsFollowAdmissionWithoutPublishingAddresses(t *testing.T) {
	n := fixture(t, 3, true)
	n.Source.Nodes[2].Functions.Relay = true
	for i := range n.Source.Nodes {
		n.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayNone}
		n.Source.Nodes[i].Endpoints = []roster.Endpoint{{
			Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:40123"),
			Addresses: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 40123)},
			Envelope:  envelope.KeySet{Current: envelope.Secret{byte(i + 1)}},
		}}
	}
	n.Source.Rules = []roster.Rule{{
		Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[1]),
		Rights: roster.Rights{TCP: []roster.Interval{{22, 22}}},
	}}
	p := compile(t, n)
	client, server, observer := view(t, p, 1), view(t, p, 2), view(t, p, 3)
	if len(client.Admissions) != 1 || client.Admissions[0].UDPEnvelope[0].Current != (envelope.Secret{2}) {
		t.Fatal("UDP dialer did not get the listener's credentials")
	}
	if len(server.Admissions) != 1 || server.Admissions[0].UDPEnvelope[0].Current != (envelope.Secret{1}) ||
		len(server.Dial) != 0 || len(server.Names) != 1 {
		t.Fatal("UDP listener needs return credentials without a dial directory")
	}
	if len(observer.Admissions) != 0 || len(observer.Peers) != 2 {
		t.Fatal("visibility of the LSA graph gave an unrelated relay a link admission")
	}
}

func TestTCPDialCredentialsFollowDialPermission(t *testing.T) {
	n := fixture(t, 2, true)
	keys := envelope.KeySet{Current: envelope.Secret{1}, Previous: envelope.Secret{2}, PreviousUntil: 1_800_000_000}
	for i := range n.Source.Nodes {
		n.Source.Nodes[i].Endpoints = []roster.Endpoint{{
			Name: "tcp4", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:40123"),
			Addresses: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 40123)},
			Envelope:  keys,
		}}
	}
	n.Source.Rules = []roster.Rule{{
		Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[1]),
		Rights: roster.Rights{Echo: true},
	}}
	p := compile(t, n)
	client, server := view(t, p, 1), view(t, p, 2)
	if len(client.Dial) != 1 || len(client.Dial[0].Endpoints) != 1 || client.Dial[0].Endpoints[0].Envelope != keys {
		t.Fatal("TCP dialer is missing the listener's credentials")
	}
	if len(server.Dial) != 0 || len(server.Admissions) != 1 {
		t.Fatal("incoming-only peer received a TCP dial target or lost its admission")
	}
}

func TestWSSURLFollowsDialPermission(t *testing.T) {
	n := fixture(t, 2, true)
	const target = "wss://example.test/test-upgrade"
	for i := range n.Source.Nodes {
		n.Source.Nodes[i].Endpoints = []roster.Endpoint{{
			Name: "wss", Profile: roster.WSS, WSSSocket: "/run/tam/ws.sock", WSSURL: target,
		}}
	}
	n.Source.Rules = []roster.Rule{{
		Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[1]),
		Rights: roster.Rights{Echo: true},
	}}
	p := compile(t, n)
	client, listener := view(t, p, 1), view(t, p, 2)
	if len(client.Dial) != 1 || len(client.Dial[0].Endpoints) != 1 || client.Dial[0].Endpoints[0].WSSURL != target {
		t.Fatal("WSS dialer is missing the private destination")
	}
	if len(listener.Dial) != 0 || len(listener.Admissions) != 1 {
		t.Fatal("incoming-only peer received a WSS dial target or lost its admission")
	}
}

func TestMembersAndOrdinaryGroupSemantics(t *testing.T) {
	n := fixture(t, 2, false)
	p := compile(t, n)
	if len(view(t, p, 1).Outbound) != 1 {
		t.Fatal("initial member missing")
	}
	added := fixture(t, 3, false)
	n.Source.Nodes = append(n.Source.Nodes, added.Source.Nodes[2])
	n.Service.Members = append(n.Service.Members, added.Service.Members[2])
	p = compile(t, n)
	checkOracle(t, n, p)
	if len(view(t, p, 1).Outbound) != 2 || len(view(t, p, 3).Outbound) != 0 {
		t.Fatal("members did not expand, or new member became trusted implicitly")
	}
	// Explicit membership grants access through the ordinary rule.
	n.Source.Groups[1].Members = append(n.Source.Groups[1].Members, n.Source.Nodes[2].Identity.Ref())
	p = compile(t, n)
	if len(view(t, p, 3).Outbound) != 2 {
		t.Fatal("explicit trusted assignment was ignored")
	}
	// Removing the rule removes access despite the name and membership.
	n.Source.Rules = n.Source.Rules[1:]
	p = compile(t, n)
	checkOracle(t, n, p)
	if len(view(t, p, 1).Outbound) != 0 || len(view(t, p, 3).Outbound) != 0 {
		t.Fatal("trusted group name has hidden privileges")
	}
}

func TestReplacementAndStaleReferences(t *testing.T) {
	n := fixture(t, 3, false)
	n.Source.Nodes[1].Functions.Relay = true
	old := n.Source.Nodes[1].Identity
	n.Source.Groups[0].Members = []roster.NodeRef{old.Ref()}
	n.Source.Nodes[0].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{old.Ref()}}
	n.Source.Rules = append(n.Source.Rules, roster.Rule{Source: nodeSelector(n.Source.Nodes[1]), Destination: nodeSelector(n.Source.Nodes[2]), Rights: roster.Rights{Echo: true}})
	sortRules(n.Source.Rules)
	before := compile(t, n)
	key := keys.DeriveNode([32]byte{91})
	defer key.Close()
	current := roster.Identity{NodeID: old.NodeID, DHPublic: roster.Key(key.DHPublic()), SignPublic: roster.Key(key.SignPublic())}
	n.Source.Nodes[1].Identity = current
	n.Service.Members[1] = roster.Member{NodeID: current.NodeID, DHHash: roster.KeyHash(current.DHPublic), SignHash: roster.KeyHash(current.SignPublic)}
	if _, err := acl.Compile(n.Service, n.Source, roster.DefaultLimits()); err == nil {
		t.Fatal("same NodeID/name silently inherited old-key references")
	}
	// An explicit administrative transfer must rewrite all current references.
	n.Source.Groups[0].Members[0] = current.Ref()
	n.Source.Nodes[0].ConnectRelays.Nodes[0] = current.Ref()
	n.Source.Rules[len(n.Source.Rules)-1].Source = nodeSelector(n.Source.Nodes[1])
	p := compile(t, n)
	checkOracle(t, n, p)
	if !reflect.DeepEqual(view(t, before, 2).Outbound, view(t, p, 2).Outbound) || view(t, p, 1).Admissions[0].Node != current.Ref() {
		t.Fatal("explicit replacement lost current rights or retained old key")
	}
	// A second replacement uses the edited source, not historical grants.
	n.Source.Rules = n.Source.Rules[:len(n.Source.Rules)-1]
	if len(view(t, compile(t, n), 2).Outbound) != 0 {
		t.Fatal("removed permission returned after replacement")
	}
}

func TestEmptyMembership(t *testing.T) {
	n := fixture(t, 1, true)
	n.Service.Members = nil
	n.Source = roster.Source{PayloadVersion: roster.SourceVersion}
	p := compile(t, n)
	if _, ok := p.View(1); ok || len(p.Source().Nodes) != 0 {
		t.Fatal("empty membership retained a node view")
	}
	limits := roster.DefaultLimits()
	limits.Body = 1
	if _, err := acl.Compile(n.Service, n.Source, limits); !errors.Is(err, roster.ErrSize) {
		t.Fatalf("source-only body budget: %v", err)
	}
}

func TestSparseNodeIDs(t *testing.T) {
	n := fixture(t, 3, true)
	for i, id := range []uint8{7, 119, 254} {
		n.Source.Nodes[i].Identity.NodeID = id
		n.Service.Members[i].NodeID = id
		n.Source.Nodes[i].Functions.Relay = i == 1
	}
	n.Source.Rules = []roster.Rule{{Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[2]), Rights: roster.Rights{Echo: true}}}
	p := compile(t, n)
	checkOracle(t, n, p)
	if _, ok := p.View(1); ok {
		t.Fatal("node index was mistaken for NodeID")
	}
}

func TestIntervalBudgetAndCanonicalUnion(t *testing.T) {
	n := fixture(t, 33, true)
	var intervals []roster.Interval
	for p := uint16(1); p < 256; p += 2 {
		intervals = append(intervals, roster.Interval{p, p})
	}
	n.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "members"}, Destination: nodeSelector(n.Source.Nodes[32]), Rights: roster.Rights{TCP: intervals, UDP: intervals}}}
	p := compile(t, n)
	v := view(t, p, 33)
	if len(v.Inbound) != 32 || len(v.Inbound[0].Rights.TCP) != 128 {
		t.Fatal("exact inbound limit rejected or truncated")
	}
	n.Source.Rules = append(n.Source.Rules, roster.Rule{Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[32]), Rights: roster.Rights{TCP: []roster.Interval{{300, 300}}}})
	sortRules(n.Source.Rules)
	if _, err := acl.Compile(n.Service, n.Source, roster.DefaultLimits()); !errors.Is(err, roster.ErrSize) {
		t.Fatalf("8193 intervals: %v", err)
	}
	// A wide grant collapses the many intervals; limits count the union.
	n.Source.Rules[len(n.Source.Rules)-1].Rights.TCP = []roster.Interval{{1, 65535}}
	compile(t, n)
	n = fixture(t, 2, true)
	n.Source.Rules = []roster.Rule{
		{Source: roster.Selector{Kind: "members"}, Destination: nodeSelector(n.Source.Nodes[1]), Rights: roster.Rights{TCP: []roster.Interval{{65534, 65534}}}},
		{Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[1]), Rights: roster.Rights{TCP: []roster.Interval{{65535, 65535}}}},
	}
	sortRules(n.Source.Rules)
	if got := view(t, compile(t, n), 2).Inbound[0].Rights.TCP; !slices.Equal(got, []roster.Interval{{65534, 65535}}) {
		t.Fatalf("adjacency at uint16 boundary: %v", got)
	}
}

func TestPolicyOwnershipAndSigningErrors(t *testing.T) {
	n := fixture(t, 2, false)
	p := compile(t, n)
	v := view(t, p, 1)
	v.Outbound[0].Rights.TCP[0][0] = 999
	v.Admissions[0].Profiles[0] = roster.WSS
	source := p.Source()
	source.Rules = nil
	service := p.Service()
	service.Members[0].DHHash = roster.Key{}
	n.Source.Nodes[0].Name = "edited"
	if v := view(t, p, 1); v.Self.Name == "edited" || v.Outbound[0].Rights.TCP[0][0] != 1 || v.Admissions[0].Profiles[0] != roster.TCP || len(p.Source().Rules) != 2 {
		t.Fatal("caller mutation changed frozen policy")
	}
	if _, ok := p.View(0); ok {
		t.Fatal("view for administrative recipient")
	}
	for _, entropy := range [][]byte{nil, make([]byte, 63), make([]byte, 64*3-1)} {
		if _, err := p.Sign(roster.LocalNetworkKey{Network: n.Keys}, 1, nil, bytes.NewReader(entropy)); !errors.Is(err, roster.ErrRandom) {
			t.Fatalf("short entropy: %v", err)
		}
	}
	if _, err := p.Sign(roster.LocalNetworkKey{Network: n.Keys}, 2, nil, nil); !errors.Is(err, roster.ErrHistory) {
		t.Fatalf("invalid history: %v", err)
	}
	wrong := keys.DeriveNetwork([32]byte{11})
	defer wrong.Close()
	if _, err := p.Sign(roster.LocalNetworkKey{Network: wrong}, 1, nil, nil); !errors.Is(err, roster.ErrNetwork) {
		t.Fatalf("wrong network: %v", err)
	}
	wrong.Close()
	if _, err := p.Sign(roster.LocalNetworkKey{Network: wrong}, 1, nil, nil); !errors.Is(err, keys.ErrClosed) {
		t.Fatalf("closed signing key: %v", err)
	}
	limits := roster.DefaultLimits()
	limits.View = 1
	if _, err := acl.Compile(n.Service, n.Source, limits); !errors.Is(err, roster.ErrSize) {
		t.Fatalf("view byte budget: %v", err)
	}
	limits = roster.DefaultLimits()
	limits.Body = 1
	if _, err := acl.Compile(n.Service, n.Source, limits); !errors.Is(err, roster.ErrSize) {
		t.Fatalf("body byte budget: %v", err)
	}
}

func TestExitIPv6DisclosedOnlyToExitGrantees(t *testing.T) {
	n := fixture(t, 3, true)
	n.Source.Nodes[1].Functions = roster.Functions{Exit: true, ExitIPv6: true}
	n.Source.Rules = []roster.Rule{
		{Source: nodeSelector(n.Source.Nodes[0]), Destination: nodeSelector(n.Source.Nodes[1]), Rights: roster.Rights{Exit: true}},
		{Source: nodeSelector(n.Source.Nodes[2]), Destination: nodeSelector(n.Source.Nodes[1]), Rights: roster.Rights{Echo: true}},
	}
	p := compile(t, n)
	checkOracle(t, n, p)
	grantee, exit, other := view(t, p, 1), view(t, p, 2), view(t, p, 3)
	if !exit.Self.Functions.ExitIPv6 {
		t.Fatal("exit view lost own ExitIPv6 capability")
	}
	if len(grantee.Peers) != 1 || !grantee.Peers[0].ExitIPv6 {
		t.Fatalf("exit grantee did not learn Peer.ExitIPv6: %+v", grantee.Peers)
	}
	if len(other.Peers) != 1 || other.Peers[0].ExitIPv6 {
		t.Fatalf("non-exit peer learned Peer.ExitIPv6: %+v", other.Peers)
	}
}
