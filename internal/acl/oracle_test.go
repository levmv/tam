package acl_test

import (
	json "encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"tam/internal/acl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

// The oracle enumerates individual ports and tests each rule against each pair.
// It deliberately shares neither interval merging nor rule expansion/caching
// with the compiler. Directory and LSA expectations are derived separately.
func oracleRights(s roster.Source, a, b roster.SourceNode) roster.Rights {
	var tcp, udp [65536]bool
	rights := roster.Rights{}
	if a.Identity == b.Identity {
		return rights
	}
	for _, rule := range s.Rules {
		if !matches(s, rule.Source, a.Identity.Ref()) || !matches(s, rule.Destination, b.Identity.Ref()) {
			continue
		}
		for protocol, intervals := range [][]roster.Interval{rule.Rights.TCP, rule.Rights.UDP} {
			ports := &tcp
			if protocol == 1 {
				ports = &udp
			}
			for _, interval := range intervals {
				for port := int(interval[0]); port <= int(interval[1]); port++ {
					ports[port] = true
				}
			}
		}
		rights.Echo = rights.Echo || rule.Rights.Echo
		rights.Exit = rights.Exit || rule.Rights.Exit && b.Functions.Exit
		rights.Lan = rights.Lan || rule.Rights.Lan && b.Functions.Lan
	}
	for protocol, ports := range []*[65536]bool{&tcp, &udp} {
		var intervals []roster.Interval
		for p := 1; p <= 65535; p++ {
			if !ports[p] {
				continue
			}
			lo := p
			for p < 65535 && ports[p+1] {
				p++
			}
			intervals = append(intervals, roster.Interval{uint16(lo), uint16(p)})
		}
		if protocol == 0 {
			rights.TCP = intervals
		} else {
			rights.UDP = intervals
		}
	}
	return rights
}

func matches(s roster.Source, selector roster.Selector, ref roster.NodeRef) bool {
	if selector.Kind == "members" {
		return true
	}
	if selector.Kind == "node" {
		return *selector.Node == ref
	}
	for _, g := range s.Groups {
		if g.Name == selector.Group {
			return slices.Contains(g.Members, ref)
		}
	}
	return false
}

func oracleBackground(a, b roster.SourceNode) bool {
	if a.Identity == b.Identity || !b.Functions.Relay {
		return false
	}
	return a.ConnectRelays.Mode == roster.RelayAll || slices.Contains(a.ConnectRelays.Nodes, b.Identity.Ref())
}

func checkOracle(t *testing.T, n *testnet.Network, p *acl.Policy) {
	t.Helper()
	nodes := n.Source.Nodes
	rights := make([][]roster.Rights, len(nodes))
	for i, a := range nodes {
		rights[i] = make([]roster.Rights, len(nodes))
		for j, b := range nodes {
			rights[i][j] = oracleRights(n.Source, a, b)
		}
	}
	admitted := func(i, j int) bool {
		return !rights[i][j].Empty() || !rights[j][i].Empty() || oracleBackground(nodes[i], nodes[j]) || oracleBackground(nodes[j], nodes[i])
	}
	authors := func(i int) []uint8 {
		var result []uint8
		for j, b := range nodes {
			if i == j || nodes[i].Functions.Relay || b.Functions.Relay || admitted(i, j) {
				result = append(result, b.Identity.NodeID)
			}
		}
		return result
	}
	for i, a := range nodes {
		got := view(t, p, a.Identity.NodeID)
		want := roster.NodeView{PayloadVersion: roster.PayloadVersion, Self: roster.LocalNode{
			Identity: a.Identity, Name: a.Name, Functions: a.Functions, Endpoints: a.Endpoints}, LSAAuthors: authors(i)}
		for j, b := range nodes {
			if i == j {
				want.Names = append(want.Names, roster.Name{NodeID: a.Identity.NodeID, Name: a.Name})
				continue
			}
			if !rights[i][j].Empty() {
				want.Outbound = append(want.Outbound, roster.Grant{Node: b.Identity.Ref(), Rights: rights[i][j]})
			}
			if !rights[j][i].Empty() {
				want.Inbound = append(want.Inbound, roster.Grant{Node: b.Identity.Ref(), Rights: rights[j][i]})
			}
			if admitted(i, j) {
				want.Admissions = append(want.Admissions, roster.Admission{Node: b.Identity.Ref(),
					Profiles: []roster.Profile{roster.TCP, roster.UDP, roster.WSS}})
				if a.Functions.Relay {
					want.LSAGrants = append(want.LSAGrants, roster.LSAGrant{Recipient: b.Identity.Ref(), Authors: authors(j)})
				}
			}
			if a.Functions.Relay || b.Functions.Relay || admitted(i, j) {
				want.Peers = append(want.Peers, roster.Peer{Identity: b.Identity, Relay: b.Functions.Relay, ExitIPv6: b.Functions.ExitIPv6 && rights[i][j].Exit})
			}
			background := oracleBackground(a, b)
			if background {
				want.Background = append(want.Background, b.Identity.Ref())
			}
			if !rights[i][j].Empty() || background {
				want.Names = append(want.Names, roster.Name{NodeID: b.Identity.NodeID, Name: b.Name})
				dial := roster.Dial{Node: b.Identity.Ref()}
				for _, ep := range b.Endpoints {
					if len(ep.Addresses) > 0 {
						dial.Endpoints = append(dial.Endpoints, roster.DialEndpoint{Name: ep.Name, Profile: ep.Profile, Addresses: ep.Addresses})
					}
				}
				if len(dial.Endpoints) > 0 {
					want.Dial = append(want.Dial, dial)
				}
			}
		}
		// Compare resolved fields without the wire normalizer: otherwise a field
		// accidentally dropped by that normalizer could disappear on both sides.
		// JSON here only makes nil/empty allocation choices immaterial.
		if err := roster.ValidateView(want, n.Service); err != nil {
			t.Fatal(err)
		}
		aBytes, err := json.Marshal(got, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		bBytes, err := json.Marshal(want, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(aBytes, bBytes) {
			t.Fatalf("node %d differs from independent oracle\ngot  %s\nwant %s", a.Identity.NodeID, aBytes, bBytes)
		}
	}
}

func TestRandomPoliciesAgainstPortSetOracle(t *testing.T) {
	var state uint64 = 0x12345678
	draw := func(n uint64) uint64 {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		return state % n
	}
	for iteration := 0; iteration < 40; iteration++ {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			n := fixture(t, 6, true)
			n.Source.Groups = nil
			n.Source.Rules = nil
			for g := 0; g < 4; g++ {
				group := roster.Group{Name: fmt.Sprintf("group-%d", g)}
				for _, node := range n.Source.Nodes {
					if draw(2) == 1 {
						group.Members = append(group.Members, node.Identity.Ref())
					}
				}
				n.Source.Groups = append(n.Source.Groups, group)
			}
			for i := range n.Source.Nodes {
				node := &n.Source.Nodes[i]
				exit := draw(2) == 1
				node.Functions = roster.Functions{Relay: draw(2) == 1, Exit: exit, ExitIPv6: exit && draw(2) == 1, Lan: draw(2) == 1}
				node.ConnectRelays = roster.RelaySelection{Mode: roster.RelayMode(draw(3))}
				if node.ConnectRelays.Mode == roster.RelayList {
					node.ConnectRelays.Nodes = []roster.NodeRef{n.Source.Nodes[draw(uint64(len(n.Source.Nodes)))].Identity.Ref()}
				}
			}
			selectors := []roster.Selector{{Kind: "members"}}
			for _, group := range n.Source.Groups {
				selectors = append(selectors, roster.Selector{Kind: "group", Group: group.Name})
			}
			for _, node := range n.Source.Nodes {
				selectors = append(selectors, nodeSelector(node))
			}
			for r := 0; r < 24; r++ {
				rule := roster.Rule{Source: selectors[draw(uint64(len(selectors)))], Destination: selectors[draw(uint64(len(selectors)))]}
				duplicate := false
				for _, previous := range n.Source.Rules {
					duplicate = duplicate || reflect.DeepEqual(previous.Source, rule.Source) && reflect.DeepEqual(previous.Destination, rule.Destination)
				}
				if duplicate {
					continue
				}
				for port := uint16(1); port < 64; port += 4 {
					if draw(4) == 1 {
						rule.Rights.TCP = append(rule.Rights.TCP, roster.Interval{port, port + uint16(draw(3))})
					}
					if draw(4) == 1 {
						rule.Rights.UDP = append(rule.Rights.UDP, roster.Interval{port, port + uint16(draw(3))})
					}
				}
				rule.Rights.Echo, rule.Rights.Exit, rule.Rights.Lan = draw(2) == 1, draw(2) == 1, draw(2) == 1
				if !rule.Rights.Empty() {
					n.Source.Rules = append(n.Source.Rules, rule)
				}
			}
			sortRules(n.Source.Rules)
			checkOracle(t, n, compile(t, n))
		})
	}
}
