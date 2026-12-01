package netpolicy

import (
	"io"
	"net/netip"
	"slices"
	"testing"

	nft "github.com/google/nftables"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/ipcheck"
	"tam/internal/keys"
	"tam/internal/linuxio"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/testnet"
)

func publishedPolicy(t *testing.T, f *testnet.Network, version uint64, parents []roster.Revision) *rostersync.Policy {
	t.Helper()
	raw, err := f.Publish(version, parents, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	d, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	local, err := rostersync.OpenLocal(d, f.Service, f.Nodes[0])
	if err != nil || local.Policy == nil {
		t.Fatal("invalid own fixture policy", err)
	}
	return local.Policy
}

func TestSharedPortSetsDoNotExpandPerPeer(t *testing.T) {
	f, err := testnet.New([32]byte{82}, 32, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ports := make([]roster.Interval, 64)
	for i := range ports {
		port := uint16(2*i + 1)
		ports[i] = roster.Interval{port, port}
	}
	var rules [2]int
	for i, echo := range []bool{false, true} {
		members := roster.Selector{Kind: "members"}
		f.Source.Rules = []roster.Rule{{Source: members, Destination: members, Rights: roster.Rights{TCP: ports, UDP: ports, Echo: echo}}}
		p := publishedPolicy(t, f, 1, nil)
		encoded, sets := 0, 0
		connection, err := nft.New(nft.WithTestDial(func(requests []nl.Message) ([]nl.Message, error) {
			for _, r := range requests {
				encoded += 16 + len(r.Data)
				switch r.Header.Type {
				case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSET:
					sets++
				case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWRULE:
					rules[i]++
				}
			}
			return nil, io.EOF
		}))
		if err != nil {
			t.Fatal(err)
		}
		table := connection.AddTable(&nft.Table{Family: nft.TableFamilyINet, Name: Table})
		if err := program(connection, table, Config{Service: f.Service, SelfID: 1, Interface: "tam0"}, p, exitBudgetState{}); err != nil {
			t.Fatal(err)
		}
		if err := connection.Flush(); err != nil {
			t.Fatal(err)
		}
		if encoded > 64<<10 {
			t.Fatalf("echo=%t: shared intervals expanded into %d netlink bytes", echo, encoded)
		}
		// Ownership marker, one port set and one address set per family.
		if sets != 4 {
			t.Errorf("echo=%t: got %d sets, want 4", echo, sets)
		}
	}
	if got := rules[1] - rules[0]; got != 4 {
		t.Errorf("enabling Echo adds %d rules, want one per direction and family", got)
	}
}

func TestReplacementInvalidatesFlowsWithUnchangedPorts(t *testing.T) {
	f, err := testnet.New([32]byte{83}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before := publishedPolicy(t, f, 1, nil)
	c := Config{Service: f.Service, SelfID: 1, Interface: "tam0"}
	source, _ := f.Service.Address(1, false, false)
	destination, _ := f.Service.Address(2, false, false)
	connection := flow{source: source, destination: destination, protocol: 6, port: 4242}
	unchanged := newFlowPolicy(c, rostersync.PolicyChange{Before: before, After: before})
	if !unchanged.keep(connection, AuthorizationMark) {
		t.Fatal("unchanged permission lost its flow")
	}
	key := keys.DeriveNode([32]byte{84})
	defer key.Close()
	identity := roster.Identity{NodeID: 2, DHPublic: roster.Key(key.DHPublic()), SignPublic: roster.Key(key.SignPublic())}
	f.Source.Nodes[1].Identity = identity
	f.Service.Members = append([]roster.Member(nil), f.Service.Members...)
	f.Service.Members[1].DHHash = roster.KeyHash(identity.DHPublic)
	f.Service.Members[1].SignHash = roster.KeyHash(identity.SignPublic)
	after := publishedPolicy(t, f, 2, []roster.Revision{before.Revision})
	replaced := newFlowPolicy(c, rostersync.PolicyChange{Before: before, After: after})
	if replaced.keep(connection, AuthorizationMark) {
		t.Fatal("replacement retained the previous identity's flow")
	}
}

func TestPublicDestination6ElementsMatchIPCheck(t *testing.T) {
	contains := func(elements []nft.SetElement, addr netip.Addr) bool {
		if len(elements)%2 != 0 {
			t.Fatalf("odd number of interval endpoints: %d", len(elements))
		}
		target := addr128From(addr)
		for i := 0; i < len(elements); i += 2 {
			if elements[i].IntervalEnd || !elements[i+1].IntervalEnd {
				t.Fatalf("malformed interval at %d: %+v %+v", i, elements[i], elements[i+1])
			}
			lo, _ := netip.AddrFromSlice(elements[i].Key)
			hi, _ := netip.AddrFromSlice(elements[i+1].Key)
			if addr128From(lo).compare(addr128From(hi)) >= 0 {
				t.Fatalf("non-ascending interval [%s, %s)", lo, hi)
			}
			if i > 0 {
				prevHi, _ := netip.AddrFromSlice(elements[i-1].Key)
				if addr128From(prevHi).compare(addr128From(lo)) >= 0 {
					t.Fatalf("overlapping intervals ending at %s and starting at %s", prevHi, lo)
				}
			}
			if target.compare(addr128From(lo)) >= 0 && target.compare(addr128From(hi)) < 0 {
				return true
			}
		}
		return false
	}

	samples := []string{
		"::", "::1", "::ffff:8.8.8.8", "64:ff9b::1.1.1.1", "100::1",
		"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2000::", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:200::", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db9::", "2001:4860:4860::8888", "2001:4860:4861::8888",
		"2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2003::", "2606:4700:4700::1111", "2a11:6c7:1202:7007::2",
		"3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"3fff::", "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
		"3fff:1000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"4000::", "fc00::1", "fd42:77::1", "fe80::1", "ff02::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for _, mesh := range []netip.Prefix{
		netip.MustParsePrefix("fd42:77::/48"),
		netip.MustParsePrefix("2001:4860:4860::/48"),
		netip.MustParsePrefix("2001:db8:1::/48"),
	} {
		elements := publicDestination6Elements(mesh)
		for _, text := range samples {
			addr := netip.MustParseAddr(text)
			want := ipcheck.PublicIPv6(addr, mesh)
			if got := contains(elements, addr); got != want {
				t.Errorf("mesh %s addr %s: interval set = %t, ipcheck = %t", mesh, addr, got, want)
			}
		}
	}
}

func TestPlanRulesInstallsIPv6ProxyMarkForProxyExit(t *testing.T) {
	base := []routingRule{
		{priority: 0, table: unix.RT_TABLE_LOCAL, action: unix.FR_ACT_TO_TBL},
		{priority: 32766, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL},
	}
	mesh6 := netip.MustParsePrefix("fd42:77::/48")
	plan, conflict := planRules(unix.AF_INET6, mesh6, Config{ProxyExit: true}, base)
	if conflict != nil {
		t.Fatalf("unexpected conflict: %v", conflict)
	}
	hasProxyMain := slices.ContainsFunc(plan.rules, func(s ruleSlot) bool {
		return s.wanted && s.spec.mark == linuxio.ProxyMark && s.spec.mask == linuxio.ProxyMarkMask &&
			s.spec.table == unix.RT_TABLE_MAIN && s.spec.action == unix.FR_ACT_TO_TBL && s.spec.incoming == "lo"
	})
	if !hasProxyMain {
		t.Fatal("IPv6 plan for ProxyExit did not install ProxyMark main-table lookup")
	}
}

func TestPlanRulesInstallsIPv6ExitForwardRules(t *testing.T) {
	base := []routingRule{
		{priority: 0, table: unix.RT_TABLE_LOCAL, action: unix.FR_ACT_TO_TBL},
		{priority: 32766, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL},
	}
	mesh6 := netip.MustParsePrefix("fd42:77::/48")
	plan, conflict := planRules(unix.AF_INET6, mesh6, Config{Interface: "tam0", IPv6Exit: true, ProxyExit: true}, base)
	if conflict != nil {
		t.Fatalf("unexpected conflict: %v", conflict)
	}
	hasMain := slices.ContainsFunc(plan.rules, func(s ruleSlot) bool {
		return s.wanted && s.offset == 3 && s.spec.incoming == "tam0" && s.spec.table == unix.RT_TABLE_MAIN && s.spec.action == unix.FR_ACT_TO_TBL
	})
	hasStop := slices.ContainsFunc(plan.rules, func(s ruleSlot) bool {
		return s.wanted && s.offset == 4 && s.spec.incoming == "tam0" && s.spec.action == unix.FR_ACT_UNREACHABLE
	})
	if !hasMain || !hasStop {
		t.Fatalf("IPv6 plan for IPv6Exit missing iif tam0 rules: main=%t stop=%t", hasMain, hasStop)
	}
	f, err := testnet.New([32]byte{85}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := (Config{Service: f.Service, SelfID: 1, Interface: "tam0", VPNIPv6: true}).validate(); err != ErrPolicy {
		t.Fatalf("VPNIPv6 without VPN was not rejected: %v", err)
	}
}

func TestProgramIPv6ExitAndVPNClientNFTables(t *testing.T) {
	f, err := testnet.New([32]byte{86}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[0].Functions = roster.Functions{Exit: true, ExitIPv6: true}
	selfRef, peerRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &peerRef},
		Destination: roster.Selector{Kind: "node", Node: &selfRef},
		Rights:      roster.Rights{Exit: true},
	}}
	p := publishedPolicy(t, f, 1, nil)

	prevRead := readForwarding
	t.Cleanup(func() { readForwarding = prevRead })
	readForwarding = func(string) ([]byte, error) { return []byte("1\n"), nil }

	sets := make(map[string]bool)
	chains := make(map[string]bool)
	connection, err := nft.New(nft.WithTestDial(func(requests []nl.Message) ([]nl.Message, error) {
		for _, r := range requests {
			switch r.Header.Type {
			case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWSET:
				name := string(attribute(r.Data[4:], unix.NFTA_SET_NAME))
				sets[name[:len(name)-1]] = true
			case unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_NEWCHAIN:
				name := string(attribute(r.Data[4:], unix.NFTA_CHAIN_NAME))
				chains[name[:len(name)-1]] = true
			}
		}
		return nil, io.EOF
	}))
	if err != nil {
		t.Fatal(err)
	}
	table := connection.AddTable(&nft.Table{Family: nft.TableFamilyINet, Name: Table})
	cfg := Config{
		Service: f.Service, SelfID: 1, Interface: "tam0",
		IPv4Exit: true, IPv6Exit: true, VPN: true, VPNIPv6: true,
		ExitBudget: ExitBudget{
			Peer:    ExitQuota{Active: 64},
			Gateway: ExitQuota{Active: 128},
		},
	}
	if err := program(connection, table, cfg, p, exitBudgetState{}); err != nil {
		t.Fatal(err)
	}
	if err := connection.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, wantSet := range []string{"exit_sources", "exit_sources6", "exit_public", "exit_public6"} {
		if !sets[wantSet] {
			t.Errorf("missing expected nft set %q (got %v)", wantSet, sets)
		}
	}
	for _, wantChain := range []string{"exit_request", "exit_request6", "exit_snat", "tun_mss", "client_route", "client_request", "client_route6", "client_request6"} {
		if !chains[wantChain] {
			t.Errorf("missing expected nft chain %q (got %v)", wantChain, chains)
		}
	}
}
