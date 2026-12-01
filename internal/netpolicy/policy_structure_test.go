package netpolicy

import (
	"io"
	"net/netip"
	"strings"
	"testing"

	nft "github.com/google/nftables"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/testnet"
)

func TestOverlappingRouteGuardsDoNotDuplicateRules(t *testing.T) {
	f, err := testnet.New([32]byte{91}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	policy := publishedPolicy(t, f, 1, nil)

	// During an edit, the same prefix can be present in all three sources
	// of guards. It should cost a single rule per hook.
	prefix := netip.MustParsePrefix("45.120.2.0/24")
	c := Config{Service: f.Service, SelfID: 1, Interface: "tam0", ProtectedPrefixes: []netip.Prefix{prefix},
		IPv4Routes: []netip.Prefix{prefix}, ChangingIPv4Route: prefix}

	type rule struct{ chain, expressions string }
	seen := make(map[rule]bool)
	connection, err := nft.New(nft.WithTestDial(func(requests []nl.Message) ([]nl.Message, error) {
		for _, r := range requests {
			if r.Header.Type == unix.NFNL_SUBSYS_NFTABLES<<8|unix.NFT_MSG_NEWRULE {
				attrs := r.Data[4:]
				chain := strings.TrimSuffix(string(attribute(attrs, unix.NFTA_RULE_CHAIN)), "\x00")
				key := rule{chain: chain, expressions: string(attribute(attrs, unix.NFTA_RULE_EXPRESSIONS))}
				if seen[key] {
					t.Errorf("duplicate rule in chain %s", chain)
				}
				seen[key] = true
			}
		}
		return nil, io.EOF
	}))
	if err != nil {
		t.Fatal(err)
	}
	table := connection.AddTable(&nft.Table{Family: nft.TableFamilyINet, Name: Table})
	if err := program(connection, table, c, policy, exitBudgetState{}); err != nil {
		t.Fatal(err)
	}
	if err := connection.Flush(); err != nil {
		t.Fatal(err)
	}
}
