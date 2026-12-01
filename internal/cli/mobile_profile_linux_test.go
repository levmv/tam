package cli

import (
	"encoding/json/v2"
	"net/netip"
	"slices"
	"testing"

	"tam/internal/ipcheck"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestSingBoxProfileAllowsPublicIPv6(t *testing.T) {
	f, err := testnet.New([32]byte{61}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entry := roster.MobileEntry{
		Node: f.Source.Nodes[0].Identity.Ref(),
		Exit: f.Source.Nodes[1].Identity.Ref(),
		MobileListener: roster.MobileListener{
			Socket: "/run/tam/mobile.sock",
			URL:    "wss://entry.example.test/mobile",
		},
	}
	client := roster.MobileClient{Name: "phone", Entry: entry.Node, Secret: [16]byte{1}, Salt: [16]byte{2}}
	raw, err := singBoxProfile(f.Service, client, entry, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Route struct {
			Final string `json:"final"`
			Rules []struct {
				IPVersion int      `json:"ip_version"`
				IPCIDR    []string `json:"ip_cidr"`
				Action    string   `json:"action"`
				Outbound  string   `json:"outbound"`
			} `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Route.Final != "tam" {
		t.Fatalf("route.final = %q, want tam", doc.Route.Final)
	}
	wantExcluded := make([]string, 0, len(ipcheck.NonPublicIPv6Prefixes()))
	for _, prefix := range ipcheck.NonPublicIPv6Prefixes() {
		wantExcluded = append(wantExcluded, prefix.String())
	}
	meshIdx, rejectIdx := -1, -1
	for i, rule := range doc.Route.Rules {
		if rule.IPVersion == 6 && rule.Action == "reject" {
			t.Fatalf("exported profile still rejects all IPv6: %s", raw)
		}
		if rule.Action == "route" && rule.Outbound == "tam" && slices.Equal(rule.IPCIDR, []string{f.Service.IPv6.String()}) {
			meshIdx = i
		}
		if rule.Action == "reject" && slices.Equal(rule.IPCIDR, wantExcluded) {
			rejectIdx = i
		}
	}
	if meshIdx < 0 || rejectIdx < 0 || meshIdx >= rejectIdx {
		t.Fatalf("expected mesh IPv6 route before non-public IPv6 reject (mesh=%d reject=%d):\n%s", meshIdx, rejectIdx, raw)
	}
}
