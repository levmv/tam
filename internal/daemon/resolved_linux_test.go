package daemon

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
)

func TestResolvedDomainConflict(t *testing.T) {
	const tamLink = 10
	reverse := [2]string{"7.4.10.in-addr.arpa", "6.7.5.6.8.d.c.2.f.0.d.f.ip6.arpa"}
	for _, tc := range []struct {
		name      string
		domain    resolvedLinkDomain
		mesh      bool
		vpn       bool
		shadowed  bool
		contested []string
	}{
		{name: "global Incus domain", domain: resolvedLinkDomain{Name: "test", RouteOnly: true}},
		{name: "LAN search domain", domain: resolvedLinkDomain{Index: 2, Name: "home.arpa"}},
		{name: "literal suffix without dot", domain: resolvedLinkDomain{Index: 2, Name: "notam"}},
		{name: "other VPN", domain: resolvedLinkDomain{Index: 13, Name: ".", RouteOnly: true}, vpn: true},
		{name: "global root", domain: resolvedLinkDomain{Name: ".", RouteOnly: true}, vpn: true},
		{name: "alias parent", domain: resolvedLinkDomain{Index: 2, Name: "example.test"}},
		{name: "alias descendant", domain: resolvedLinkDomain{Index: 2, Name: "child.app.example.test"}},
		{name: "same service name", domain: resolvedLinkDomain{Index: 2, Name: "APP.example.test."}, contested: []string{"app.example.test"}},
		{name: "own VPN default", domain: resolvedLinkDomain{Index: tamLink, Name: ".", RouteOnly: true}},
		{name: "other mesh DNS", domain: resolvedLinkDomain{Index: 2, Name: "TAM.", RouteOnly: true}, mesh: true, vpn: true},
		{name: "mesh subdomain", domain: resolvedLinkDomain{Index: 2, Name: "home.tam"}, mesh: true, vpn: true},
		{name: "IPv4 reverse parent", domain: resolvedLinkDomain{Index: 2, Name: "10.in-addr.arpa", RouteOnly: true}},
		{name: "IPv4 reverse sibling", domain: resolvedLinkDomain{Index: 2, Name: "8.4.10.in-addr.arpa", RouteOnly: true}},
		{name: "IPv4 reverse exact", domain: resolvedLinkDomain{Index: 2, Name: "7.4.10.in-addr.arpa.", RouteOnly: true}, contested: []string{reverse[0]}},
		{name: "IPv4 reverse descendant", domain: resolvedLinkDomain{Index: 2, Name: "2.7.4.10.in-addr.arpa", RouteOnly: true}, shadowed: true},
		{name: "IPv6 reverse parent", domain: resolvedLinkDomain{Index: 2, Name: "ip6.arpa", RouteOnly: true}},
		{name: "IPv6 reverse exact", domain: resolvedLinkDomain{Index: 2, Name: "6.7.5.6.8.D.C.2.F.0.D.F.IP6.ARPA.", RouteOnly: true}, contested: []string{reverse[1]}},
		{name: "IPv6 reverse descendant", domain: resolvedLinkDomain{Index: 2, Name: "0.0.6.7.5.6.8.d.c.2.f.0.d.f.ip6.arpa", RouteOnly: true}, shadowed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domains := []resolvedLinkDomain{tc.domain}
			for _, vpn := range []bool{false, true} {
				want := tc.mesh
				if vpn {
					want = tc.vpn
				}
				target := resolvedTarget{vpn: vpn, reverse: reverse, aliases: []roster.DNSAlias{{Name: "app.example.test"}}}
				conflict, shadowed, contested := resolvedDomainConflicts(domains, tamLink, &target)
				if conflict != want {
					t.Errorf("VPN enabled=%t: mesh or VPN conflict=%t, want %t", vpn, conflict, want)
				}
				if shadowed != tc.shadowed {
					t.Errorf("VPN enabled=%t: shadowed=%t, want %t", vpn, shadowed, tc.shadowed)
				}
				if !slices.Equal(contested, tc.contested) {
					t.Errorf("contested domains: got %v, want %v", contested, tc.contested)
				}
			}
		})
	}
}

func TestResolvedMeshDomainsAndAnchors(t *testing.T) {
	reverse := [2]string{"7.4.10.in-addr.arpa", "6.7.5.6.8.d.c.2.f.0.d.f.ip6.arpa"}
	target := resolvedTarget{
		reverse: reverse,
		aliases: []roster.DNSAlias{
			{Name: reverse[0]}, // Duplicate of a reverse zone must not be repeated.
			{Name: "app.example.test"},
		},
	}
	domains := resolvedMeshDomains(&target)
	wantDomains := []resolvedDomain{
		{Name: "tam", RouteOnly: true},
		{Name: reverse[0], RouteOnly: true},
		{Name: reverse[1], RouteOnly: true},
		{Name: "app.example.test", RouteOnly: true},
	}
	if !slices.Equal(domains, wantDomains) {
		t.Fatalf("resolvedMeshDomains = %v, want %v", domains, wantDomains)
	}
	vpnDomains := append(domains[:len(domains):len(domains)], resolvedDomain{Name: ".", RouteOnly: true})
	wanted, owned := resolvedAnchors(nil, nil, vpnDomains)
	wantAnchors := []string{"tam", reverse[0], reverse[1], "app.example.test"}
	if !slices.Equal(wanted, wantAnchors) || !slices.Equal(owned, wantAnchors) {
		t.Fatalf("resolvedAnchors = (%v, %v), want %v", wanted, owned, wantAnchors)
	}
}

func TestResolvedDisabledSkipsManagement(t *testing.T) {
	d := newDNSRuntime(t.Context(), "tam0", 7, &proxyDNSRuntime{}, false, true)
	defer d.stop()
	if d.resolved.index != 7 {
		t.Fatalf("resolved.index = %d, want 7", d.resolved.index)
	}
	if got := d.resolved.status(); got != "disabled" {
		t.Fatalf("status = %q, want %q", got, "disabled")
	}
	policy := &node.Policy{
		Service: roster.Service{
			IPv4: netip.MustParsePrefix("10.77.0.0/24"),
			IPv6: netip.MustParsePrefix("fd00:1:2::/48"),
		},
		View: roster.NodeView{
			Self: roster.LocalNode{Identity: roster.Identity{NodeID: 1}},
		},
	}
	d.resolved.update(policy, netip.MustParseAddr("10.77.0.1"), true, netip.MustParseAddrPort("10.77.0.2:53"))
	d.resolved.refresh()
	if d.resolved.target.Load() != nil {
		t.Fatal("disabled resolvedRuntime recorded a target")
	}
	if got := d.resolved.status(); got != "disabled" {
		t.Fatalf("status after update = %q, want %q", got, "disabled")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.resolved.waitVPN(cancelled); err != nil {
		t.Fatalf("waitVPN returned %v, want nil when disabled", err)
	}
}
