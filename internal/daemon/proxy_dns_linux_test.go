package daemon

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestUsesResolvedUplinks(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "resolv.conf")
	generated := filepath.Join(dir, "uplinks")
	const contents = "nameserver 192.0.2.11\n"
	for _, file := range []string{system, generated} {
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if usesResolvedUplinks(system, generated) {
		t.Fatal("a separately configured file was mistaken for the generated file")
	}
	if err := os.Remove(system); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("uplinks", system); err != nil {
		t.Fatal(err)
	}
	if !usesResolvedUplinks(system, generated) {
		t.Fatal("a symlink to the generated uplink file was missed")
	}
}

func TestChooseResolvedProxyDNS(t *testing.T) {
	first := netip.MustParseAddrPort("192.0.2.11:53")
	second := netip.MustParseAddrPort("192.0.2.12:53")
	private := netip.MustParseAddrPort("192.0.2.13:53")
	for _, tc := range []struct {
		name  string
		scope []resolvedDNSScope
		split bool
		want  []netip.AddrPort
		warn  string
	}{
		{
			name: "ordinary",
			scope: []resolvedDNSScope{
				{defaultRoute: true, servers: []netip.AddrPort{first, second}},
			},
			want: []netip.AddrPort{first, second},
		},
		{
			name: "domain-specific",
			scope: []resolvedDNSScope{
				{defaultRoute: true, servers: []netip.AddrPort{first}},
				{servers: []netip.AddrPort{private}},
			},
			split: true,
			want:  []netip.AddrPort{first},
		},
		{
			name: "only domain-specific servers",
			scope: []resolvedDNSScope{
				{servers: []netip.AddrPort{private}},
			},
			split: true,
			warn:  "Set --proxy-dns",
		},
		{
			name: "mixed TLS",
			scope: []resolvedDNSScope{
				{defaultRoute: true, tls: "yes", servers: []netip.AddrPort{first}},
				{defaultRoute: true, servers: []netip.AddrPort{second}},
			},
			want: []netip.AddrPort{second},
			warn: "require DNS-over-TLS",
		},
		{
			name: "TLS on the catch-all route",
			scope: []resolvedDNSScope{
				{defaultRoute: true, servers: []netip.AddrPort{first}},
				{root: true, tls: "yes", servers: []netip.AddrPort{second}},
			},
			warn: "require DNS-over-TLS",
		},
		{
			name: "same endpoint on plain and encrypted links",
			scope: []resolvedDNSScope{
				{defaultRoute: true, servers: []netip.AddrPort{first, second}},
				{tls: "yes", servers: []netip.AddrPort{first}},
			},
			want: []netip.AddrPort{second},
			warn: "require DNS-over-TLS",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			choice := chooseResolvedProxyDNS(tc.scope, tc.split, false)
			if !slices.Equal(choice.addresses, tc.want) {
				t.Fatalf("servers = %v, want %v", choice.addresses, tc.want)
			}
			if tc.warn == "" && choice.warning != "" || !strings.Contains(choice.warning, tc.warn) {
				t.Fatalf("warning = %q, want %q", choice.warning, tc.warn)
			}
			if tc.split && !choice.restricted {
				t.Fatal("domain-specific servers must stay excluded from fallback")
			}
		})
	}
}
