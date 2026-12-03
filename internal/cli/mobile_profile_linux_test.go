package cli

import (
	"encoding/base64"
	"encoding/json/v2"
	"net/netip"
	"net/url"
	"slices"
	"strings"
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
		MobileListener: roster.MobileListener{
			Socket: "/run/tam/mobile.sock",
			URL:    "wss://entry.example.test/mobile",
		},
	}
	// Both mesh and internet-only profiles keep the mesh IPv6 /48 route so
	// toggling --mesh via "mobile profile set" works without re-importing.
	for _, mesh := range []bool{false, true} {
		client := roster.MobileClient{
			Name:   "phone",
			Entry:  entry.Node,
			Exit:   f.Source.Nodes[1].Identity.Ref(),
			Mesh:   mesh,
			Secret: [16]byte{1},
			Salt:   [16]byte{2},
		}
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
			t.Fatalf("mesh=%t: route.final = %q, want tam", mesh, doc.Route.Final)
		}
		wantExcluded := make([]string, 0, len(ipcheck.NonPublicIPv6Prefixes()))
		for _, prefix := range ipcheck.NonPublicIPv6Prefixes() {
			wantExcluded = append(wantExcluded, prefix.String())
		}
		meshIdx, rejectIdx := -1, -1
		for i, rule := range doc.Route.Rules {
			if rule.IPVersion == 6 && rule.Action == "reject" {
				t.Fatalf("mesh=%t: exported profile still rejects all IPv6: %s", mesh, raw)
			}
			if rule.Action == "route" && rule.Outbound == "tam" && slices.Equal(rule.IPCIDR, []string{f.Service.IPv6.String()}) {
				meshIdx = i
			}
			if rule.Action == "reject" && slices.Equal(rule.IPCIDR, wantExcluded) {
				rejectIdx = i
			}
		}
		if meshIdx < 0 || rejectIdx < 0 || meshIdx >= rejectIdx {
			t.Fatalf("mesh=%t: expected mesh IPv6 route before non-public IPv6 reject (mesh=%d reject=%d):\n%s", mesh, meshIdx, rejectIdx, raw)
		}
	}
}

func TestTrojanURIProfile(t *testing.T) {
	f, err := testnet.New([32]byte{62}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	client := roster.MobileClient{
		Name:   "friend",
		Entry:  f.Source.Nodes[0].Identity.Ref(),
		Exit:   f.Source.Nodes[1].Identity.Ref(),
		Secret: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Salt:   [16]byte{2},
	}
	wantPass := base64.RawURLEncoding.EncodeToString(client.Secret[:])

	for _, tc := range []struct {
		name      string
		entryURL  string
		bootstrap netip.Addr
		wantHost  string
		wantSNI   string
		wantHdr   string
		wantPath  string
	}{
		{
			name:     "default-443",
			entryURL: "wss://entry.example.test/_tam-mobile",
			wantHost: "entry.example.test:443",
			wantSNI:  "entry.example.test",
			wantHdr:  "entry.example.test",
			wantPath: "/_tam-mobile",
		},
		{
			name:      "ipv4-bootstrap-custom-port",
			entryURL:  "wss://entry.example.test:8443/_secret/ws",
			bootstrap: netip.MustParseAddr("203.0.113.10"),
			wantHost:  "203.0.113.10:8443",
			wantSNI:   "entry.example.test",
			wantHdr:   "entry.example.test:8443",
			wantPath:  "/_secret/ws",
		},
		{
			name:      "ipv6-bootstrap",
			entryURL:  "wss://entry.example.test/_tam-mobile",
			bootstrap: netip.MustParseAddr("2001:db8::10"),
			wantHost:  "[2001:db8::10]:443",
			wantSNI:   "entry.example.test",
			wantHdr:   "entry.example.test",
			wantPath:  "/_tam-mobile",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := roster.MobileEntry{
				Node:           client.Entry,
				MobileListener: roster.MobileListener{Socket: "/run/tam/mobile.sock", URL: tc.entryURL},
			}
			raw, err := trojanURIProfile(client, entry, tc.bootstrap)
			if err != nil {
				t.Fatal(err)
			}
			uri := string(raw)
			if strings.Contains(uri, f.Service.IPv4.Addr().String()[:4]) && strings.Contains(uri, "10.") ||
				strings.Contains(uri, f.Service.IPv6.Addr().String()[:4]) {
				t.Fatalf("trojan URI disclosed mesh addressing: %s", uri)
			}
			parsed, err := url.Parse(uri)
			if err != nil {
				t.Fatalf("invalid URI %q: %v", uri, err)
			}
			if parsed.Scheme != "trojan" || parsed.User.Username() != wantPass || parsed.Host != tc.wantHost || parsed.Fragment != client.Name {
				t.Fatalf("unexpected URI base %q", uri)
			}
			q := parsed.Query()
			if q.Get("security") != "tls" || q.Get("type") != "ws" || q.Get("sni") != tc.wantSNI ||
				q.Get("host") != tc.wantHdr || q.Get("path") != tc.wantPath || q.Get("alpn") != "http/1.1" {
				t.Fatalf("unexpected URI query %v in %q", q, uri)
			}
		})
	}
}
