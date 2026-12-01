package ipcheck_test

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"tam/internal/ipcheck"
	"tam/internal/testnet"
)

func ipPacket(ipv6 bool, protocol byte, payload []byte) []byte {
	source, destination := "10.77.0.1", "10.77.0.2"
	header := 20
	if ipv6 {
		source, destination, header = "fd00:1234::1", "fd00:1234:0:2::1", 40
	}
	raw := testnet.UDPPacket(netip.MustParseAddr(source), netip.MustParseAddr(destination), header+max(8, len(payload)))
	raw = raw[:header+len(payload)]
	copy(raw[header:], payload)
	if ipv6 {
		raw[6] = protocol
	} else {
		raw[9] = protocol
	}
	setLength(raw)
	return raw
}

func setLength(raw []byte) {
	if raw[0]>>4 == 4 {
		binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
	} else {
		binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)-40))
	}
}

func udpPacket(ipv6 bool) []byte {
	payload := make([]byte, 24)
	binary.BigEndian.PutUint16(payload[4:6], uint16(len(payload)))
	return ipPacket(ipv6, 17, payload)
}

func tcpPacket(ipv6 bool) []byte {
	payload := make([]byte, 24)
	payload[12] = 5 << 4
	return ipPacket(ipv6, 6, payload)
}

func change(raw []byte, mutate func([]byte)) []byte {
	mutate(raw)
	return raw
}

func options4(raw, options []byte) []byte {
	out := append(bytes.Clone(raw[:20]), options...)
	out = append(out, raw[20:]...)
	out[0] = 0x45 + byte(len(options)/4)
	setLength(out)
	return out
}

// Insert a single extension before the current IPv6 payload.
func extension6(raw []byte, kind byte, extension []byte) []byte {
	out := append(bytes.Clone(raw[:40]), extension...)
	out[6], out[40] = kind, raw[6]
	out = append(out, raw[40:]...)
	setLength(out)
	return out
}

func fragment(raw []byte, offset uint16, more bool) []byte {
	bits := offset
	if raw[0]>>4 == 4 {
		bits /= 8
		if more {
			bits |= 0x2000
		}
		binary.BigEndian.PutUint16(raw[6:8], bits)
		return raw
	}
	extension := make([]byte, 8)
	if more {
		bits |= 1
	}
	binary.BigEndian.PutUint16(extension[2:4], bits)
	return extension6(raw, 44, extension)
}

func echoPacket(ipv6 bool) []byte {
	if ipv6 {
		return ipPacket(true, 58, []byte{128, 0, 0, 0, 0, 0, 0, 0})
	}
	return ipPacket(false, 1, []byte{8, 0, 0, 0, 0, 0, 0, 0})
}

func errorPacket(ipv6 bool, typ, code byte, quote []byte) []byte {
	payload := append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, quote...)
	protocol := byte(1)
	if ipv6 {
		protocol = 58
	}
	raw := ipPacket(ipv6, protocol, payload)
	return reverseAddresses(raw)
}

func reverseAddresses(raw []byte) []byte {
	if raw[0]>>4 == 6 {
		source := [16]byte(raw[8:24])
		copy(raw[8:24], raw[24:40])
		copy(raw[24:40], source[:])
	} else {
		source := [4]byte(raw[12:16])
		copy(raw[12:16], raw[16:20])
		copy(raw[16:20], source[:])
	}
	return raw
}

type vector struct {
	name string
	raw  []byte
	want bool
}

// Checksums are deliberately left unchanged after mutation: those are checked
// by Linux, while these vectors exercise the checks needed before TUN delivery.
func vectors() []vector {
	home := netip.MustParseAddr("2001:db8::1234").As16()
	homeOption := append([]byte{0, 2, 1, 2, 0, 0, 0xc9, 16}, home[:]...)
	vectors := []vector{
		{"empty", nil, false},
		{"unknown-version", []byte{0x50}, false},
		{"v4-short", []byte{0x45}, false},
		{"v4-udp", udpPacket(false), true},
		{"v4-tcp", tcpPacket(false), true},
		{"v4-echo", echoPacket(false), true},
		{"v4-length-short", change(udpPacket(false), func(p []byte) { p[3]-- }), false},
		{"v4-length-long", change(udpPacket(false), func(p []byte) { p[3]++ }), false},
		{"v4-ihl-short", change(udpPacket(false), func(p []byte) { p[0] = 0x44 }), false},
		{"v4-ihl-long", change(udpPacket(false), func(p []byte) { p[0] = 0x4f }), false},
		{"v4-unsupported-protocol", change(udpPacket(false), func(p []byte) { p[9] = 47 }), false},
		{"v4-short-tcp", ipPacket(false, 6, make([]byte, 8)), false},
		{"v4-tcp-offset-short", change(tcpPacket(false), func(p []byte) { p[32] = 0x40 }), false},
		{"v4-tcp-offset-long", change(tcpPacket(false), func(p []byte) { p[32] = 0xf0 }), false},
		{"v4-short-udp", ipPacket(false, 17, make([]byte, 7)), false},
		{"v4-udp-length-short", change(udpPacket(false), func(p []byte) { p[25] = 7 }), false},
		{"v4-udp-length-long", change(udpPacket(false), func(p []byte) { p[25] = 25 }), false},
		{"v4-udp-padding", change(udpPacket(false), func(p []byte) { p[25] = 8 }), true},
		{"v4-options-padding", options4(udpPacket(false), []byte{1, 1, 0, 0}), true},
		{"v4-options-record-route", options4(udpPacket(false), []byte{7, 3, 4, 0}), true},
		{"v4-options-short", options4(udpPacket(false), []byte{7, 1, 0, 0}), false},
		{"v4-options-missing-length", options4(udpPacket(false), []byte{1, 1, 1, 7}), false},
		{"v4-options-overrun", options4(udpPacket(false), []byte{7, 5, 0, 0}), false},
		{"v4-options-end-padding", options4(udpPacket(false), []byte{0, 1, 0, 0}), false},
		{"v4-loose-source-route", options4(udpPacket(false), []byte{131, 7, 4, 10, 77, 0, 3, 0}), false},
		{"v4-strict-source-route", options4(udpPacket(false), []byte{137, 7, 4, 10, 77, 0, 3, 0}), false},
		{"v4-first-fragment", fragment(udpPacket(false), 0, true), true},
		{"v4-later-fragment", fragment(udpPacket(false), 24, false), true},
		{"v4-last-small-fragment", fragment(ipPacket(false, 6, []byte{1}), 24, false), true},
		{"v4-dont-fragment", change(udpPacket(false), func(p []byte) { p[6] = 0x40 }), true},
		{"v4-split-tcp-header", fragment(ipPacket(false, 6, make([]byte, 8)), 0, true), true},
		{"v4-fragment-size", fragment(ipPacket(false, 17, make([]byte, 9)), 0, true), false},
		{"v4-empty-fragment", fragment(ipPacket(false, 17, nil), 24, false), false},
		{"v4-fragment-overflow", fragment(udpPacket(false), 65528, false), false},
		{"v4-reserved-flag", change(udpPacket(false), func(p []byte) { p[6] = 0x80 }), false},
		{"v4-df-fragment", change(fragment(udpPacket(false), 0, true), func(p []byte) { p[6] |= 0x40 }), false},
		{"v4-fragmented-echo", fragment(echoPacket(false), 0, true), false},
		{"v4-redirect", change(echoPacket(false), func(p []byte) { p[20] = 5 }), false},
		{"v4-echo-code", change(echoPacket(false), func(p []byte) { p[21] = 1 }), false},
		{"v6-short", []byte{0x60}, false},
		{"v6-udp", udpPacket(true), true},
		{"v6-tcp", tcpPacket(true), true},
		{"v6-echo", echoPacket(true), true},
		{"v6-length-short", change(udpPacket(true), func(p []byte) { p[5]-- }), false},
		{"v6-length-long", change(udpPacket(true), func(p []byte) { p[5]++ }), false},
		{"v6-no-next-header", change(udpPacket(true), func(p []byte) { p[6] = 59 }), false},
		{"v6-ah", change(udpPacket(true), func(p []byte) { p[6] = 51 }), false},
		{"v6-routing", extension6(udpPacket(true), 43, make([]byte, 8)), false},
		{"v6-hop-options", extension6(udpPacket(true), 0, make([]byte, 8)), true},
		{"v6-destination-options", extension6(udpPacket(true), 60, []byte{0, 0, 1, 4, 0, 0, 0, 0}), true},
		{"v6-short-options", ipPacket(true, 60, make([]byte, 7)), false},
		{"v6-options-overrun", extension6(udpPacket(true), 60, []byte{0, 0, 1, 7, 0, 0, 0, 0}), false},
		{"v6-extension-overrun", extension6(udpPacket(true), 60, []byte{0, 5, 0, 0, 0, 0, 0, 0}), false},
		{"v6-misplaced-hop-options", extension6(extension6(udpPacket(true), 0, make([]byte, 8)), 60, make([]byte, 8)), false},
		{"v6-duplicate-destination", extension6(extension6(udpPacket(true), 60, make([]byte, 8)), 60, make([]byte, 8)), false},
		{"v6-home-address", extension6(udpPacket(true), 60, homeOption), false},
		{"v6-jumbo", extension6(udpPacket(true), 0, []byte{0, 0, 0xc2, 4, 0, 0, 0, 0}), false},
		{"v6-first-fragment", fragment(udpPacket(true), 0, true), true},
		{"v6-first-tcp-fragment", fragment(tcpPacket(true), 0, true), true},
		{"v6-later-fragment", fragment(ipPacket(true, 6, []byte{1}), 24, false), true},
		{"v6-split-tcp-header", fragment(ipPacket(true, 6, make([]byte, 8)), 0, true), false},
		{"v6-fragment-size", fragment(ipPacket(true, 17, make([]byte, 9)), 0, true), false},
		{"v6-empty-fragment", fragment(ipPacket(true, 17, nil), 24, false), false},
		{"v6-fragment-overflow", fragment(udpPacket(true), 65528, false), false},
		{"v6-fragment-reserved-byte", change(fragment(udpPacket(true), 0, true), func(p []byte) { p[41] = 1 }), false},
		{"v6-fragment-reserved-bits", change(fragment(udpPacket(true), 0, true), func(p []byte) { p[43] |= 2 }), false},
		{"v6-duplicate-fragment", fragment(fragment(udpPacket(true), 0, false), 0, false), false},
		{"v6-fragmented-echo", fragment(echoPacket(true), 0, true), false},
		{"v6-atomic-echo", fragment(echoPacket(true), 0, false), true},
		{"v6-atomic-options", fragment(extension6(udpPacket(true), 60, make([]byte, 8)), 0, false), true},
		{"v6-hidden-options", fragment(extension6(udpPacket(true), 60, make([]byte, 8)), 24, false), false},
		{"v6-hidden-routing", fragment(extension6(udpPacket(true), 43, make([]byte, 8)), 0, true), false},
		{"v6-router-advertisement", change(echoPacket(true), func(p []byte) { p[40] = 134 }), false},
	}
	for _, ipv6 := range []bool{false, true} {
		version, header, sourceLast, typ := "v4", 20, 15, byte(3)
		if ipv6 {
			version, header, sourceLast, typ = "v6", 40, 23, 1
		}
		quote := tcpPacket(ipv6)
		vectors = append(vectors,
			vector{version + "-error", errorPacket(ipv6, typ, 0, quote), true},
			vector{version + "-error-short-quote", errorPacket(ipv6, typ, 0, quote[:header+7]), false},
			vector{version + "-error-truncated-original", errorPacket(ipv6, typ, 0, quote[:header+8]), true},
			vector{version + "-error-empty-quote", errorPacket(ipv6, typ, 0, nil), false},
			vector{version + "-error-echo", errorPacket(ipv6, typ, 0, echoPacket(ipv6)), true},
			vector{version + "-error-nested", errorPacket(ipv6, typ, 0, reverseAddresses(errorPacket(ipv6, typ, 0, quote))), false},
			vector{version + "-error-first-fragment", errorPacket(ipv6, typ, 0, fragment(udpPacket(ipv6), 0, true)), true},
			vector{version + "-error-later-fragment", errorPacket(ipv6, typ, 0, fragment(udpPacket(ipv6), 24, false)), false},
			vector{version + "-error-foreign-source", errorPacket(ipv6, typ, 0, change(tcpPacket(ipv6), func(p []byte) { p[sourceLast] ^= 1 })), false},
			vector{version + "-error-foreign-destination", errorPacket(ipv6, typ, 0, change(tcpPacket(ipv6), func(p []byte) { p[header-1] ^= 1 })), false},
			vector{version + "-error-quote-same-direction", errorPacket(ipv6, typ, 0, reverseAddresses(tcpPacket(ipv6))), false},
			vector{version + "-error-quoted-bad-echo-code", errorPacket(ipv6, typ, 0, change(echoPacket(ipv6), func(p []byte) { p[header+1] = 1 })), false},
			vector{version + "-error-length-hides-transport", errorPacket(ipv6, typ, 0, change(tcpPacket(ipv6), func(p []byte) {
				if ipv6 {
					binary.BigEndian.PutUint16(p[4:6], 7)
				} else {
					binary.BigEndian.PutUint16(p[2:4], 27)
				}
			})), false},
		)
	}
	vectors = append(vectors,
		vector{"v4-error-extra-extension", errorPacket(false, 3, 0, append(tcpPacket(false), make([]byte, 8)...)), true},
		vector{"v4-error-with-options", errorPacket(false, 3, 0, options4(tcpPacket(false), []byte{1, 1, 0, 0})[:32]), true},
		vector{"v4-error-source-route", errorPacket(false, 3, 0, options4(tcpPacket(false), []byte{131, 3, 4, 0})), false},
		vector{"v4-error-ihl-truncated", errorPacket(false, 3, 0, change(tcpPacket(false)[:28], func(p []byte) { p[0] = 0x4f })), false},
		vector{"v4-fragmented-error", fragment(errorPacket(false, 3, 0, tcpPacket(false)[:32]), 0, true), false},
		vector{"v6-error-routing", errorPacket(true, 1, 0, extension6(tcpPacket(true), 43, make([]byte, 8))), false},
		vector{"v6-error-with-options", errorPacket(true, 1, 0, extension6(tcpPacket(true), 60, make([]byte, 8))[:56]), true},
		vector{"v6-error-truncated-extension", errorPacket(true, 1, 0, extension6(tcpPacket(true), 60, make([]byte, 8))[:47]), false},
		vector{"v6-fragmented-error", fragment(errorPacket(true, 1, 0, tcpPacket(true)[:48]), 0, true), false},
		vector{"v6-atomic-error", fragment(errorPacket(true, 2, 0, tcpPacket(true)[:48]), 0, false), true},
	)
	return vectors
}

func TestVectors(t *testing.T) {
	for _, v := range vectors() {
		t.Run(v.name, func(t *testing.T) {
			before := bytes.Clone(v.raw)
			addresses, ok := ipcheck.Check(v.raw)
			if ok != v.want {
				t.Fatalf("accepted=%v, want %v", ok, v.want)
			}
			if ok {
				assertAddresses(t, v.raw, addresses)
			}
			if !bytes.Equal(before, v.raw) {
				t.Fatal("input changed")
			}
		})
	}
}

func TestICMPCodes(t *testing.T) {
	// Accepted type/code pairs from RFC 792 and RFC 4443. Everything else,
	// including Redirect, ND and unassigned codes, must be rejected.
	families := []map[byte][]byte{
		{0: {0}, 3: {0, 1, 2, 3, 4, 5}, 8: {0}, 11: {0, 1}, 12: {0}},
		{1: {0, 1, 2, 3, 4, 5, 6}, 2: {0}, 3: {0, 1}, 4: {0, 1, 2}, 128: {0}, 129: {0}},
	}
	for family, codes := range families {
		ipv6 := family == 1
		for typ := range 256 {
			for code := range 256 {
				want := slices.Contains(codes[byte(typ)], byte(code))
				raw := errorPacket(ipv6, byte(typ), byte(code), udpPacket(ipv6))
				if _, ok := ipcheck.Check(raw); ok != want {
					t.Fatalf("ipv6=%v type=%d code=%d accepted=%v", ipv6, typ, code, ok)
				}
			}
		}
	}
}

func TestUnicastAndMTU(t *testing.T) {
	for _, invalid := range []string{"0.0.0.0", "127.0.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "ff02::1"} {
		address := netip.MustParseAddr(invalid)
		other := netip.MustParseAddr("10.77.0.1")
		if address.Is6() {
			other = netip.MustParseAddr("fd00:1234::1")
		}
		for _, raw := range [][]byte{testnet.UDPPacket(address, other, 64), testnet.UDPPacket(other, address, 64)} {
			if _, ok := ipcheck.Check(raw); ok {
				t.Fatalf("accepted special address %s", invalid)
			}
		}
	}
	for _, ipv6 := range []bool{false, true} {
		for _, size := range []int{1280, 1281} {
			raw := udpPacket(ipv6)
			raw = append(raw, make([]byte, size-len(raw))...)
			setLength(raw)
			if _, ok := ipcheck.Check(raw); ok != (size == 1280) {
				t.Fatalf("ipv6=%v size=%d accepted=%v", ipv6, size, ok)
			}
		}
	}
}

func assertAddresses(t testing.TB, raw []byte, got ipcheck.Addresses) {
	t.Helper()
	var source, destination netip.Addr
	if raw[0]>>4 == 4 {
		source, destination = netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	} else {
		source, destination = netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
	}
	if got.Source != source || got.Destination != destination {
		t.Fatalf("addresses=%+v, want %s -> %s", got, source, destination)
	}
}

func FuzzCheck(f *testing.F) {
	for _, v := range vectors() {
		f.Add(v.raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		before := bytes.Clone(raw)
		addresses, ok := ipcheck.Check(raw)
		flowAddresses, meshKey, flowOK := ipcheck.CheckFlow(raw)
		if flowOK != ok || flowAddresses != addresses {
			t.Fatal("flow parser changed the IP verdict")
		}
		if !bytes.Equal(before, raw) {
			t.Fatal("input changed")
		}
		routed, routedOK := ipcheck.Inspect(raw)
		routedFlow, routeKey, routedFlowOK := ipcheck.InspectFlow(raw)
		if routed != routedFlow || routedOK != routedFlowOK {
			t.Fatal("routed flow parser changed the verdict")
		}
		if ok && (!routedOK || !routed.MeshQuote() || routed.Addresses != addresses || routeKey != meshKey) {
			t.Fatal("routed parser changed an accepted mesh packet")
		}
		if routedOK && !ok && routed.MeshQuote() {
			t.Fatal("only an ICMP error from an intermediate router can pass the routed parser alone")
		}
		if ok {
			if len(raw) > 1280 {
				t.Fatal("oversized packet accepted")
			}
			assertAddresses(t, raw, addresses)
			if _, ok := ipcheck.Check(raw[:len(raw)-1]); ok {
				t.Fatal("truncated datagram accepted")
			}
			if _, ok := ipcheck.Check(append(bytes.Clone(raw), 0)); ok {
				t.Fatal("trailing byte accepted")
			}
		}
	})
}

func TestInspectIPv6EchoAndIntermediateRouterErrors(t *testing.T) {
	req := echoPacket(true)
	d, ok := ipcheck.Inspect(req)
	if !ok || !d.EchoRequest || d.EchoReply {
		t.Fatalf("ICMPv6 Echo Request: ok=%t %+v", ok, d)
	}
	rep := change(echoPacket(true), func(p []byte) { p[40] = 129 })
	d, ok = ipcheck.Inspect(rep)
	if !ok || d.EchoRequest || !d.EchoReply {
		t.Fatalf("ICMPv6 Echo Reply: ok=%t %+v", ok, d)
	}
	// Intermediate-router ICMPv6 errors (Packet Too Big, Time Exceeded, Dest Unreachable)
	// must fail Check (mesh-only) and pass Inspect with QuotedDestination preserved.
	client := netip.MustParseAddr("fd00:1234::1")
	target := netip.MustParseAddr("2606:4700:4700::1111")
	router := netip.MustParseAddr("2606:4700:1::1")
	quote := testnet.UDPPacket(client, target, 64)
	for _, typ := range []byte{1, 2, 3, 4} {
		payload := append([]byte{typ, 0, 0, 0, 0, 0, 0, 0}, quote...)
		raw := testnet.UDPPacket(router, client, 40+len(payload))
		raw[6] = 58
		copy(raw[40:], payload)
		setLength(raw)
		if _, ok := ipcheck.Check(raw); ok {
			t.Fatalf("Check accepted intermediate-router ICMPv6 error type %d", typ)
		}
		got, ok := ipcheck.Inspect(raw)
		if !ok || got.Source != router || got.Destination != client || got.QuotedDestination != target || got.MeshQuote() {
			t.Fatalf("Inspect failed for intermediate-router ICMPv6 error type %d: ok=%t %+v", typ, ok, got)
		}
	}
}

func TestIPv4ScopeFencesIPv6(t *testing.T) {
	mesh4 := netip.MustParsePrefix("10.77.0.0/24")
	mesh6 := netip.MustParsePrefix("fd00:1234::/48")
	self4 := netip.MustParseAddr("10.77.0.1")
	self6 := netip.MustParseAddr("fd00:1234:0:1::1")
	other6 := netip.MustParseAddr("fd00:1234:0:2::1")
	public6 := netip.MustParseAddr("2606:4700:4700::1111")
	scope := ipcheck.IPv4Scope{
		Prefix:     netip.MustParsePrefix("0.0.0.0/0"),
		Except:     []netip.Prefix{mesh4},
		IPv6Except: mesh6,
	}
	if !scope.Active() || !scope.Contains(public6) || scope.Contains(other6) {
		t.Fatalf("unexpected IPv6 scope containment: active=%t pub=%t mesh=%t", scope.Active(), scope.Contains(public6), scope.Contains(other6))
	}
	if !scope.LocalRequest(testnet.UDPPacket(self6, public6, 64), self4, self6) {
		t.Fatal("scope did not fence local public IPv6 request")
	}
	if scope.LocalRequest(testnet.UDPPacket(self6, other6, 64), self4, self6) {
		t.Fatal("scope fenced local mesh IPv6 packet")
	}
	if scope.LocalRequest(testnet.UDPPacket(other6, public6, 64), self4, self6) {
		t.Fatal("scope fenced non-local IPv6 packet")
	}
	v4Only := ipcheck.IPv4Scope{Prefix: netip.MustParsePrefix("8.8.8.0/24")}
	if v4Only.Contains(public6) || v4Only.LocalRequest(testnet.UDPPacket(self6, public6, 64), self4, self6) {
		t.Fatal("IPv4-only scope matched IPv6 traffic")
	}
}
