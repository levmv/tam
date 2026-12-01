package ipcheck

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

var lanIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

var lanIPv6 = netip.MustParsePrefix("fc00::/7")

// These ranges are excluded from public IPv6 egress, leaving only globally
// routable unicast addresses inside 2000::/3 minus special-purpose allocations.
var nonPublicIPv6 = [...]netip.Prefix{
	netip.MustParsePrefix("::/3"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("4000::/2"),
	netip.MustParsePrefix("8000::/1"),
}

// These ranges are excluded from public IPv4 egress, even when a more
// specific IANA assignment inside one of them is globally reachable.
var nonPublicIPv4 = func() []netip.Prefix {
	ranges := slices.Concat(lanIPv4[:], []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	})
	slices.SortFunc(ranges, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return ranges
}()

// LANPrefixes supplies the private ranges to the kernel filter. Mesh ranges
// inside them must be excluded separately.
func LANPrefixes() []netip.Prefix { return slices.Concat(lanIPv4[:], []netip.Prefix{lanIPv6}) }

// LANAddress checks the private address class. The caller still checks for
// local addresses, broadcasts and a usable route before opening a connection.
func LANAddress(addr netip.Addr, mesh4, mesh6 netip.Prefix) bool {
	addr = addr.Unmap()
	if addr.Zone() != "" || mesh4.Contains(addr) || mesh6.Contains(addr) {
		return false
	}
	if addr.Is6() {
		return lanIPv6.Contains(addr)
	}
	for _, prefix := range lanIPv4 {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// NonPublicIPv4Prefixes returns a copy for kernel filters. Callers also
// exclude their own mesh prefix.
func NonPublicIPv4Prefixes() []netip.Prefix { return slices.Clone(nonPublicIPv4) }

// NonPublicIPv6Prefixes returns a copy for kernel filters. Callers also
// exclude their own mesh prefix.
func NonPublicIPv6Prefixes() []netip.Prefix { return slices.Clone(nonPublicIPv6[:]) }

// HasPublicIPv4 reports whether a canonical IPv4 prefix contains any
// address outside the excluded ranges. The exclusions are in address order.
func HasPublicIPv4(prefix netip.Prefix) bool {
	if !prefix.Addr().Is4() || prefix != prefix.Masked() {
		return false
	}
	number := func(addr netip.Addr) uint64 {
		raw := addr.As4()
		return uint64(binary.BigEndian.Uint32(raw[:]))
	}
	at := number(prefix.Addr())
	end := at + (1 << uint(32-prefix.Bits()))
	for _, excluded := range nonPublicIPv4 {
		first := number(excluded.Addr())
		if first > at {
			break
		}
		at = max(at, first+(1<<uint(32-excluded.Bits())))
	}
	return at < end
}

// PublicIPv4 checks the address class. The egress adapter must separately
// exclude its own addresses and require a unicast route to the Internet.
func PublicIPv4(addr netip.Addr, mesh netip.Prefix) bool {
	addr = addr.Unmap()
	if !addr.Is4() || mesh.Contains(addr) {
		return false
	}
	for _, prefix := range nonPublicIPv4 {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// PublicIPv6 checks the address class. The egress adapter must separately
// exclude its own addresses and require a unicast route to the Internet.
func PublicIPv6(addr netip.Addr, mesh netip.Prefix) bool {
	addr = addr.Unmap()
	if !addr.Is6() || addr.Zone() != "" || mesh.Contains(addr) {
		return false
	}
	for _, prefix := range nonPublicIPv6 {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
