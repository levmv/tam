package ipcheck

import (
	"net/netip"
	"slices"
)

// IPv4Scope matches an IPv4 prefix except for more specific prefixes within it.
// When IPv6Except is valid, it also matches IPv6 addresses outside that prefix
// (used to fence external IPv6 requests during full-tunnel VPN transitions).
// The zero value matches no addresses.
type IPv4Scope struct {
	Prefix     netip.Prefix
	Except     []netip.Prefix
	IPv6Except netip.Prefix
}

// Active reports whether the scope can match any IPv4 or IPv6 destination.
func (s IPv4Scope) Active() bool {
	return s.Prefix.IsValid() || s.IPv6Except.IsValid()
}

func (s IPv4Scope) Contains(addr netip.Addr) bool {
	if addr.Is6() {
		return s.IPv6Except.IsValid() && !s.IPv6Except.Contains(addr)
	}
	return s.Prefix.Contains(addr) && !slices.ContainsFunc(s.Except, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// LocalRequest matches a packet read from TUN. Only local requests with the
// node's source address can be affected by a change of its own exit route.
func (s IPv4Scope) LocalRequest(raw []byte, self4, self6 netip.Addr) bool {
	if len(raw) >= 20 && raw[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(raw[12:16])) == self4 && s.Contains(netip.AddrFrom4([4]byte(raw[16:20])))
	}
	if len(raw) >= 40 && raw[0]>>4 == 6 {
		return netip.AddrFrom16([16]byte(raw[8:24])) == self6 && s.Contains(netip.AddrFrom16([16]byte(raw[24:40])))
	}
	return false
}
