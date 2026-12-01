package roster

import "net/netip"

const (
	ProxyPort = 1080
	DNSPort   = 53
)

// DefaultIPv6 derives a ULA /48 from NetID: fdXX:XXXX:XXXX::/48, with address
// bytes [1:6] taken from id[0:5] and all bytes after the prefix set to zero.
func DefaultIPv6(id NetID) netip.Prefix {
	var address [16]byte
	address[0] = 0xfd
	copy(address[1:6], id[:5])
	return netip.PrefixFrom(netip.AddrFrom16(address), 48)
}

// Address returns a node's overlay address after validating s and id:
//   - IPv4 uses s.IPv4's /24 with the last byte set to id.
//   - IPv6 extends s.IPv6's /48 to a node /64 with bytes [6:8] equal to [0, id],
//     bytes [8:15] zero, and the last byte 1 (TUN) or 2 (service address).
//
// Service addresses exist only in IPv6. The caller checks active membership.
func (s Service) Address(id uint8, ipv6, service bool) (netip.Addr, error) {
	if !validID(id) {
		return netip.Addr{}, ErrValue
	}
	if err := ValidateService(s); err != nil {
		return netip.Addr{}, err
	}
	if !ipv6 {
		if service {
			return netip.Addr{}, ErrValue
		}
		a := s.IPv4.Addr().As4()
		a[3] = id
		return netip.AddrFrom4(a), nil
	}
	a := s.IPv6.Addr().As16()
	a[7], a[15] = id, 1
	if service {
		a[15] = 2
	}
	return netip.AddrFrom16(a), nil
}

// NodeAddress extracts a NodeID from an overlay address. With service false it
// accepts primary IPv4 addresses and the ::1 address of each node's IPv6 /64.
// With service true it accepts only the IPv6 ::2 service address. Other addresses
// in a node's /64 are reserved and return (0, false).
//
// The caller must validate Service first and check active membership separately.
func (s Service) NodeAddress(address netip.Addr, service bool) (uint8, bool) {
	if !address.IsValid() || address.Is4In6() || address.Zone() != "" {
		return 0, false
	}
	if address.Is4() {
		if service || !s.IPv4.Contains(address) {
			return 0, false
		}
		id := address.As4()[3]
		return id, validID(id)
	}
	if !s.IPv6.Contains(address) {
		return 0, false
	}
	a := address.As16()
	last := byte(1)
	if service {
		last = 2
	}
	if a[6] != 0 || a[15] != last {
		return 0, false
	}
	for _, b := range a[8:15] {
		if b != 0 {
			return 0, false
		}
	}
	return a[7], validID(a[7])
}
