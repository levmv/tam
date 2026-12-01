package netpolicy

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"

	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const maxVPNLANRoutes = 256

// LANPath is an on-link destination and the interface that makes it local.
// Source is the preferred address from the connected route, when set.
type LANPath struct {
	Prefix    netip.Prefix
	Interface string
	Index     int
	Source    netip.Addr
}

type VPNSnapshot struct {
	LAN    []LANPath
	DHCPv4 []DHCPv4Lease
	Issues []string
}

func (c Config) protectedVPNPrefixes() []netip.Prefix {
	prefixes := []netip.Prefix{c.Service.IPv4, c.Service.IPv6}
	prefixes = append(prefixes, c.IPv4Routes...)
	prefixes = append(prefixes, c.ProtectedPrefixes...)
	if c.ChangingIPv4Route.IsValid() {
		prefixes = append(prefixes, c.ChangingIPv4Route)
	}
	return prefixes
}

func (c Config) validVPNLAN() bool {
	if len(c.VPNLAN) > maxVPNLANRoutes {
		return false
	}
	protected := c.protectedVPNPrefixes()
	for _, path := range c.VPNLAN {
		p := path.Prefix
		if !p.IsValid() || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() ||
			!validInterface(path.Interface) || path.Interface == c.Interface || path.Interface == "lo" || path.Interface == vpnDropDevice || path.Index <= 0 ||
			path.Source.IsValid() && (path.Source.Is4() != p.Addr().Is4() || path.Source.Is4In6() || path.Source.Zone() != "") ||
			slices.ContainsFunc(protected, p.Overlaps) {
			return false
		}
	}
	return true
}

// ResolveVPNLAN takes a bounded snapshot of directly connected Ethernet
// networks. The caller publishes the same snapshot to nftables and routing.
func ResolveVPNLAN(ctx context.Context, c Config) (VPNSnapshot, error) {
	var result VPNSnapshot
	if !c.VPN {
		return result, nil
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return result, err
	}
	defer h.Close()
	links, err := h.LinkList()
	if err != nil {
		return result, err
	}
	devices := make(map[int]string)
	for _, link := range links {
		attrs := link.Attrs()
		if attrs.Name == c.Interface || !validInterface(attrs.Name) || attrs.Flags&net.FlagUp == 0 || attrs.EncapType != "ether" {
			continue
		}
		switch link.Type() {
		case "device", "bridge", "veth", "vlan", "bond", "macvlan", "team":
			devices[attrs.Index] = attrs.Name
		}
	}
	addresses, err := h.AddrList(nil, rtnl.FAMILY_ALL)
	if err != nil {
		return result, err
	}
	type connected struct {
		index  int
		prefix netip.Prefix
	}
	byPrefix := make(map[connected][]netip.Addr)
	for _, addr := range addresses {
		if devices[addr.LinkIndex] == "" || addr.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED) != 0 {
			continue
		}
		prefix := netPrefix(addr.IPNet)
		if !prefix.IsValid() || prefix.Bits() == 0 || (!prefix.Addr().IsGlobalUnicast() && !prefix.Addr().IsLinkLocalUnicast()) {
			continue
		}
		key := connected{addr.LinkIndex, prefix.Masked()}
		byPrefix[key] = append(byPrefix[key], prefix.Addr())
	}
	routes, err := h.RouteListFiltered(rtnl.FAMILY_ALL, &rtnl.Route{Table: unix.RT_TABLE_MAIN}, rtnl.RT_FILTER_TABLE)
	if err != nil {
		return result, err
	}
	slices.SortStableFunc(routes, func(a, b rtnl.Route) int {
		if order := cmp.Compare(netPrefix(b.Dst).Bits(), netPrefix(a.Dst).Bits()); order != 0 {
			return order
		}
		return cmp.Compare(a.Priority, b.Priority)
	})
	protected := c.protectedVPNPrefixes()
	used := make(map[connected]bool)
	for _, route := range routes {
		prefix := netPrefix(route.Dst)
		onLink := byPrefix[connected{route.LinkIndex, prefix}]
		if len(onLink) == 0 || route.Type != unix.RTN_UNICAST || len(route.Gw) != 0 || len(route.MultiPath) != 0 ||
			route.Via != nil || route.Encap != nil || route.Flags&unix.RTNH_F_LINKDOWN != 0 {
			continue
		}
		if prefix.Addr().Is4() && route.Scope != rtnl.SCOPE_LINK {
			continue
		}
		source, specified := netip.AddrFromSlice(route.Src)
		if specified && !slices.Contains(onLink, source.Unmap()) {
			continue
		}
		parts, ok := subtractVPNPrefixes(prefix, protected, maxVPNLANRoutes)
		parts = slices.DeleteFunc(parts, func(p netip.Prefix) bool { return used[connected{route.LinkIndex, p}] })
		if !ok || len(result.LAN)+len(parts) > maxVPNLANRoutes {
			result.Issues = append(result.Issues, fmt.Sprintf("%s (%s): too many VPN LAN routes", devices[route.LinkIndex], prefix))
			continue
		}
		for _, part := range parts {
			result.LAN = append(result.LAN, LANPath{part, devices[route.LinkIndex], route.LinkIndex, source.Unmap()})
			used[connected{route.LinkIndex, part}] = true
		}
	}
	slices.SortStableFunc(result.LAN, func(a, b LANPath) int { return a.Prefix.Compare(b.Prefix) })
	return result, nil
}

func netPrefix(n *net.IPNet) netip.Prefix {
	if n == nil {
		return netip.Prefix{}
	}
	addr, _ := netip.AddrFromSlice(n.IP)
	bits, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), bits)
}

// An overlapping CIDR either contains the candidate or can be removed by
// splitting it. Stop before a fragmented exclusion grows the rule set.
func subtractVPNPrefixes(prefix netip.Prefix, protected []netip.Prefix, limit int) ([]netip.Prefix, bool) {
	parts := []netip.Prefix{prefix}
	for _, blocked := range protected {
		var next []netip.Prefix
		for _, part := range parts {
			if !part.Overlaps(blocked) {
				next = append(next, part)
				continue
			}
			for part.Bits() < blocked.Bits() {
				bit := part.Bits()
				left := netip.PrefixFrom(part.Addr(), bit+1)
				bytes := part.Addr().AsSlice()
				bytes[bit/8] |= 1 << uint(7-bit%8)
				rightAddr, _ := netip.AddrFromSlice(bytes)
				right := netip.PrefixFrom(rightAddr, bit+1)
				if left.Contains(blocked.Addr()) {
					next, part = append(next, right), left
				} else {
					next, part = append(next, left), right
				}
			}
		}
		if len(next) > limit {
			return nil, false
		}
		parts = next
	}
	return parts, true
}
