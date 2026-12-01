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

	"tam/internal/linuxio"
)

const maxVPNDHCPLeases = 16
const vpnDHCPRuleOffset = 6

// DHCPv4Lease identifies the client and server of an active lease. The VPN
// permits renewal between these addresses from a local root socket.
type DHCPv4Lease struct {
	Interface string
	Index     int
	Address   netip.Addr
	Server    netip.Addr
}

func (l DHCPv4Lease) valid(c Config, protected []netip.Prefix) bool {
	return l.Index > 0 && validInterface(l.Interface) && l.Interface != "lo" && l.Interface != c.Interface && l.Interface != vpnDropDevice &&
		l.Address.Is4() && l.Address.IsGlobalUnicast() && l.Server.Is4() && l.Server.IsGlobalUnicast() && l.Server != l.Address &&
		!slices.ContainsFunc(protected, func(p netip.Prefix) bool { return p.Contains(l.Server) || p.Contains(l.Address) })
}

func sameRenewal(a, b DHCPv4Lease) bool { return a.Address == b.Address && a.Server == b.Server }

func (c Config) validVPNDHCP() bool {
	protected := c.protectedVPNPrefixes()
	if len(c.VPNDHCP) > maxVPNDHCPLeases {
		return false
	}
	for i, lease := range c.VPNDHCP {
		if !lease.valid(c, protected) || slices.ContainsFunc(c.VPNDHCP[:i], func(other DHCPv4Lease) bool { return sameRenewal(lease, other) }) {
			return false
		}
	}
	return true
}

// ResolveDHCP checks that the observed leases still agree with the kernel.
// The transport mark lets the route lookup see the uplink while VPN is active.
func (s *VPNSnapshot) ResolveDHCP(ctx context.Context, c Config, leases []DHCPv4Lease) error {
	if len(leases) == 0 {
		return nil
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	protected := c.protectedVPNPrefixes()
	slices.SortFunc(leases, func(a, b DHCPv4Lease) int {
		if order := cmp.Compare(a.Index, b.Index); order != 0 {
			return order
		}
		if order := a.Address.Compare(b.Address); order != 0 {
			return order
		}
		return a.Server.Compare(b.Server)
	})
	for _, lease := range leases {
		if !lease.valid(c, protected) {
			s.Issues = append(s.Issues, fmt.Sprintf("%s: DHCP lease conflicts with the VPN policy", lease.Interface))
			continue
		}
		// A server on an allowed LAN already has a direct path.
		if slices.ContainsFunc(s.LAN, func(path LANPath) bool {
			return path.Index == lease.Index && path.Prefix.Contains(lease.Server)
		}) {
			continue
		}
		if slices.ContainsFunc(s.DHCPv4, func(other DHCPv4Lease) bool { return sameRenewal(lease, other) }) {
			continue
		}
		link, err := h.LinkByIndex(lease.Index)
		if err != nil || link.Attrs().Name != lease.Interface || link.Attrs().Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := h.AddrList(link, unix.AF_INET)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(addresses, func(a rtnl.Addr) bool { return a.IP.Equal(lease.Address.AsSlice()) }) {
			continue
		}
		routes, err := h.RouteGetWithOptions(lease.Server.AsSlice(), &rtnl.RouteGetOptions{Oif: lease.Interface,
			SrcAddr: lease.Address.AsSlice(), Mark: linuxio.TransportMark})
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != lease.Index || routes[0].Type != unix.RTN_UNICAST {
			s.Issues = append(s.Issues, fmt.Sprintf("%s: DHCP server %s has no route on its interface", lease.Interface, lease.Server))
			continue
		}
		if len(s.DHCPv4) == maxVPNDHCPLeases {
			s.Issues = append(s.Issues, fmt.Sprintf("%s: too many DHCP leases for VPN", lease.Interface))
			break
		}
		s.DHCPv4 = append(s.DHCPv4, lease)
	}
	return nil
}

func vpnDHCPRules(client, server netip.Addr) (routingRule, routingRule) {
	lookup := routingRule{protocol: routingProtocol, table: unix.RT_TABLE_MAIN, action: unix.FR_ACT_TO_TBL,
		incoming: "lo", source: netip.PrefixFrom(client, 32), destination: netip.PrefixFrom(server, 32),
		ipProtocol: unix.IPPROTO_UDP, sport: [2]uint16{68, 68}, dport: [2]uint16{67, 67}}
	stop := lookup
	stop.table, stop.action = 0, unix.FR_ACT_UNREACHABLE
	return lookup, stop
}

// Expired lease rules still belong to tam and can be removed after a restart.
// The caller also checks that the rule occupies its original priority slot.
func oldVPNDHCPRule(rule routingRule) (uint32, bool) {
	if rule.protocol != routingProtocol || !rule.source.Addr().Is4() || !rule.destination.Addr().Is4() {
		return 0, false
	}
	lookup, stop := vpnDHCPRules(rule.source.Addr(), rule.destination.Addr())
	switch rule {
	case lookup:
		return vpnDHCPRuleOffset, true
	case stop:
		return vpnDHCPRuleOffset + 1, true
	default:
		return 0, false
	}
}
