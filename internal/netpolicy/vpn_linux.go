package netpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	vpnRouteTable = RouteTable + 1
	vpnRuleOffset = 8 // After the destination-specific rules and DHCP exceptions.
	vpnDropDevice = "tam-drop"
	vpnTUNMetric  = 100
	vpnDropMetric = 500
	vpnLANMetric  = 1024
	vpnStopMetric = 32760
)

var (
	defaultIPv4 = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	defaultIPv6 = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
)

type vpnRoutePlan struct {
	drop     rtnl.Link
	loopback int
	present  []rtnl.Route
}

func inspectVPNRoutes(h *rtnl.Handle, c Config, index int, rules [2]rulePlan) (vpnRoutePlan, error) {
	var p vpnRoutePlan
	if c.VPN && c.Interface == vpnDropDevice {
		return p, kernelConflict("%s is reserved for the VPN fallback", vpnDropDevice)
	}
	device, err := h.LinkByName(vpnDropDevice)
	if err != nil {
		if _, missing := errors.AsType[rtnl.LinkNotFoundError](err); !missing {
			return p, err
		}
	} else if device.Type() == "dummy" && device.Attrs().Group == vpnLinkGroup(c) {
		p.drop = device
	} else if c.VPN {
		return p, kernelConflict("VPN fallback device %s is already in use", vpnDropDevice)
	}
	if !c.VPN && p.drop == nil && !vpnRuleInstalled(rules) {
		return p, nil
	}
	if p.drop != nil {
		addresses, err := h.AddrList(p.drop, rtnl.FAMILY_ALL)
		if err != nil {
			return p, err
		}
		if len(addresses) != 0 {
			return p, kernelConflict("VPN fallback device %s has addresses", vpnDropDevice)
		}
	}
	lo, err := h.LinkByName("lo")
	if err != nil {
		return p, err
	}
	// Linux reports its IPv6 unreachable routes against the loopback index.
	p.loopback = lo.Attrs().Index
	p.present, err = h.RouteListFiltered(rtnl.FAMILY_ALL, &rtnl.Route{Table: vpnRouteTable}, rtnl.RT_FILTER_TABLE)
	if err != nil {
		return p, err
	}
	wanted := p.defaults(c, index)
	tunnel6 := vpnTunnelIPv6Route(c, index)
	for _, route := range p.present {
		// Accept an existing IPv6 TUN default route as owned even when
		// transitioning to an IPv4-only exit so install can delete it cleanly.
		if !vpnLANRoute(route) && !routeMatches(&route, tunnel6) &&
			!slices.ContainsFunc(wanted, func(want rtnl.Route) bool { return routeMatches(&route, want) }) {
			return p, kernelConflict("Unexpected route in VPN table %d", vpnRouteTable)
		}
	}
	return p, nil
}

func vpnLANRoute(route rtnl.Route) bool {
	return netPrefix(route.Dst).Bits() > 0 && route.Protocol == routingProtocol &&
		route.Priority >= vpnLANMetric && route.Priority < vpnLANMetric+maxVPNLANRoutes &&
		route.Type == unix.RTN_UNICAST && route.LinkIndex > 0 && len(route.Gw) == 0 && len(route.MultiPath) == 0 && route.Via == nil
}

func vpnRuleInstalled(rules [2]rulePlan) bool {
	for _, plan := range rules {
		if slices.ContainsFunc(plan.rules, func(slot ruleSlot) bool { return slot.offset == vpnRuleOffset && slot.found }) {
			return true
		}
	}
	return false
}

// The kernel records the group when creating the link, so recovery can
// recognize the device even if the process stops before bringing it up.
func vpnLinkGroup(c Config) uint32 {
	return binary.BigEndian.Uint32(c.Service.NetID[:4]) | 1<<31
}

func vpnTunnelIPv6Route(c Config, index int) rtnl.Route {
	tunnel6 := meshRoute(c, index, defaultIPv6)
	tunnel6.Table, tunnel6.Priority, tunnel6.Protocol = vpnRouteTable, vpnTUNMetric, routingProtocol
	return tunnel6
}

func (p vpnRoutePlan) defaults(c Config, index int) []rtnl.Route {
	// Keep the terminal route even when the dummy disappears. The dummy's
	// unicast route keeps loose reverse-path validation working on the uplink.
	routes := []rtnl.Route{
		{Dst: ipNet(defaultIPv4), Table: vpnRouteTable, Type: unix.RTN_UNREACHABLE, Priority: vpnStopMetric, Protocol: routingProtocol},
		{Dst: ipNet(defaultIPv6), LinkIndex: p.loopback, Table: vpnRouteTable, Type: unix.RTN_UNREACHABLE, Priority: vpnStopMetric, Protocol: routingProtocol},
	}
	if p.drop != nil {
		routes = append(routes, rtnl.Route{Dst: ipNet(defaultIPv4), LinkIndex: p.drop.Attrs().Index, Scope: rtnl.SCOPE_LINK,
			Table: vpnRouteTable, Type: unix.RTN_UNICAST, Priority: vpnDropMetric, Protocol: routingProtocol})
	}
	tunnel := meshRoute(c, index, defaultIPv4)
	tunnel.Table, tunnel.Priority, tunnel.Protocol = vpnRouteTable, vpnTUNMetric, routingProtocol
	routes = append(routes, tunnel)
	if c.VPNIPv6 {
		routes = append(routes, vpnTunnelIPv6Route(c, index))
	}
	return routes
}

func (p *vpnRoutePlan) install(h *rtnl.Handle, c Config, index int) error {
	if p.drop == nil {
		device := &rtnl.Dummy{LinkAttrs: rtnl.LinkAttrs{Name: vpnDropDevice, Group: vpnLinkGroup(c)}}
		if err := h.LinkAdd(device); err != nil {
			return fmt.Errorf("create VPN fallback device: %w", err)
		}
		registered, err := h.LinkByName(vpnDropDevice)
		if err != nil {
			return err
		}
		p.drop = registered
	}
	if err := h.LinkSetIP6AddrGenMode(p.drop, noAddressGeneration); err != nil {
		return fmt.Errorf("disable address generation on VPN fallback device: %w", err)
	}
	if p.drop.Attrs().Flags&net.FlagUp == 0 {
		if err := h.LinkSetUp(p.drop); err != nil {
			return fmt.Errorf("enable VPN fallback device: %w", err)
		}
	}
	wantedDefaults := p.defaults(c, index)
	lan := vpnLANRoutes(c.VPNLAN)
	wanted := append(slices.Clone(wantedDefaults), lan...)
	for _, route := range wantedDefaults {
		if !p.has(route) {
			if err := h.RouteAdd(&route); err != nil {
				return fmt.Errorf("install VPN route for %s at metric %d: %w", route.Dst, route.Priority, err)
			}
		}
	}
	for _, route := range p.present {
		if !slices.ContainsFunc(wanted, func(want rtnl.Route) bool { return routeMatches(&route, want) }) {
			if err := h.RouteDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("remove stale VPN route %s: %w", route.Dst, err)
			}
		}
	}
	for _, route := range lan {
		if !p.has(route) {
			if err := h.RouteAdd(&route); err != nil {
				return fmt.Errorf("install VPN LAN route %s: %w", route.Dst, err)
			}
		}
	}
	return nil
}

func (p vpnRoutePlan) remove(h *rtnl.Handle) error {
	for _, route := range p.present {
		if err := h.RouteDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("remove VPN route for %s: %w", route.Dst, err)
		}
	}
	if p.drop != nil {
		return h.LinkDel(p.drop)
	}
	return nil
}

func (p vpnRoutePlan) check(c Config, index int) error {
	if !c.VPN {
		if p.drop != nil || len(p.present) != 0 {
			return fmt.Errorf("%w: VPN routes or fallback device still present", ErrChanged)
		}
		return nil
	}
	if p.drop == nil || p.drop.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("%w: VPN fallback device is missing or down", ErrChanged)
	}
	wanted := append(p.defaults(c, index), vpnLANRoutes(c.VPNLAN)...)
	if len(p.present) > len(wanted) {
		return fmt.Errorf("%w: obsolete VPN routes", ErrChanged)
	}
	for _, route := range wanted {
		if !p.has(route) {
			return fmt.Errorf("%w: expected VPN route for %s at metric %d", ErrChanged, route.Dst, route.Priority)
		}
	}
	return nil
}

func vpnLANRoutes(paths []LANPath) []rtnl.Route {
	routes := make([]rtnl.Route, 0, len(paths))
	// Interfaces can share a prefix, notably fe80::/64. Distinct metrics keep
	// those routes separate and preserve the preferred path in the snapshot.
	metrics := make(map[netip.Prefix]int)
	for _, path := range paths {
		route := rtnl.Route{Dst: ipNet(path.Prefix), Table: vpnRouteTable, LinkIndex: path.Index, Src: path.Source.AsSlice(),
			Protocol: routingProtocol, Priority: vpnLANMetric + metrics[path.Prefix], Type: unix.RTN_UNICAST}
		metrics[path.Prefix]++
		if path.Prefix.Addr().Is4() {
			route.Scope = rtnl.SCOPE_LINK
		}
		routes = append(routes, route)
	}
	return routes
}

func (p vpnRoutePlan) has(route rtnl.Route) bool {
	return slices.ContainsFunc(p.present, func(actual rtnl.Route) bool { return routeMatches(&actual, route) })
}

// Earlier rules authorize transport, mesh and service traffic. Close every
// other path, including sockets that still point to an old physical route.
func (b ruleBuilder) blockVPNBypass(c Config, output, forward *nft.Chain) {
	loopback := iface(expr.MetaKeyOIFNAME, "lo", false)
	for _, dest := range []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.PrefixFrom(netip.IPv6Loopback(), 128)} {
		b.rule(output, join(loopback, prefixAddress(dest), verdict(expr.VerdictAccept)))
	}
	// Neighbor discovery is link-local and uses hop limit 255. It can be
	// needed before an interface has acquired an address or a LAN route.
	for _, nd := range []struct {
		kind   byte
		target string
	}{
		{133, "ff02::2/128"},        // Router Solicitation
		{135, "ff02::1:ff00:0/104"}, // Neighbor Solicitation
		{136, "ff02::1/128"},        // Neighbor Advertisement
	} {
		b.rule(output, join(prefixAddress(netip.MustParsePrefix(nd.target)),
			payload(expr.PayloadBaseNetworkHeader, 7, 1), compare(expr.CmpOpEq, []byte{255}),
			metaByte(expr.MetaKeyL4PROTO, unix.IPPROTO_ICMPV6), payload(expr.PayloadBaseTransportHeader, 0, 2),
			compare(expr.CmpOpEq, []byte{nd.kind, 0}), verdict(expr.VerdictAccept)))
	}
	for _, lease := range c.VPNDHCP {
		b.rule(output, join(vpnOutputDevice(lease.Interface, lease.Index), ipFamily(false), address(false, true, lease.Address),
			address(false, false, lease.Server), metaByte(expr.MetaKeyL4PROTO, unix.IPPROTO_UDP),
			payload(expr.PayloadBaseTransportHeader, 0, 4), compare(expr.CmpOpEq, []byte{0, 68, 0, 67}),
			[]expr.Any{&expr.Meta{Key: expr.MetaKeySKUID, Register: 1}}, compare(expr.CmpOpEq, native32(0)), verdict(expr.VerdictAccept)))
	}
	direct := b.chain("vpn_direct", nil, 0)
	for _, chain := range []*nft.Chain{output, forward} {
		b.rule(chain, jump(direct.Name))
	}
	for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		for _, port := range []uint16{53, 853} {
			b.rule(direct, join(metaByte(expr.MetaKeyL4PROTO, protocol), payload(expr.PayloadBaseTransportHeader, 2, 2),
				compare(expr.CmpOpEq, be16(port)), verdict(expr.VerdictDrop)))
		}
	}
	for _, path := range c.VPNLAN {
		b.rule(direct, join(vpnOutputDevice(path.Interface, path.Index), prefixAddress(path.Prefix), verdict(expr.VerdictAccept)))
	}
	b.rule(direct, verdict(expr.VerdictDrop))
}

func vpnOutputDevice(name string, index int) []expr.Any {
	return join(iface(expr.MetaKeyOIFNAME, name, false), []expr.Any{&expr.Meta{Key: expr.MetaKeyOIF, Register: 1}},
		compare(expr.CmpOpEq, native32(uint32(index))))
}
