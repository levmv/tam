// Package netpolicy installs mesh routing and application access in Linux.
// Its netlink operations run outside the packet engine.
package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"

	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/ipcheck"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/wire"
)

const Table = "tam_acl"

// AuthorizationMark belongs to conntrack, separately from packet routing marks.
const AuthorizationMark = 0x74610001
const noAddressGeneration = 1 // IN6_ADDR_GEN_MODE_NONE in linux/if_link.h.

var (
	ErrChanged  = errors.New("netpolicy: kernel configuration changed")
	ErrPolicy   = errors.New("netpolicy: invalid kernel policy")
	ErrConflict = errors.New("netpolicy: kernel object belongs to another configuration")
)

// KernelConflict names the kernel object that conflicts with the configuration.
type KernelConflict struct{ message string }

func (e *KernelConflict) Error() string { return e.message }
func (e *KernelConflict) Unwrap() error { return ErrConflict }

func kernelConflict(format string, args ...any) *KernelConflict {
	return &KernelConflict{message: fmt.Sprintf(format, args...)}
}

// RouteUnavailable identifies an explicit route that is missing or has changed.
type RouteUnavailable struct{ Prefix netip.Prefix }

func (e *RouteUnavailable) Error() string {
	return "Expected route for " + e.Prefix.String() + " through the mesh interface"
}
func (e *RouteUnavailable) Unwrap() error { return ErrChanged }

type Config struct {
	Service   roster.Service
	SelfID    uint8
	Interface string
	// VPN enables full-tunnel routing and blocks direct application traffic.
	// VPNIPv6 additionally installs a default IPv6 route through TUN and
	// authorizes public IPv6 exit flows when the selected exit enables ExitIPv6.
	VPN     bool
	VPNIPv6 bool
	HoldVPN bool          // Keep the guard but stop admitting new flows to the VPN default during a change.
	VPNLAN  []LANPath     // Verified connected routes, shared by routing and filtering.
	VPNDHCP []DHCPv4Lease // Active DHCP exchanges explicitly allowed outside the tunnel.

	// ProtectedPrefixes extends the mesh guard to destinations with explicit
	// routes. Keep this snapshot even while those routes are unavailable.
	ProtectedPrefixes []netip.Prefix
	// IPv4Routes lists the explicit routes through TUN.
	IPv4Routes []netip.Prefix
	// ChangingIPv4Route keeps the old prefix protected and identifies any
	// route and rule to remove during the edit.
	ChangingIPv4Route netip.Prefix
	// HeldIPv4 blocks local traffic whose exit changes, including traffic
	// that still has a working route through TUN.
	HeldIPv4 ipcheck.IPv4Scope
	// TransportIPv4 lists the known outer peer addresses for source validation.
	TransportIPv4 []netip.Addr
	// IPv4Exit and IPv6Exit prepare the kernel forwarding paths for authorized
	// exit traffic arriving from TUN.
	IPv4Exit bool
	IPv6Exit bool
	// ExitBudget applies only where this node serves external exit traffic.
	ExitBudget ExitBudget
	// SOCKS reserves the node's IPv6 service address. ProxyExit and ProxyLAN
	// allow marked sockets for the corresponding local services.
	SOCKS, ProxyExit, ProxyLAN bool
	ProxyDNS                   []netip.AddrPort
	DNS                        bool // Authorize the exit DNS service on the ordinary mesh addresses.
	Bridges                    []Bridge
	BridgePaths                []BridgePath // Verified locally before installing the corresponding rules.
}

func (c Config) servesProxy() bool { return c.ProxyExit || c.ProxyLAN }

func (c Config) validate() error {
	if roster.ValidateService(c.Service) != nil || !c.ExitBudget.valid() {
		return ErrPolicy
	}
	for _, prefix := range c.ProtectedPrefixes {
		if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return ErrPolicy
		}
	}
	for i, prefix := range c.IPv4Routes {
		if !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix != prefix.Masked() ||
			prefix.Overlaps(c.Service.IPv4) || slices.Contains(c.IPv4Routes[:i], prefix) {
			return ErrPolicy
		}
	}
	if p := c.ChangingIPv4Route; p.IsValid() && (!p.Addr().Is4() || p.Bits() < 1 || p != p.Masked() || p.Overlaps(c.Service.IPv4)) {
		return ErrPolicy
	}
	if p := c.HeldIPv4.Prefix; p.IsValid() && p != c.ChangingIPv4Route {
		return ErrPolicy
	}
	if c.HeldIPv4.IPv6Except.IsValid() {
		return ErrPolicy
	}
	for _, p := range c.HeldIPv4.Except {
		if !p.Addr().Is4() || p != p.Masked() || p.Bits() <= c.HeldIPv4.Prefix.Bits() || !c.HeldIPv4.Prefix.Contains(p.Addr()) {
			return ErrPolicy
		}
	}
	for _, dns := range c.ProxyDNS {
		if address := dns.Addr(); !address.Is4() || address.IsUnspecified() || address.IsLoopback() ||
			address.IsMulticast() || meshAddress(c, address) || dns.Port() == 0 {
			return ErrPolicy
		}
	}
	if c.VPNIPv6 && !c.VPN {
		return ErrPolicy
	}
	if len(c.VPNLAN) != 0 && (!c.VPN || !c.validVPNLAN()) {
		return ErrPolicy
	}
	if len(c.VPNDHCP) != 0 && (!c.VPN || !c.validVPNDHCP()) {
		return ErrPolicy
	}
	return ValidateDevice(c)
}

// ValidateDevice checks the local interface and node ID before join has
// received the signed network prefixes.
func ValidateDevice(c Config) error {
	if c.SelfID == 0 || c.SelfID == 255 || !validInterface(c.Interface) {
		return ErrPolicy
	}
	return ValidateBridges(c.Interface, c.Bridges)
}

func validInterface(name string) bool {
	if len(name) == 0 || len(name) > 15 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	return name != "." && name != ".."
}
func Validate(c Config, p *rostersync.Policy) error {
	if err := c.validate(); err != nil {
		return err
	}
	if p != nil && (roster.CheckNetwork(p.Service, c.Service) != nil || p.View.Self.Identity.NodeID != c.SelfID || roster.ValidateView(p.View, p.Service) != nil) {
		return ErrPolicy
	}
	return nil
}
func requestTimeout(ctx context.Context) time.Duration {
	d := 10 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		d = min(d, time.Until(deadline))
	}
	return max(d, time.Nanosecond)
}

const netlinkReceiveBuffer = 512 << 10

// raiseReceiveBuffer lifts a netlink socket above small host rmem_default
// ceilings (such as 32 KiB on low-memory VPSes, which overflows route and
// address dumps). Nested user namespaces fall back to SO_RCVBUF on EPERM.
func raiseReceiveBuffer(set func(size int, force bool) error, size int) error {
	err := set(size, true)
	if errors.Is(err, unix.EPERM) {
		return set(size, false)
	}
	return err
}

func setSocketReceiveBuffer(fd, size int) error {
	return raiseReceiveBuffer(func(size int, force bool) error {
		opt := unix.SO_RCVBUF
		if force {
			opt = unix.SO_RCVBUFFORCE
		}
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, size)
	}, size)
}

func routeHandle(ctx context.Context) (*rtnl.Handle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h, err := rtnl.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	if err = raiseReceiveBuffer(h.SetSocketReceiveBufferSize, netlinkReceiveBuffer); err != nil {
		h.Close()
		return nil, err
	}
	if err = h.SetSocketTimeout(requestTimeout(ctx)); err != nil {
		h.Close()
		return nil, err
	}
	return h, nil
}

// OutputInterface looks up the unicast route for an ordinary outgoing socket.
// A valid source constrains the lookup to that local address.
func OutputInterface(ctx context.Context, destination, source netip.Addr) (int, error) {
	h, err := routeHandle(ctx)
	if err != nil {
		return 0, err
	}
	defer h.Close()
	routes, err := h.RouteGetWithOptions(destination.AsSlice(), &rtnl.RouteGetOptions{SrcAddr: source.AsSlice()})
	if err != nil {
		return 0, err
	}
	if len(routes) != 1 || routes[0].LinkIndex == 0 || routes[0].Type != unix.RTN_UNICAST {
		return 0, unix.ENETUNREACH
	}
	return routes[0].LinkIndex, nil
}
func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}
func exactRoutes(h *rtnl.Handle, p netip.Prefix) ([]rtnl.Route, error) {
	family := unix.AF_INET
	if p.Addr().Is6() {
		family = unix.AF_INET6
	}
	return h.RouteListFiltered(family, &rtnl.Route{Dst: ipNet(p), Table: unix.RT_TABLE_MAIN}, rtnl.RT_FILTER_DST|rtnl.RT_FILTER_TABLE)
}

func ownedLink(h *rtnl.Handle, c Config, index int) (rtnl.Link, error) {
	link, err := h.LinkByIndex(index)
	if err != nil {
		return nil, err
	}
	if link.Type() != "tuntap" || link.Attrs().Name != c.Interface {
		return nil, ErrConflict
	}
	return link, nil
}

// SyncTUNQdisc grafts a fresh root pfifo qdisc onto the TUN interface using a
// handle distinct from the current root qdisc, over NETLINK_ROUTE only.
// In Linux's qdisc_graft, replacing the root qdisc on an UP device runs
// dev_deactivate -> synchronize_net -> qdisc_wait_all_running -> qdisc_reset ->
// dev_activate without taking IFF_UP down or disturbing addresses, routes, or
// conntrack:
//   - synchronize_net and qdisc_wait_all_running complete every in-flight
//     transmit path (from nftables through sch_direct_xmit into tun_net_xmit);
//   - qdisc_reset drops any packets delayed inside pacing or delaying qdiscs
//     (such as kernel-default fq or netem);
//   - installing pfifo leaves a work-conserving non-delaying qdisc so
//     continuous unrelated traffic cannot stall subsequent route barriers.
func SyncTUNQdisc(ctx context.Context, index int) error {
	if index <= 0 {
		return nil
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	qdiscs, err := h.QdiscList(&rtnl.GenericLink{LinkAttrs: rtnl.LinkAttrs{Index: index}})
	if err != nil {
		return err
	}
	var current uint32
	for _, q := range qdiscs {
		if q.Attrs().Parent == rtnl.HANDLE_ROOT {
			current = q.Attrs().Handle
			break
		}
	}
	handle := uint32(1 << 16)
	if current == handle {
		handle = 2 << 16
	}
	return h.QdiscReplace(&rtnl.GenericQdisc{
		QdiscAttrs: rtnl.QdiscAttrs{
			LinkIndex: index,
			Handle:    handle,
			Parent:    rtnl.HANDLE_ROOT,
		},
		QdiscType: "pfifo",
	})
}

func meshAddress(c Config, ip netip.Addr) bool {
	return c.Service.IPv4.Contains(ip) || c.Service.IPv6.Contains(ip)
}

func meshAddresses(h *rtnl.Handle, c Config, index int) ([]rtnl.Addr, error) {
	all, err := h.AddrList(nil, rtnl.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	var ours []rtnl.Addr
	for _, a := range all {
		if a.LinkIndex == index {
			ours = append(ours, a)
			continue
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if ok && meshAddress(c, ip.Unmap()) {
			return nil, ErrConflict
		}
	}
	return ours, nil
}

func meshRoute(c Config, index int, prefix netip.Prefix) rtnl.Route {
	address, _ := c.Service.Address(c.SelfID, prefix.Addr().Is6(), false)
	route := rtnl.Route{LinkIndex: index, Dst: ipNet(prefix), Src: net.IP(address.AsSlice()),
		Table: RouteTable, Protocol: unix.RTPROT_STATIC, Scope: rtnl.SCOPE_LINK, Type: unix.RTN_UNICAST}
	if prefix.Addr().Is6() {
		// Linux normalizes IPv6 routes to universe scope and defaults to
		// IP6_RT_PRIO_USER. Specify those values for readback and replacement.
		route.Scope = rtnl.SCOPE_UNIVERSE
		route.Priority = 1024
	}
	return route
}

func explicitRoute(c Config, index int, prefix netip.Prefix) rtnl.Route {
	route := meshRoute(c, index, prefix)
	route.Protocol = routingProtocol
	return route
}

func readRoutes(h *rtnl.Handle, c Config, index int, wanted []rtnl.Route) ([]*rtnl.Route, []rtnl.Route, error) {
	actual := make([]*rtnl.Route, len(wanted))
	var retired []rtnl.Route
	routes, err := h.RouteListFiltered(rtnl.FAMILY_ALL, &rtnl.Route{Table: RouteTable}, rtnl.RT_FILTER_TABLE)
	if err != nil {
		return nil, nil, err
	}
	for i := range routes {
		route := &routes[i]
		var matched bool
		for j, want := range wanted {
			if route.LinkIndex == want.LinkIndex && route.Dst.String() == want.Dst.String() && route.Priority == want.Priority &&
				(j < 2 || route.Protocol == routingProtocol) && actual[j] == nil {
				actual[j], matched = route, true
				break
			}
		}
		if matched {
			continue
		}
		if prefix := c.ChangingIPv4Route; prefix.IsValid() && routeMatches(route, explicitRoute(c, index, prefix)) {
			retired = append(retired, *route)
			continue
		}
		return nil, nil, kernelConflict("Unexpected route in table %d", RouteTable)
	}
	return actual, retired, nil
}

func routeMatches(actual *rtnl.Route, wanted rtnl.Route) bool {
	return actual != nil && actual.Equal(wanted) && actual.MTU == 0 && !actual.MTULock
}

func wantedRoutes(c Config, index int) []rtnl.Route {
	routes := make([]rtnl.Route, 0, 2+len(c.IPv4Routes))
	routes = append(routes, meshRoute(c, index, c.Service.IPv4), meshRoute(c, index, c.Service.IPv6))
	for _, prefix := range c.IPv4Routes {
		routes = append(routes, explicitRoute(c, index, prefix))
	}
	return routes
}

func tunAddresses(c Config) []netip.Addr {
	v4, _ := c.Service.Address(c.SelfID, false, false)
	v6, _ := c.Service.Address(c.SelfID, true, false)
	addresses := []netip.Addr{v4, v6}
	if c.SOCKS {
		service, _ := c.Service.Address(c.SelfID, true, true)
		addresses = append(addresses, service)
	}
	return addresses
}

// strictTUNPath reports whether reverse path validation can reject a related
// ICMP error whose router is reached through the physical interface.
func strictTUNPath(c Config) (bool, error) {
	if len(c.IPv4Routes) == 0 && !c.VPN {
		return false, nil
	}
	all, err := rpFilter("all")
	if err != nil {
		return false, err
	}
	local, err := rpFilter(c.Interface)
	return max(all, local) == 1, err
}

func tunReversePath(c Config, configure bool) error {
	strict, err := strictTUNPath(c)
	if err != nil || !strict {
		return err
	}
	if configure {
		return os.WriteFile(rpFilterPath(c.Interface), []byte("2\n"), 0)
	}
	return fmt.Errorf("%w: %s has strict IPv4 reverse path filtering", ErrChanged, c.Interface)
}

// CheckRouteEdit checks the requested route and rule plan without changing
// the kernel. The current snapshot stays active if an edit is rejected here.
func CheckRouteEdit(ctx context.Context, c Config, index int) error {
	if err := c.validate(); err != nil {
		return err
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	if _, err := ownedLink(h, c, index); err != nil {
		return err
	}
	if _, _, err := readRoutes(h, c, index, wantedRoutes(c, index)); err != nil {
		return err
	}
	plans, err := planRouting(ctx, c)
	if err != nil {
		return err
	}
	if c.VPN {
		if _, err := inspectVPNRoutes(h, c, index, plans); err != nil {
			return err
		}
	}
	strict, err := strictTUNPath(c)
	if err != nil {
		return err
	}
	if strict {
		if err := unix.Faccessat(unix.AT_FDCWD, rpFilterPath(c.Interface), unix.W_OK, unix.AT_EACCESS); err != nil {
			return kernelConflict("Cannot set loose IPv4 reverse path filtering on %s", c.Interface)
		}
	}
	return checkIPv4Transport(ctx, h, c)
}

// Configure installs the TUN and its routes after the packet filters. Inspect
// both IP families before installing any rule that can influence other traffic.
// When turning VPN off, keep its filter in place until Configure succeeds.
func Configure(ctx context.Context, c Config, index int) error {
	if err := c.validate(); err != nil {
		return err
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	link, err := ownedLink(h, c, index)
	if err != nil {
		return err
	}
	if _, err := meshAddresses(h, c, index); err != nil {
		return err
	}
	wanted := wantedRoutes(c, index)
	for _, prefix := range [...]netip.Prefix{c.Service.IPv4, c.Service.IPv6} {
		routes, err := exactRoutes(h, prefix)
		if err != nil {
			return err
		}
		for _, r := range routes {
			if r.LinkIndex != index {
				return ErrConflict
			}
		}
	}
	actual, retired, err := readRoutes(h, c, index, wanted)
	if err != nil {
		return err
	}
	plans, err := planRouting(ctx, c)
	if err != nil {
		return err
	}
	vpn, err := inspectVPNRoutes(h, c, index, plans)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err = h.LinkSetMTU(link, wire.MaxPacket); err != nil {
		return err
	}
	if err = h.LinkSetIP6AddrGenMode(link, noAddressGeneration); err != nil {
		return err
	}
	if err := tunReversePath(c, true); err != nil {
		return err
	}
	if err = h.LinkSetUp(link); err != nil {
		return err
	}
	for _, address := range tunAddresses(c) {
		flags := 0
		if address.Is6() {
			flags = unix.IFA_F_NODAD
		}
		if err = h.AddrReplace(link, &rtnl.Addr{IPNet: ipNet(netip.PrefixFrom(address, address.BitLen())), Flags: flags}); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if c.VPN {
		if err := vpn.install(h, c, index); err != nil {
			return err
		}
	}
	for _, plan := range plans {
		if err := plan.install(h); err != nil {
			return err
		}
	}
	if !c.VPN {
		if err := vpn.remove(h); err != nil {
			return err
		}
	}
	for _, route := range retired {
		if err := h.RouteDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("remove route for %s: %w", route.Dst, err)
		}
	}
	for i, route := range wanted {
		if actual[i] == nil {
			err = h.RouteAdd(&route)
		} else if !routeMatches(actual[i], route) {
			err = h.RouteReplace(&route)
		}
		if err != nil {
			return fmt.Errorf("install route for %s: %w", route.Dst, err)
		}
	}
	return nil
}

// CheckNetwork compares the kernel with the intended interface, addresses and
// routes. A concurrent change during Configure must not become a new baseline.
func CheckNetwork(ctx context.Context, c Config, index int) error {
	h, err := routeHandle(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	link, err := ownedLink(h, c, index)
	if err != nil {
		return err
	}
	if attrs := link.Attrs(); attrs.MTU != wire.MaxPacket || attrs.Flags&net.FlagUp == 0 {
		return fmt.Errorf("%w: %s is down or has MTU %d", ErrChanged, c.Interface, attrs.MTU)
	}
	if err := tunReversePath(c, false); err != nil {
		return err
	}
	addresses, err := meshAddresses(h, c, index)
	if err != nil {
		return err
	}
	wanted := wantedRoutes(c, index)
	actual, retired, err := readRoutes(h, c, index, wanted)
	if err != nil {
		return err
	}
	if len(retired) != 0 {
		return fmt.Errorf("%w: obsolete route for %s", ErrChanged, retired[0].Dst)
	}
	for _, address := range tunAddresses(c) {
		found := false
		for _, a := range addresses {
			bits, size := a.Mask.Size()
			if a.IP.Equal(address.AsSlice()) && bits == size && a.Scope == unix.RT_SCOPE_UNIVERSE &&
				a.Flags&(unix.IFA_F_TENTATIVE|unix.IFA_F_DADFAILED|unix.IFA_F_DEPRECATED) == 0 {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%w: expected host address %s on %s", ErrChanged, address, c.Interface)
		}
	}
	for i, route := range wanted {
		if !routeMatches(actual[i], route) {
			if route.Protocol == routingProtocol {
				if prefix, err := netip.ParsePrefix(route.Dst.String()); err == nil {
					return &RouteUnavailable{Prefix: prefix}
				}
			}
			return fmt.Errorf("%w: expected route for %s via %s with source %s", ErrChanged, route.Dst, c.Interface, route.Src)
		}
	}
	plans, err := planRouting(ctx, c)
	if err != nil {
		return err
	}
	vpn, err := inspectVPNRoutes(h, c, index, plans)
	if err != nil {
		return err
	}
	if err := vpn.check(c, index); err != nil {
		return err
	}
	for _, plan := range plans {
		for i := range plan.rules {
			if plan.rules[i].found != plan.rules[i].wanted {
				return fmt.Errorf("%w: unexpected routing state for family %d at priority %d", ErrChanged, plan.family, plan.base+plan.rules[i].offset)
			}
		}
	}
	return checkIPv4Transport(ctx, h, c)
}
