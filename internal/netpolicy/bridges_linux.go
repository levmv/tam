package netpolicy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Bridge selects a connected subnet whose containers use this node's mesh identity.
type Bridge struct {
	Interface string
	Prefix    netip.Prefix
}

type BridgePath struct {
	Bridge
	Index int
}

type BridgeSnapshot struct {
	Paths  []BridgePath
	Issues []string
}

func (c Config) bridgeSource(a netip.Addr) bool {
	return slices.ContainsFunc(c.BridgePaths, func(path BridgePath) bool { return path.Prefix.Contains(a) })
}

func ValidateBridges(tun string, bridges []Bridge) error {
	for i, bridge := range bridges {
		p := bridge.Prefix
		if !validInterface(bridge.Interface) || bridge.Interface == tun || bridge.Interface == "lo" ||
			!p.IsValid() || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() {
			return fmt.Errorf("invalid bridge selection %s=%s", bridge.Interface, p)
		}
		for _, other := range bridges[:i] {
			if p.Overlaps(other.Prefix) {
				return fmt.Errorf("bridge subnets %s and %s overlap", p, other.Prefix)
			}
		}
	}
	return nil
}

// ResolveBridges takes a fresh snapshot. Missing container networks are normal
// at startup; each unavailable subnet is reported while the mesh stays usable.
func ResolveBridges(ctx context.Context, c Config) (BridgeSnapshot, error) {
	var snapshot BridgeSnapshot
	if len(c.Bridges) == 0 || !c.Service.IPv4.IsValid() {
		return snapshot, nil
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return snapshot, err
	}
	defer h.Close()
	for _, bridge := range c.Bridges {
		issue := func(reason string) {
			snapshot.Issues = append(snapshot.Issues, fmt.Sprintf("%s (%s): %s", bridge.Interface, bridge.Prefix, reason))
		}
		p := bridge.Prefix
		if p.Overlaps(c.Service.IPv4) || p.Overlaps(c.Service.IPv6) || p.Overlaps(c.ChangingIPv4Route) ||
			slices.ContainsFunc(c.ProtectedPrefixes, p.Overlaps) || slices.ContainsFunc(c.IPv4Routes, p.Overlaps) {
			issue("subnet overlaps a protected destination")
			continue
		}
		link, err := h.LinkByName(bridge.Interface)
		if _, missing := errors.AsType[rtnl.LinkNotFoundError](err); missing {
			issue("bridge is missing")
			continue
		}
		if err != nil {
			return snapshot, err
		}
		if link.Type() != "bridge" || link.Attrs().Flags&net.FlagUp == 0 {
			issue("expected an active Linux bridge")
			continue
		}
		routes, err := exactRoutes(h, p)
		if err != nil {
			return snapshot, err
		}
		if len(routes) != 1 || routes[0].Type != unix.RTN_UNICAST || routes[0].LinkIndex != link.Attrs().Index ||
			len(routes[0].Gw) != 0 || len(routes[0].MultiPath) != 0 {
			issue("expected a directly connected route on the bridge")
			continue
		}
		forwarding := "/proc/sys/net/ipv4/ip_forward"
		if p.Addr().Is6() {
			forwarding = "/proc/sys/net/ipv6/conf/all/forwarding"
		}
		value, err := os.ReadFile(forwarding)
		if err != nil {
			return snapshot, err
		}
		if strings.TrimSpace(string(value)) != "1" {
			issue("IP forwarding is disabled")
			continue
		}
		snapshot.Paths = append(snapshot.Paths, BridgePath{Bridge: bridge, Index: link.Attrs().Index})
	}
	return snapshot, nil
}
