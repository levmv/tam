package netpolicy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/linuxio"
)

// CheckIPv4Transport checks paths whose peer would be routed through TUN
// without the socket mark. The incoming packet has no such mark.
func CheckIPv4Transport(ctx context.Context, c Config) error {
	if len(c.IPv4Routes) == 0 || len(c.TransportIPv4) == 0 {
		return nil
	}
	h, err := routeHandle(ctx)
	if err != nil {
		return err
	}
	defer h.Close()
	return checkIPv4Transport(ctx, h, c)
}

func checkIPv4Transport(ctx context.Context, h *rtnl.Handle, c Config) error {
	for _, peer := range c.TransportIPv4 {
		var overlapping netip.Prefix
		for _, prefix := range c.IPv4Routes {
			if prefix.Contains(peer) {
				overlapping = prefix
				break
			}
		}
		if !overlapping.IsValid() {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		routes, err := h.RouteGetWithOptions(net.IP(peer.AsSlice()), &rtnl.RouteGetOptions{Mark: linuxio.TransportMark})
		if errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) {
			continue
		}
		if err != nil {
			return err
		}
		for _, route := range routes {
			if route.Type != unix.RTN_UNICAST || route.LinkIndex == 0 {
				continue
			}
			link, err := h.LinkByIndex(route.LinkIndex)
			if err != nil {
				return err
			}
			device := link.Attrs().Name
			if device == c.Interface {
				continue
			}
			all, err := rpFilter("all")
			if err != nil {
				return err
			}
			local, err := rpFilter(device)
			if err != nil {
				return err
			}
			if max(all, local) == 1 {
				return kernelConflict("Explicit route %s overlaps a transport address on %s, where IPv4 reverse path filtering is strict", overlapping, device)
			}
		}
	}
	return nil
}

func rpFilterPath(device string) string { return "/proc/sys/net/ipv4/conf/" + device + "/rp_filter" }

func rpFilter(device string) (int, error) {
	raw, err := os.ReadFile(rpFilterPath(device))
	if err != nil {
		return 0, err
	}
	value, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || value < 0 || value > 2 {
		return 0, ErrPolicy
	}
	return value, nil
}
