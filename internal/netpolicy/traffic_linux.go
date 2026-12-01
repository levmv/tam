package netpolicy

import (
	"context"
	"net"
	"slices"
	"strings"

	rtnl "github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/wire"
)

// DefaultRouteTraffic reads the existing counters of the interfaces used by
// IPv4 or IPv6 defaults in the main routing table. Keep the interfaces separate:
// a default can itself use a tunnel, and summing its counters with a lower
// device could count the same traffic twice.
func DefaultRouteTraffic(ctx context.Context, meshIndex int) []wire.InterfaceTraffic {
	h, err := routeHandle(ctx)
	if err != nil {
		return nil
	}
	defer h.Close()
	indices := make(map[int]struct{})
	filter := rtnl.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST}
	err = h.RouteListFilteredIter(rtnl.FAMILY_ALL, &filter, rtnl.RT_FILTER_TABLE|rtnl.RT_FILTER_TYPE, func(route rtnl.Route) bool {
		if ctx.Err() != nil {
			return false
		}
		if route.Family != unix.AF_INET && route.Family != unix.AF_INET6 {
			return true
		}
		if route.Dst != nil {
			bits, width := route.Dst.Mask.Size()
			if bits != 0 || width == 0 {
				return true
			}
		}
		if route.LinkIndex > 0 {
			indices[route.LinkIndex] = struct{}{}
		}
		for _, hop := range route.MultiPath {
			if hop.LinkIndex > 0 {
				indices[hop.LinkIndex] = struct{}{}
			}
		}
		return true
	})
	delete(indices, meshIndex)
	if err != nil || ctx.Err() != nil || len(indices) == 0 {
		return nil
	}
	links, err := h.LinkList()
	if err != nil {
		return nil
	}
	var counters []wire.InterfaceTraffic
	for _, link := range links {
		a := link.Attrs()
		if _, wanted := indices[a.Index]; !wanted || a.Flags&net.FlagLoopback != 0 || a.Statistics == nil {
			continue
		}
		counter := wire.InterfaceTraffic{Name: a.Name, RXBytes: a.Statistics.RxBytes, TXBytes: a.Statistics.TxBytes}
		if counter.Valid() {
			counters = append(counters, counter)
		}
	}
	if len(counters) > wire.MaxTrafficInterfaces {
		return nil
	}
	slices.SortFunc(counters, func(a, b wire.InterfaceTraffic) int { return strings.Compare(a.Name, b.Name) })
	return counters
}
