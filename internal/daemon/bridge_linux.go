package daemon

import (
	"context"
	"fmt"
	"slices"

	"tam/internal/ctl"
	"tam/internal/netpolicy"
)

func bridgeHasVPNRoute(bridge netpolicy.BridgePath, lan []netpolicy.LANPath) bool {
	return slices.ContainsFunc(lan, func(path netpolicy.LANPath) bool {
		return path.Index == bridge.Index && path.Prefix == bridge.Prefix
	})
}

func requireVPNBridgeRoutes(bridges *netpolicy.BridgeSnapshot, lan []netpolicy.LANPath) {
	bridges.Paths = slices.DeleteFunc(bridges.Paths, func(bridge netpolicy.BridgePath) bool {
		if bridgeHasVPNRoute(bridge, lan) {
			return false
		}
		bridges.Issues = append(bridges.Issues, fmt.Sprintf("%s (%s): no VPN return route", bridge.Interface, bridge.Prefix))
		return true
	})
}

func (d *Daemon) NetworkIssues(ctx context.Context) []ctl.Issue {
	var issues []ctl.Issue
	if vpn := d.vpnNetwork.Load(); vpn != nil {
		for _, issue := range vpn.Issues {
			issues = append(issues, ctl.Issue{Component: "vpn", Code: "vpn_access_unavailable", Message: issue})
		}
	}
	snapshot := d.bridges.Load()
	if snapshot == nil {
		return issues
	}
	for _, issue := range snapshot.Issues {
		issues = append(issues, ctl.Issue{Component: "bridge", Code: "bridge_unavailable", Message: issue})
	}
	if len(snapshot.Paths) != 0 {
		count, err := netpolicy.BridgeNATDrops(ctx)
		switch {
		case err != nil:
			issues = append(issues, ctl.Issue{Component: "bridge", Code: "bridge_counters_unavailable", Message: "Bridge NAT counters are unavailable"})
		case count != 0:
			issues = append(issues, ctl.Issue{Component: "bridge", Code: "bridge_nat_conflict",
				Message: fmt.Sprintf("Dropped %d packets with an unexpected source after NAT. Check for earlier SNAT rules or stale connections.", count)})
		}
	}
	return issues
}
