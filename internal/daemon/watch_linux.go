package daemon

import (
	"context"
	"errors"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/netpolicy"
)

func (d *Daemon) fail(err error) {
	select {
	case d.fatal <- err:
	default:
	}
}

func (d *Daemon) readKernelEvents(w *netpolicy.Watcher, network bool) {
	for {
		notice, err := w.Wait()
		if errors.Is(err, os.ErrClosed) {
			return
		}
		if errors.Is(err, unix.ENOBUFS) {
			notice |= netpolicy.NotificationsLost
			if network {
				notice |= netpolicy.TransportChanged
			}
		} else if err != nil {
			d.fail(err)
			return
		}
		if notice&netpolicy.TransportChanged != 0 {
			d.loop.NotifyNetworkChange()
		}
		if notice != 0 {
			d.checkKernelSoon(notice)
		}
	}
}

func (d *Daemon) checkKernelSoon(notice netpolicy.Notice) {
	d.kernelNotices.Or(uint32(notice))
	select {
	case d.kernelEvents <- struct{}{}:
	default:
	}
}

// The readers keep draining netlink while this worker waits for a policy
// transaction. Otherwise a large update could overflow the receive buffer.
func (d *Daemon) checkKernelPolicy(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	d.checkVPNPause(ctx)
	for {
		var notice netpolicy.Notice
		tick := false
		select {
		case <-ctx.Done():
			return
		case <-d.kernelEvents:
		case <-ticker.C:
			d.checkVPNPause(ctx)
			tick = true
		}
		d.policyMu.Lock()
		if tick && d.config.Network.VPN {
			notice = netpolicy.TransportChanged
		}
		notice |= netpolicy.Notice(d.kernelNotices.Swap(0))
		if notice == 0 {
			d.policyMu.Unlock()
			continue
		}
		if err := d.kernelPolicyError(ctx, notice); err != nil {
			// Stop TUN writes now, including packets the engine already queued.
			d.tunBlocked.Store(true)
			d.tunGeneration.Add(1)
			_ = d.tun.SetWriteDeadline(time.Now())
			if d.proxy != nil {
				d.proxy.suspend()
			}
			if d.mobile != nil {
				d.mobile.suspend()
			}
			d.loop.InvalidatePolicy(err)
		}
		d.policyMu.Unlock()
	}
}

func (d *Daemon) kernelPolicyError(ctx context.Context, notice netpolicy.Notice) error {
	const transportChecks = netpolicy.TransportChanged | netpolicy.InactiveLinkChanged
	checkRoutes := d.meshConfigured && !d.ipv4Routes.Changing.IsValid() && d.vpn.Previous == nil
	if !checkRoutes {
		notice &^= netpolicy.MeshChanged
	}
	if !checkRoutes || !d.config.Network.VPN && len(d.config.Network.TransportIPv4) == 0 && len(d.config.Network.Bridges) == 0 {
		notice &^= transportChecks
	}
	if notice == 0 || d.filterFingerprint == ([32]byte{}) {
		return nil
	}
	if notice&(netpolicy.NotificationsLost|netpolicy.ExitBudgetChanged) != 0 {
		d.exitBudgetDirty = d.config.Network.IPv4Exit || d.config.Network.IPv6Exit || d.config.Network.ProxyExit
		return netpolicy.ErrChanged
	}
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if notice&netpolicy.FiltersChanged != 0 {
		actual, err := netpolicy.Fingerprint(query, 0)
		if err != nil {
			return err
		}
		if actual != d.filterFingerprint {
			return netpolicy.ErrChanged
		}
	}
	if notice&netpolicy.MeshChanged != 0 {
		if err := netpolicy.CheckNetwork(query, d.config.Network, d.tunIndex); err != nil {
			return err
		}
	}
	if notice&transportChecks != 0 {
		if d.config.Network.VPN {
			access, err := resolveVPNAccess(query, d.config.Network)
			if err != nil {
				return err
			}
			if !slices.Equal(access.LAN, d.config.Network.VPNLAN) || !slices.Equal(access.DHCPv4, d.config.Network.VPNDHCP) {
				return netpolicy.ErrChanged
			}
			d.vpnNetwork.Store(&access)
		}
		if len(d.config.Network.Bridges) != 0 {
			bridges, err := netpolicy.ResolveBridges(query, d.config.Network)
			if err != nil {
				return err
			}
			if d.config.Network.VPN {
				requireVPNBridgeRoutes(&bridges, d.config.Network.VPNLAN)
			}
			if !slices.Equal(bridges.Paths, d.config.Network.BridgePaths) {
				return netpolicy.ErrChanged
			}
			d.bridges.Store(&bridges)
		}
		return netpolicy.CheckIPv4Transport(query, d.config.Network)
	}
	return nil
}
