package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/wire"
)

func (d *Daemon) readUDP(u udpSocket) {
	var packets [linuxio.ReceiveBatchSize]node.Packet
	for {
		n, err := u.Receive(packets[:])
		arrival := d.now()
		for i := range n {
			d.loop.PushPacket(node.Event{Kind: node.ReceiveUDP, Packet: packets[i], At: arrival})
			packets[i] = node.Packet{}
		}
		if err != nil {
			if errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.ENOBUFS) {
				continue
			}
			if !errors.Is(err, os.ErrClosed) {
				d.fail(err)
			}
			return
		}
	}
}
func (d *Daemon) writeUDP(u *udpWorker) {
	var batch [linuxio.BatchSize]node.UDPSend
	for a := range u.queue {
		batch[0] = a
		n := 1
	gather:
		for n < len(batch) {
			select {
			case a, ok := <-u.queue:
				if !ok {
					break gather
				}
				batch[n] = a
				n++
			default:
				break gather
			}
		}
		_ = u.socket.SendBatch(batch[:n])
		clear(batch[:n])
	}
}
func (d *Daemon) readTUN() {
	defer d.cancelTUNReadFence(os.ErrClosed)
	ctx := d.stopContext
	if ctx == nil {
		ctx = context.Background()
	}
	if d.tunOffload {
		d.readTUNOffload(ctx)
		return
	}
	var discard [wire.MaxPacket + 1]byte
	for {
		b, ok := d.pool.Acquire()
		if !ok {
			if _, err := d.tun.Read(discard[:]); err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					if !d.finishTUNReadFence(ctx) {
						return
					}
					continue
				}
				if !errors.Is(err, os.ErrClosed) {
					d.fail(err)
				}
				return
			}
			d.tunDrops.Add(1)
			continue
		}
		// Leave space for the DATA headers so the engine can seal in place.
		b = b.Window(wire.ProtectedPayloadOffset, len(discard))
		n, err := d.tun.Read(b.Bytes())
		if err != nil {
			b.Release()
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if !d.finishTUNReadFence(ctx) {
					return
				}
				continue
			}
			if errors.Is(err, os.ErrClosed) {
				return
			}
			d.fail(err)
			return
		}
		if n > wire.MaxPacket {
			b.Release()
			d.tunDrops.Add(1)
			continue
		}
		if !d.loop.PushTun(ctx, node.Event{Kind: node.ReceiveTun, Packet: node.Packet{Buffer: b.Window(b.Offset(), n)}}) {
			return
		}
	}
}

func (d *Daemon) readTUNOffload(ctx context.Context) {
	scratch := make([]byte, linuxio.TUNOffloadBufferSize)
	for {
		n, err := d.tun.Read(scratch)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if !d.finishTUNReadFence(ctx) {
					return
				}
				continue
			}
			if errors.Is(err, os.ErrClosed) {
				return
			}
			d.fail(err)
			return
		}
		if n >= len(scratch) {
			d.tunDrops.Add(1)
			continue
		}
		_, dropped, stopped := linuxio.SplitTUNOffload(scratch[:n], wire.MaxPacket, d.pool, wire.ProtectedPayloadOffset, func(pkt buffer.Buffer) bool {
			return d.loop.PushTun(ctx, node.Event{Kind: node.ReceiveTun, Packet: node.Packet{Buffer: pkt}})
		})
		if dropped > 0 {
			d.tunDrops.Add(uint64(dropped))
		}
		if stopped {
			return
		}
	}
}

func (d *Daemon) fenceTUNReader(ctx context.Context, scope ipcheck.IPv4Scope, self4, self6 netip.Addr) error {
	fence := &tunReadFence{ctx: ctx, scope: scope, self4: self4, self6: self6, done: make(chan error, 1)}
	d.tunReadMu.Lock()
	err := d.tun.SetReadDeadline(time.Now())
	if err == nil {
		d.tunReadFence = fence
	}
	d.tunReadMu.Unlock()
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-fence.done:
		return err
	}
}

func (d *Daemon) cancelTUNReadFence(err error) {
	d.tunReadMu.Lock()
	fence := d.tunReadFence
	d.tunReadFence = nil
	d.tunReadMu.Unlock()
	if fence != nil {
		fence.done <- err
	}
}

// Called after a deadline interrupts Read. A read that already returned a
// packet publishes it before the next read observes the expired deadline.
// Because PushTun applies backpressure, unread packets admitted before the
// transition filter may still sit in the kernel TUN queue when the deadline
// fires. Drain that queue non-blockingly before acknowledging the fence,
// dropping packets in scope immediately and forwarding unaffected packets.
func (d *Daemon) finishTUNReadFence(stopCtx context.Context) bool {
	d.tunReadMu.Lock()
	fence := d.tunReadFence
	d.tunReadFence = nil
	err := d.tun.SetReadDeadline(time.Time{})
	d.tunReadMu.Unlock()
	if fence == nil {
		return true
	}
	if err != nil {
		fence.done <- err
		return true
	}
	keepRunning, drainErr := d.drainTUNBeforeFence(stopCtx, fence, d.tunTxQueueLen())
	fence.done <- drainErr
	return keepRunning
}

// drainTUNBeforeFence drains unread packets from the kernel TUN queue before
// acknowledging a route/VPN barrier. First it runs netpolicy.SyncTUNQdisc to
// flush any delaying/pacing qdisc (such as kernel-default fq or netem) and
// synchronize in-flight transmit paths (through synchronize_net and
// qdisc_wait_all_running) into the TUN driver's tx_ring. Then it drains
// tx_ring, which is a strict FIFO ptr_ring of depth txqueuelen (txQueueLen > 0
// when confirmed via SIOCGIFTXQLEN). The pass succeeds immediately on EAGAIN,
// or—under continuous unrelated traffic on a confirmed FIFO—after draining
// txQueueLen+1 consecutive unaffected packets (proving a full FIFO turnover
// after the last packet in scope, even if the buffer pool is temporarily
// exhausted). When txQueueLen is unknown (<= 0) or scope packets keep
// appearing, it fails closed with ErrBusy so the transition filter stays armed.
func (d *Daemon) drainTUNBeforeFence(stopCtx context.Context, fence *tunReadFence, txQueueLen int) (bool, error) {
	sc, ok := d.tun.(syscall.Conn)
	if !ok {
		return true, nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return true, err
	}
	drainCtx, cancel := context.WithCancel(stopCtx)
	defer cancel()
	if fence.ctx != nil {
		stop := context.AfterFunc(fence.ctx, cancel)
		defer stop()
	}
	if err := netpolicy.SyncTUNQdisc(drainCtx, d.tunIndex); err != nil {
		if stopCtx.Err() != nil {
			return false, err
		}
		return true, err
	}
	limit := max(txQueueLen*4, 4096)
	clean := 0
	var discard [wire.MaxPacket + 1]byte
	var offloadScratch []byte
	if d.tunOffload {
		offloadScratch = make([]byte, linuxio.TUNOffloadBufferSize)
	}
	for range limit {
		if err := drainCtx.Err(); err != nil {
			if stopCtx.Err() != nil {
				return false, err
			}
			return true, err
		}
		var b buffer.Buffer
		var acquired bool
		var dst []byte
		if d.tunOffload {
			dst = offloadScratch
		} else {
			b, acquired = d.pool.Acquire()
			dst = discard[:]
			if acquired {
				b = b.Window(wire.ProtectedPayloadOffset, len(discard))
				dst = b.Bytes()
			}
		}
		var n int
		var readErr error
		ctrlErr := raw.Control(func(fd uintptr) {
			for {
				n, readErr = unix.Read(int(fd), dst)
				if readErr == unix.EINTR {
					continue
				}
				return
			}
		})
		if ctrlErr != nil {
			b.Release()
			if errors.Is(ctrlErr, os.ErrClosed) {
				return false, os.ErrClosed
			}
			return true, ctrlErr
		}
		if readErr == unix.EAGAIN || readErr == unix.EWOULDBLOCK {
			b.Release()
			return true, nil
		}
		if readErr != nil {
			b.Release()
			return true, readErr
		}
		if n == 0 {
			b.Release()
			return true, nil
		}
		if d.tunOffload {
			if n <= linuxio.VirtioNetHdrSize || n >= len(offloadScratch) {
				d.tunDrops.Add(1)
				continue
			}
			// Inspect the IP header before splitting: LocalRequest reads only
			// the IP header (identical across all segments of a TCP GSO packet),
			// so stale bursts drop immediately and FIFO turnover stays accurate
			// even when the buffer pool is temporarily empty.
			if fence.scope.Active() && fence.scope.LocalRequest(offloadScratch[linuxio.VirtioNetHdrSize:n], fence.self4, fence.self6) {
				d.tunDrops.Add(1)
				clean = 0
				continue
			}
			stopKeep := true
			var stopErr error
			_, dropped, _ := linuxio.SplitTUNOffload(offloadScratch[:n], wire.MaxPacket, d.pool, wire.ProtectedPayloadOffset, func(pkt buffer.Buffer) bool {
				if !d.loop.PushTun(drainCtx, node.Event{Kind: node.ReceiveTun, Packet: node.Packet{Buffer: pkt}}) {
					if fence.ctx != nil && fence.ctx.Err() != nil && stopCtx.Err() == nil {
						stopKeep, stopErr = true, fence.ctx.Err()
					} else {
						stopKeep, stopErr = false, node.ErrClosed
					}
					return false
				}
				return true
			})
			if stopErr != nil {
				return stopKeep, stopErr
			}
			if dropped > 0 {
				d.tunDrops.Add(uint64(dropped))
			}
			clean++
			if txQueueLen > 0 && clean > txQueueLen {
				return true, nil
			}
			continue
		}
		if !acquired {
			d.tunDrops.Add(1)
			if n <= wire.MaxPacket {
				if fence.scope.Active() && fence.scope.LocalRequest(discard[:n], fence.self4, fence.self6) {
					clean = 0
				} else {
					clean++
					if txQueueLen > 0 && clean > txQueueLen {
						return true, nil
					}
				}
			}
			continue
		}
		if n > wire.MaxPacket {
			b.Release()
			d.tunDrops.Add(1)
			continue
		}
		pkt := b.Window(b.Offset(), n)
		if fence.scope.Active() && fence.scope.LocalRequest(pkt.Bytes(), fence.self4, fence.self6) {
			pkt.Release()
			d.tunDrops.Add(1)
			clean = 0
			continue
		}
		// Forward unaffected packets through backpressured PushTun so they are
		// not dropped if l.tun is full, while still cancelling promptly if the
		// fence context or daemon stops.
		if !d.loop.PushTun(drainCtx, node.Event{Kind: node.ReceiveTun, Packet: node.Packet{Buffer: pkt}}) {
			if fence.ctx != nil && fence.ctx.Err() != nil && stopCtx.Err() == nil {
				return true, fence.ctx.Err()
			}
			return false, node.ErrClosed
		}
		clean++
		if txQueueLen > 0 && clean > txQueueLen {
			return true, nil
		}
	}
	return true, node.ErrBusy
}

func (d *Daemon) tunTxQueueLen() int {
	name := d.config.Network.Interface
	if name == "" {
		return 0
	}
	req, err := unix.NewIfreq(name)
	if err != nil {
		return 0
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	defer unix.Close(fd)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFTXQLEN, req); err != nil {
		return 0
	}
	return int(req.Uint32())
}
func (d *Daemon) handleTUNPolicy(ctx context.Context, a *node.Action) {
	if a.RouteChange != nil || a.VPNChange != nil {
		// All earlier writes have finished. Unaffected deliveries can
		// continue while the route worker applies or retries the edit.
		d.routeJobs <- *a
		return
	}
	err := d.applyPolicy(ctx, *a)
	d.complete(node.Event{Kind: node.PolicyDone, Op: a.Op, Revision: a.Revision, Err: err})
}

func (d *Daemon) writeTUN(ctx context.Context) {
	if d.tunOffload {
		d.writeTUNOffload(ctx)
		return
	}
	var deadlineGeneration uint64
	for job := range d.tunJobs {
		if a := job.policy; a != nil {
			d.handleTUNPolicy(ctx, a)
			continue
		}
		// Policy changes set an expired deadline. Clear it for the first write
		// in a new generation, then check that the packet is still current.
		if job.generation != deadlineGeneration {
			_ = d.tun.SetWriteDeadline(time.Time{})
			deadlineGeneration = job.generation
		}
		if !d.tunBlocked.Load() && job.generation == d.tunGeneration.Load() {
			data := job.packet.Bytes()
			n, err := d.tun.Write(data)
			if err != nil || n != len(data) {
				d.tunDrops.Add(1)
			}
		} else {
			d.tunDrops.Add(1)
		}
		job.packet.Release()
	}
}

func (d *Daemon) writeTUNOffload(ctx context.Context) {
	gro := new(linuxio.TUNGRO)
	var batch [linuxio.TUNWriteBatchSize]tunJob
	var pkts [linuxio.TUNWriteBatchSize][]byte
	var pending tunJob
	hasPending := false
	var deadlineGeneration uint64
	for {
		var job tunJob
		if hasPending {
			job, hasPending = pending, false
			pending = tunJob{}
		} else {
			var ok bool
			job, ok = <-d.tunJobs
			if !ok {
				return
			}
		}
		if a := job.policy; a != nil {
			d.handleTUNPolicy(ctx, a)
			continue
		}
		batch[0] = job
		n := 1
	gather:
		for n < len(batch) {
			select {
			case next, ok := <-d.tunJobs:
				if !ok {
					break gather
				}
				if next.policy != nil || next.generation != job.generation {
					pending, hasPending = next, true
					break gather
				}
				batch[n] = next
				n++
			default:
				break gather
			}
		}
		if job.generation != deadlineGeneration {
			_ = d.tun.SetWriteDeadline(time.Time{})
			deadlineGeneration = job.generation
		}
		if d.tunBlocked.Load() || job.generation != d.tunGeneration.Load() {
			for i := range n {
				batch[i].packet.Release()
			}
			clear(batch[:n])
			d.tunDrops.Add(uint64(n))
			continue
		}
		for i := range n {
			pkts[i] = batch[i].packet.Bytes()
		}
		batchGen := job.generation
		gro.ProcessBatch(pkts[:n], func(frame []byte, count int) {
			if len(frame) == 0 || d.tunBlocked.Load() || batchGen != d.tunGeneration.Load() {
				d.tunDrops.Add(uint64(count))
				return
			}
			written, err := d.tun.Write(frame)
			if err != nil || written != len(frame) {
				d.tunDrops.Add(uint64(count))
			}
		})
		for i := range n {
			batch[i].packet.Release()
		}
		clear(batch[:n])
		clear(pkts[:n])
	}
}

func (d *Daemon) applyKernelPolicy(ctx context.Context, a node.Action) error {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	change := a.Target.(rostersync.PolicyChange)
	if d.config.Join && !d.config.Network.Service.IPv4.IsValid() && change.After != nil {
		d.config.Network.Service = change.After.Service
		d.routeWatcher.SetNetwork(d.config.Network)
	}
	routes := d.ipv4Routes
	if edit := a.RouteChange; edit != nil {
		routes = ipv4RouteState{Routes: edit.After, Previous: edit.Before, Changing: edit.Prefix}
	}
	vpn := d.vpn
	newVPNEdit := a.VPNChange != nil && vpn.Previous == nil
	if newVPNEdit {
		before := vpn.VPNSettings
		vpn.VPNSettings, vpn.Previous = *a.VPNChange, &before
		if before.On && !vpn.On {
			vpn.ResumeUntil = time.Now().Round(0).Add(vpnResumeWindow)
		}
		if !before.On && !vpn.On {
			if !vpn.ResumeUntil.IsZero() {
				if err := d.discardPausedVPN(ctx); err != nil {
					return fmt.Errorf("remove TCP connections through the previous exit: %w", err)
				}
				vpn.ResumeUntil = time.Time{}
			}
			if err := d.finishVPN(vpn); err != nil {
				return fmt.Errorf("save default exit: %w", err)
			}
			return nil
		}
	}
	config := d.config.Network
	config.VPN = vpn.On
	if d.proxy != nil && a.RouteChange == nil && a.VPNChange == nil {
		d.proxy.prepare(change.After)
	}
	config.ProxyExit = config.SOCKS && change.After != nil && change.After.View.Self.Functions.Exit
	config.ProxyLAN = config.SOCKS && change.After != nil && change.After.View.Self.Functions.Lan
	if change.After != nil && needsLocalUpstream(config) {
		config.ProxyDNS = proxyDNSOutsideMesh(d.proxyDNS.choice.addresses, config.Service.IPv4)
	} else {
		config.ProxyDNS = nil
	}
	config.TransportIPv4 = coveredTransportIPv4(change.After, a.TransportIPv4, routes.Routes)
	config.IPv4Exit = false
	config.IPv6Exit = false
	if change.After != nil && change.After.View.Self.Functions.Exit {
		var hasExitClient bool
		for _, grant := range change.After.View.Inbound {
			if grant.Rights.Exit {
				hasExitClient = true
				break
			}
		}
		config.IPv4Exit = d.ipv4ExitEnabled && hasExitClient
		config.IPv6Exit = d.ipv6ExitEnabled && change.After.View.Self.Functions.ExitIPv6 && hasExitClient
	}
	config.VPNIPv6 = config.VPN && vpnExitSupportsIPv6(change.After, vpn.Exit)
	profile, exitBandwidth := d.configuredExitBudget(config, change.After)
	config.ExitBudget = profile
	final, network := routes.network(config)
	bridges, err := netpolicy.ResolveBridges(ctx, final)
	if err != nil {
		return fmt.Errorf("read container bridges: %w", err)
	}
	var access netpolicy.VPNSnapshot
	if config.VPN && change.After != nil {
		access, err = resolveVPNAccess(ctx, final)
		if err != nil {
			return fmt.Errorf("read VPN access network: %w", err)
		}
	}
	final.VPNLAN, network.VPNLAN = access.LAN, access.LAN
	final.VPNDHCP, network.VPNDHCP = access.DHCPv4, access.DHCPv4
	if config.VPN {
		requireVPNBridgeRoutes(&bridges, final.VPNLAN)
	}
	final.BridgePaths, network.BridgePaths = bridges.Paths, bridges.Paths
	if network.ChangingIPv4Route.IsValid() {
		// Retiring a protected destination only releases its bridge after
		// the transition is committed and the outgoing queue is drained.
		network.BridgePaths = slices.DeleteFunc(slices.Clone(bridges.Paths), func(bridge netpolicy.BridgePath) bool {
			return bridge.Prefix.Overlaps(network.ChangingIPv4Route)
		})
		if config.VPN && change.After != nil {
			stagedAccess, err := resolveVPNAccess(ctx, network)
			if err != nil {
				return fmt.Errorf("read VPN access network during route edit: %w", err)
			}
			network.VPNLAN = stagedAccess.LAN
			network.VPNDHCP = stagedAccess.DHCPv4
			network.BridgePaths = slices.DeleteFunc(network.BridgePaths, func(bridge netpolicy.BridgePath) bool {
				return !bridgeHasVPNRoute(bridge, network.VPNLAN)
			})
		}
	}
	if a.RouteChange != nil {
		if !d.ipv4Routes.Changing.IsValid() {
			if err := netpolicy.CheckRouteEdit(ctx, network, d.tunIndex); err != nil {
				return errors.Join(node.ErrRoutePreflight, err)
			}
		}
		d.ipv4Routes = routes
		if err := d.saveIPv4Routes(routes); err != nil {
			return fmt.Errorf("save explicit route intent: %w", err)
		}
	}
	if newVPNEdit {
		if err := netpolicy.CheckRouteEdit(ctx, network, d.tunIndex); err != nil {
			return errors.Join(node.ErrRoutePreflight, err)
		}
		if !vpn.ResumeUntil.IsZero() && vpn.Previous != nil && vpn.Previous.Exit != vpn.Exit {
			// Switching exits while enabling VPN cannot resume paused TCP
			// flows from the previous exit, and loadVPNState forbids storing a
			// pause across different exits.
			if err := d.discardPausedVPN(ctx); err != nil {
				return fmt.Errorf("remove TCP connections through the previous exit: %w", err)
			}
			vpn.ResumeUntil = time.Time{}
		}
		if err := d.saveVPN(vpn); err != nil {
			return fmt.Errorf("save VPN intent: %w", err)
		}
		d.vpn = vpn
	}
	if !slices.Equal(d.proxyDNS.installed.config.ProxyDNS, final.ProxyDNS) {
		d.proxyDNS.publish(ctx, nil)
	}
	pausePolicyTest(a.Revision.Version, "tun-drained")
	applyFilters := netpolicy.Apply
	if d.exitBudgetDirty {
		applyFilters = netpolicy.RebuildExitBudget
	}
	filterConfig := network
	if vpn.Previous != nil {
		filterConfig.VPN, filterConfig.HoldVPN = true, true
	}
	generation, err := applyFilters(ctx, filterConfig, change.After)
	if err != nil {
		return fmt.Errorf("install packet filters: %w", err)
	}
	d.exitBudgetDirty = false
	if a.RouteChange != nil || vpn.Previous != nil {
		// A retry can leave this intermediate filter in place. The watcher
		// should still detect external changes without treating it as a loss.
		filters, err := netpolicy.Fingerprint(ctx, generation)
		if err != nil {
			return fmt.Errorf("verify transition filters: %w", err)
		}
		d.filterFingerprint = filters
	}
	pausePolicyTest(a.Revision.Version, "filters-applied")
	// A container keeps its source address when its traffic moves to the
	// VPN. Clear old uplink NAT bindings before admitting that traffic.
	vpnPathsChanged := final.VPN && (!d.config.Network.VPN || d.config.Network.VPNIPv6 != final.VPNIPv6 || !slices.Equal(config.VPNLAN, final.VPNLAN))
	checkBridgeNAT := !slices.Equal(config.BridgePaths, final.BridgePaths) || routes.Changing.IsValid() || vpnPathsChanged
	oldExit, nextExit := vpn.connectionExits(time.Now())
	if err := netpolicy.Cleanup(ctx, final, change, a.ResetConnections, routes.keepConnections(change, oldExit, nextExit), checkBridgeNAT); err != nil {
		return fmt.Errorf("remove revoked connections: %w", err)
	}
	pausePolicyTest(a.Revision.Version, "conntrack-cleaned")
	// The batch can overflow the notification socket. This verification
	// covers losses observed so far. Later losses still trigger recovery.
	d.kernelNotices.And(^uint32(netpolicy.NotificationsLost))
	if change.After != nil {
		if err := netpolicy.CheckNetwork(ctx, network, d.tunIndex); err != nil {
			if err := netpolicy.Configure(ctx, network, d.tunIndex); err != nil {
				return fmt.Errorf("configure mesh interface: %w", err)
			}
			if err := netpolicy.CheckNetwork(ctx, network, d.tunIndex); err != nil {
				return fmt.Errorf("verify mesh interface: %w", err)
			}
		}
	}
	if vpn.Previous != nil {
		if a.VPNChange != nil {
			scope := vpn.Previous.Scope(vpn.VPNSettings, final.Service.IPv4, final.Service.IPv6, routes.Routes)
			self4, _ := final.Service.Address(final.SelfID, false, false)
			self6, _ := final.Service.Address(final.SelfID, true, false)
			if err := d.fenceTUNReader(ctx, scope, self4, self6); err != nil {
				return fmt.Errorf("finish reading packets for the old VPN mode: %w", err)
			}
			if err := d.loop.FenceTUN(ctx, scope, self4, self6); err != nil {
				return fmt.Errorf("discard queued packets for the old VPN mode: %w", err)
			}
		}
		if d.dns != nil {
			d.dns.setVPN(vpn.VPNSettings)
			if !vpn.On && a.VPNChange != nil {
				// Restore the ordinary resolver before lifting the guard
				// when available. An explicit off must still work if
				// resolved has stopped; the control reply reports that.
				_ = d.dns.resolved.waitVPN(ctx)
			}
		}
		generation, err = netpolicy.Apply(ctx, final, change.After)
		if err != nil {
			return fmt.Errorf("enable VPN settings: %w", err)
		}
	}
	if routes.Changing.IsValid() && change.After != nil {
		if _, err := netpolicy.Fingerprint(ctx, generation); err != nil {
			return fmt.Errorf("verify transition filters: %w", err)
		}
		if a.RouteChange != nil {
			self4, _ := network.Service.Address(network.SelfID, false, false)
			self6, _ := network.Service.Address(network.SelfID, true, false)
			if scope := network.HeldIPv4; scope.Active() {
				if err := d.fenceTUNReader(ctx, scope, self4, self6); err != nil {
					return fmt.Errorf("finish reading packets for the old route: %w", err)
				}
				if err := d.loop.FenceTUN(ctx, scope, self4, self6); err != nil {
					return fmt.Errorf("discard queued packets for the old route: %w", err)
				}
			}
			if err := routeStageTest(ctx); err != nil {
				return err
			}
		}
		pausePolicyTest(a.Revision.Version, "route-before-commit")
		// Commit while both old and new paths are still blocked. If the
		// process dies before unblocking, startup installs the final filter.
		routes = ipv4RouteState{Routes: routes.Routes}
		if err := d.saveIPv4Routes(routes); err != nil {
			return fmt.Errorf("commit explicit route: %w", err)
		}
		if !slices.Equal(network.VPNLAN, final.VPNLAN) || !slices.Equal(network.VPNDHCP, final.VPNDHCP) {
			if err := netpolicy.Configure(ctx, final, d.tunIndex); err != nil {
				return fmt.Errorf("restore VPN LAN routes after route edit: %w", err)
			}
		}
		generation, err = netpolicy.Apply(ctx, final, change.After)
		if err != nil {
			return fmt.Errorf("enable explicit routes: %w", err)
		}
	}
	if config.VPN && change.After != nil {
		current, err := resolveVPNAccess(ctx, final)
		if err != nil {
			return fmt.Errorf("verify VPN access network: %w", err)
		}
		if !slices.Equal(current.LAN, final.VPNLAN) || !slices.Equal(current.DHCPv4, final.VPNDHCP) {
			return fmt.Errorf("%w: LAN routes or IPv4 DHCP leases changed while applying VPN policy", netpolicy.ErrChanged)
		}
	}
	filters, err := netpolicy.Fingerprint(ctx, generation)
	if err != nil {
		return fmt.Errorf("verify packet filters: %w", err)
	}
	if change.After != nil && vpn.Previous != nil {
		if err := d.finishVPN(vpn); err != nil {
			return fmt.Errorf("commit VPN settings: %w", err)
		}
	}
	d.filterFingerprint = filters
	d.exitBandwidth.Store(exitBandwidth)
	d.ipv4Routes = routes
	d.config.Network.VPN = final.VPN
	d.config.Network.VPNIPv6 = final.VPNIPv6
	d.config.Network.IPv4Routes = final.IPv4Routes
	d.config.Network.VPNLAN = final.VPNLAN
	d.config.Network.VPNDHCP = final.VPNDHCP
	if config.VPN {
		d.vpnNetwork.Store(&access)
	} else {
		d.vpnNetwork.Store(nil)
	}
	d.config.Network.TransportIPv4 = final.TransportIPv4
	d.config.Network.IPv4Exit = final.IPv4Exit
	d.config.Network.IPv6Exit = final.IPv6Exit
	d.config.Network.BridgePaths = final.BridgePaths
	if len(final.Bridges) != 0 {
		d.bridges.Store(&bridges)
	}
	d.meshConfigured = change.After != nil
	if d.proxy != nil || d.dns != nil {
		wasEnabled := d.proxyDNS.installed.enabled()
		d.proxyDNS.installed = proxyDNSPolicy{config: final, policy: change.After, fingerprint: filters}
		d.proxyDNS.publish(ctx, final.ProxyDNS)
		if d.proxyDNS.installed.enabled() {
			d.proxyDNS.report(d.proxyDNS.choice.warning)
			if !wasEnabled {
				d.proxyDNS.wake()
			}
		} else {
			d.proxyDNS.report("")
		}
	}
	if a.RouteChange == nil && a.VPNChange == nil {
		d.config.Network.ProxyExit = final.ProxyExit
		d.config.Network.ProxyLAN = final.ProxyLAN
		if d.proxy != nil {
			d.proxy.publish(change.After)
		}
		d.tunBlocked.Store(false)
	}
	if change.After != nil {
		d.tunOnce.Do(func() { close(d.tunReady) })
	}
	return nil
}

func vpnExitSupportsIPv6(p *rostersync.Policy, exit roster.NodeRef) bool {
	if p == nil || exit.NodeID == 0 {
		return false
	}
	hasGrant := false
	for _, grant := range p.View.Outbound {
		if grant.Node.NodeID == exit.NodeID {
			hasGrant = grant.Rights.Exit
			break
		}
	}
	if !hasGrant {
		return false
	}
	for _, peer := range p.View.Peers {
		if peer.Identity.NodeID == exit.NodeID {
			return peer.Identity.Ref() == exit && peer.ExitIPv6
		}
	}
	return false
}
