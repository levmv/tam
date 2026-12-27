package daemon

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/storage"
)

func (d *Daemon) Run(ctx context.Context) error {
	if !d.started.CompareAndSwap(false, true) {
		return node.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopCallback := context.AfterFunc(d.stopContext, cancel)
	defer stopCallback()
	defer close(d.done)
	var workers sync.WaitGroup
	d.streams = newStreamRuntime(d, ctx)
	if d.config.Network.DNS {
		d.dns = newDNSRuntime(ctx, d.config.Network.Interface, d.tunIndex, &d.proxyDNS, d.config.Network.SOCKS, d.config.NoSystemDNS)
		d.dns.bridges = &d.bridges
		d.dns.setVPN(d.vpn.VPNSettings)
		workers.Go(func() { d.watchResume(ctx) })
	}
	d.mobile = &mobileRuntime{ctx: ctx, dns: d.dns, kernelBlocked: &d.tunBlocked, events: make(chan struct{}, 1), retry: node.Never}
	if d.proxyDNS.changed != nil {
		workers.Go(func() { d.watchProxyDNS(ctx) })
	}
	d.setListeners(d.udp, d.udp, &workers)
	workers.Go(func() { d.readKernelEvents(d.filterWatcher, false) })
	workers.Go(func() { d.readKernelEvents(d.routeWatcher, true) })
	workers.Go(func() { d.checkKernelPolicy(ctx) })
	workers.Go(func() {
		select {
		case <-d.tunReady:
			d.readTUN()
		case <-ctx.Done():
		}
	})
	workers.Go(func() {
		for a := range d.persist {
			err := d.persistRecords(a.Records)
			d.complete(node.Event{Kind: node.StorageDone, Op: a.Op, Err: err})
		}
	})
	workers.Go(func() {
		for a := range d.rosterJobs {
			result, err := d.roster.Do(a.Roster)
			d.complete(node.Event{Kind: node.RosterDone, Op: a.Op, Roster: &result, Err: err})
		}
	})
	workers.Go(func() { d.writeTUN(ctx) })
	workers.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case op := <-d.trafficJobs:
				query, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
				snapshot := netpolicy.DefaultRouteTraffic(query, d.tunIndex)
				cancel()
				d.complete(node.Event{Kind: node.TrafficDone, Op: op, Traffic: snapshot})
			}
		}
	})
	workers.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case a := <-d.routeJobs:
				err := d.applyPolicy(ctx, a)
				d.complete(node.Event{Kind: node.PolicyDone, Op: a.Op, Revision: a.Revision, Err: err})
			}
		}
	})
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	out := make([]node.Action, 0, 256)
	var runErr error
run:
	for {
		select {
		case <-ctx.Done():
			break run
		case runErr = <-d.fatal:
			break run
		default:
		}
		out = out[:0]
		d.steps.Add(1)
		d.loop.Step(d.now, &out)
		ready := d.node.ReadyPolicy()
		if d.dns != nil {
			if ready != d.dns.policy || d.dns.retry != node.Never {
				d.dns.sync(ready, d.now())
			}
		}
		desired := d.node.Policy()
		if d.mobile.seen != desired || d.mobile.ready != (ready != nil) || d.mobile.retry != node.Never ||
			d.mobile.listener != nil && d.mobile.listener.failure.Load() != nil {
			d.mobile.sync(desired, ready != nil, d.now())
		}
		if desired != d.desiredListeners {
			d.desiredListeners = desired
			d.listenerRetry = 0
			if d.proxy != nil {
				d.proxy.refreshDirectory(desired)
			}
		}
		if (desired != d.listenerPolicy || d.listenerErr != nil) && d.now() >= d.listenerRetry {
			changed, err := d.syncListeners(desired, &workers)
			err = errors.Join(err, d.streams.sync(desired))
			if err != nil {
				d.listenerErr = err
				d.listenerRetry = node.After(d.now(), node.Second)
			} else {
				d.listenerPolicy = desired
				d.listenerErr = nil
				d.listenerRetry = node.Never
			}
			if changed {
				d.node.Handle(d.now(), node.Event{Kind: node.NetworkChanged}, &out)
			}
		}
		for i := range out {
			d.dispatch(&out[i])
		}
		clear(out)
		if err := d.node.Err(); err != nil {
			runErr = err
			break
		}
		if d.loop.HasWork() {
			continue
		}
		var wake <-chan time.Time
		deadline := min(d.node.NextDeadline(), d.listenerRetry, d.mobile.retry)
		if d.dns != nil {
			deadline = min(deadline, d.dns.retry)
		}
		if deadline != node.Never {
			timer.Reset(time.Duration(max(0, deadline-d.now())))
			wake = timer.C
		}
		select {
		case <-ctx.Done():
			break run
		case runErr = <-d.fatal:
			break run
		case <-d.loop.Wakeup():
		case <-d.mobile.events:
		case <-wake:
		}
		timer.Stop()
	}
	// The loop releases any packets workers still push during shutdown.
	cancel()
	d.stop()
	d.closeRequests()
	d.loop.Close()
	d.filterWatcher.Close()
	d.routeWatcher.Close()
	for _, u := range d.udp {
		u.stop()
	}
	d.streams.stop()
	d.mobile.stop()
	if d.proxy != nil {
		d.proxy.stop()
	}
	if d.dns != nil {
		d.dns.stop()
	}
	d.tun.Close()
	close(d.persist)
	close(d.rosterJobs)
	close(d.tunJobs)
	workers.Wait()
	d.tun = nil
	d.closeErr = errors.Join(runErr, d.closeFiles())
	return d.closeErr
}

func (d *Daemon) persistRecords(records node.Records) error {
	// A failed write can leave a temporary file or a committed state. Recover
	// before retrying even if there is no roster work to reopen the store.
	if err := d.store.Recover(); err != nil {
		return err
	}
	pauseBeforePolicySave(records)
	if err := d.store.Save(storage.State{BootEpoch: records.BootEpoch, Target: records.Target, PolicyPending: records.PolicyPending, Branches: records.Branches}); err != nil {
		return err
	}
	pauseAfterPolicySave(records)
	return nil
}

// Run reuses the action slice after dispatch. Workers receive a copy of the
// action or take ownership of the packet buffer.
func (d *Daemon) dispatch(a *node.Action) {
	switch a.Kind {
	case node.Persist:
		d.persist <- *a
	case node.RosterWork:
		d.rosterJobs <- *a
	case node.ReadInterfaceTraffic:
		d.trafficJobs <- a.Op
	case node.ApplyPolicy:
		if a.RouteChange == nil && a.VPNChange == nil {
			d.tunGeneration.Add(1)
			// Interrupt a blocked write. The writer clears the deadline before
			// checking the generation, so it cannot then write a stale packet.
			_ = d.tun.SetWriteDeadline(time.Now())
		}
		policy := *a
		d.tunJobs <- tunJob{policy: &policy}
	case node.WriteTun:
		limit := d.tunJobLimit
		if limit == 0 {
			limit = node.PacketCapacity
		}
		if len(d.tunJobs) >= limit {
			a.Packet.Buffer.Release()
			d.tunDrops.Add(1)
			return
		}
		d.tunJobs <- tunJob{packet: a.Packet.Buffer, generation: d.tunGeneration.Load()}
	case node.Send:
		if a.Packet.Stream != nil {
			if d.streams == nil || !d.streams.send(*a) {
				a.Packet.Buffer.Release()
				d.sendDrops.Add(1)
				if a.Report {
					d.complete(node.Event{Kind: node.SendDone, Op: a.Op, Err: node.ErrBusy})
				}
			}
			return
		}
		var hasFamily, matched bool
		for _, u := range d.udp {
			if a.Packet.Remote.Addr().Is4() != u.socket.Local().Addr().Is4() {
				continue
			}
			hasFamily = true
			if a.Packet.Local.IsValid() && a.Packet.Local != u.socket.Local() {
				continue
			}
			matched = true
			select {
			case u.queue <- a.UDPSend():
				return
			default:
			}
			break
		}
		a.Packet.Buffer.Release()
		var err error = unix.EAFNOSUPPORT
		switch {
		case matched:
			d.sendDrops.Add(1)
			err = node.ErrBusy
		case hasFamily:
			err = net.ErrClosed
		}
		if a.Report {
			d.complete(node.Event{Kind: node.SendDone, Op: a.Op, Err: err})
		}
	case node.ReplyControl:
		d.mu.Lock()
		ch := d.requests[a.ControlID]
		if ch != nil {
			delete(d.requests, a.ControlID)
			reply := *a
			d.addStatusIssues(&reply.Status)
			ch <- reply
		}
		d.mu.Unlock()
	}
}

func (d *Daemon) addStatusIssues(status *node.Status) {
	status.NetworkErr = d.listenerErr
	if d.mobile != nil {
		status.MobileErr = d.mobile.err
		if s := d.mobile.listener; s != nil {
			if err := s.failure.Load(); err != nil {
				status.MobileErr = *err
			}
		}
	}
	if d.proxy != nil {
		status.LocalProxyErr, status.MeshProxyErr = d.proxy.listenerErrors()
	}
	if d.dns != nil {
		status.DNSErr = d.dns.listenerError()
		status.SystemDNS = resolverStates[resolverStarting]
		if d.dns.resolved.disabled || d.dns.policy != nil {
			status.SystemDNS = d.dns.resolved.status()
		}
	}
	if warning := d.proxyDNS.warning.Load(); warning != nil {
		status.ExitDNSWarning = *warning
	}
	if ready := d.node.ReadyPolicy(); ready != nil && d.proxyDNS.active.Load() == nil && status.DNSErr == nil {
		if d.dns != nil && !d.dns.vpnEnabled() || d.proxy != nil && (ready.View.Self.Functions.Exit || ready.View.Self.Functions.Lan) {
			status.DNSErr = node.ErrExitDNSUpstream
		}
	}
}
