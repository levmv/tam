package daemon

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"golang.org/x/sys/unix"

	"tam/internal/join"
	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/roster"
)

func (d *Daemon) openListener(addr netip.AddrPort) (udpWorker, error) {
	var (
		socket udpSocket
		err    error
	)
	if d.openUDP != nil {
		socket, err = d.openUDP(addr)
	} else {
		socket, err = linuxio.OpenUDP(linuxio.UDPConfig{Listen: addr, Pool: d.pool, Now: d.now, Complete: d.complete})
	}
	if err != nil {
		return udpWorker{}, &net.OpError{Op: "listen", Net: "udp", Addr: net.UDPAddrFromAddrPort(addr), Err: err}
	}
	return udpWorker{socket: socket, queue: make(chan node.UDPSend, daemonQueueCapacity)}, nil
}

func (d *Daemon) openBootstrapListeners(bootstrap join.Bootstrap) ([2]netip.AddrPort, error) {
	var bound [2]netip.AddrPort
	var bindErr error
	dials := bootstrap.UDPDials()
	for family, addr := range bootstrap.Binds() {
		if !addr.IsValid() {
			continue
		}
		listener, err := d.openListener(addr)
		if err != nil && addr.Port() != 0 && dials[family].IsValid() {
			// An occupied advertised port still leaves the outbound path.
			fallback, fallbackErr := d.openListener(netip.AddrPortFrom(addr.Addr(), 0))
			if fallbackErr == nil {
				listener, err = fallback, nil
			} else {
				err = errors.Join(err, fallbackErr)
			}
		}
		if err != nil {
			bindErr = errors.Join(bindErr, err)
			continue
		}
		d.udp = append(d.udp, listener)
		bound[family] = listener.socket.Local()
	}
	if len(d.udp) == 0 && !bootstrap.TCPDialTo.IsValid() {
		return bound, bindErr
	}
	return bound, nil
}

// BootstrapPaths describes the available paths from the saved invitation.
// Call before Run takes ownership of the engine.
func (d *Daemon) BootstrapPaths() (join.Direction, bool) {
	return d.node.BootstrapPaths()
}

func (u udpWorker) stop() {
	u.socket.Close()
	close(u.queue)
}

func listenerOverlap(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && a.Addr().Is4() == b.Addr().Is4() &&
		(a.Addr().IsUnspecified() || b.Addr().IsUnspecified())
}

type desiredListener struct {
	addr     netip.AddrPort
	optional bool
}

func listenerFamilyUnsupported(err error) bool {
	return errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT)
}

// syncListeners runs on the engine owner and reconciles UDP listeners per IP
// family so a bind failure on one family does not tear down or block the other.
// For wildcard changes on the same port, release the old bind and restore it if
// opening the new one fails. Unadvertised UDP listeners exist for outbound
// reachability and are skipped without error when the kernel does not support
// that address family (for example, ipv6.disable=1), provided at least one
// configured UDP listener is active.
func (d *Daemon) syncListeners(p *node.Policy, workers *sync.WaitGroup) (bool, error) {
	var desired []desiredListener
	if p != nil {
		for _, ep := range p.View.Self.Endpoints {
			if ep.Profile == roster.UDP {
				desired = append(desired, desiredListener{addr: ep.Listen, optional: len(ep.Addresses) == 0})
			}
		}
	} else if d.node != nil {
		for _, bind := range d.node.BootstrapListeners() {
			if bind.IsValid() {
				desired = append(desired, desiredListener{addr: bind})
			}
		}
	}
	var next, added, stopped []udpWorker
	var bindErr, skippedErr error
	existingFamily := func(ipv4 bool) (udpWorker, bool) {
		i := slices.IndexFunc(d.udp, func(u udpWorker) bool { return u.socket.Local().Addr().Is4() == ipv4 })
		if i == -1 {
			return udpWorker{}, false
		}
		return d.udp[i], true
	}
	for _, want := range desired {
		addr := want.addr
		old, hasOld := existingFamily(addr.Addr().Is4())
		if hasOld && old.socket.Local() == addr {
			next = append(next, old)
			continue
		}
		if hasOld && listenerOverlap(old.socket.Local(), addr) {
			old.stop()
			stopped = append(stopped, old)
			u, err := d.openListener(addr)
			if err == nil {
				next, added = append(next, u), append(added, u)
				continue
			}
			bindErr = errors.Join(bindErr, err)
			restored, restoreErr := d.openListener(old.socket.Local())
			if restoreErr != nil {
				bindErr = errors.Join(bindErr, fmt.Errorf("restore previous listener: %w", restoreErr))
				continue
			}
			next, added = append(next, restored), append(added, restored)
			continue
		}
		u, err := d.openListener(addr)
		if err != nil {
			if want.optional && listenerFamilyUnsupported(err) {
				skippedErr = errors.Join(skippedErr, err)
				continue
			}
			bindErr = errors.Join(bindErr, err)
			if hasOld {
				next = append(next, old)
			}
			continue
		}
		next, added = append(next, u), append(added, u)
	}
	if len(desired) != 0 && len(next) == 0 && bindErr == nil && skippedErr != nil {
		bindErr = skippedErr
	}
	if len(added) == 0 && len(next) == len(d.udp) {
		return false, bindErr
	}
	for _, u := range d.udp {
		if !slices.Contains(next, u) && !slices.Contains(stopped, u) {
			u.stop()
		}
	}
	d.setListeners(next, added, workers)
	return true, bindErr
}

func (d *Daemon) setListeners(listeners, added []udpWorker, workers *sync.WaitGroup) {
	d.socketMu.Lock()
	d.udp = listeners
	d.socketMu.Unlock()
	for _, u := range added {
		workers.Go(func() { d.readUDP(u.socket) })
		workers.Go(func() { d.writeUDP(&u) })
	}
}
