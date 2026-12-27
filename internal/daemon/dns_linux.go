package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
)

const (
	maxCatalogQuery  = 4096
	maxCatalogTCP    = 64
	catalogReadWait  = 5 * time.Second
	catalogWriteWait = 250 * time.Millisecond
)

var errDNSListener = errors.New("DNS listener temporarily unavailable")

type dnsListener struct {
	udp *net.UDPConn
	tcp *net.TCPListener
}

type dnsWriter func(context.Context, []byte) error

// The daemon loop owns listener changes. Readers hold mu through the send
// so publishing a catalog also fences responses from the previous one.
type dnsRuntime struct {
	ctx       context.Context
	listeners [2]dnsListener
	policy    *node.Policy
	err       error
	retry     node.Time
	retrying  atomic.Int32 // UDP readers and TCP accept loops waiting after an I/O failure.
	resolved  resolvedRuntime
	external  dnsForwarder
	exit      bool
	vpn       node.VPNSettings
	upstreams *proxyDNSRuntime
	bridges   *atomic.Pointer[netpolicy.BridgeSnapshot]

	// syncMu serializes catalog updates in the main loop with VPN changes
	// from the policy worker. mu also protects readers serving DNS requests.
	syncMu        sync.Mutex
	mu            sync.RWMutex
	catalog       *dnsCatalog
	remoteDNS     netip.AddrPort
	queryContext  context.Context
	cancelQueries context.CancelFunc
	tcp           chan struct{}
	wg            sync.WaitGroup
}

func newDNSRuntime(ctx context.Context, name string, index int, upstreams *proxyDNSRuntime, exit, noSystemDNS bool) *dnsRuntime {
	d := &dnsRuntime{ctx: ctx, retry: node.Never, tcp: make(chan struct{}, maxCatalogTCP),
		upstreams: upstreams, exit: exit, external: newDNSForwarder(),
		resolved: resolvedRuntime{name: name, index: index, disabled: noSystemDNS}}
	if !noSystemDNS {
		d.resolved.changed = make(chan struct{}, 1)
		d.resolved.checked = make(chan struct{}, 1)
		d.wg.Go(func() { d.resolved.run(ctx) })
	}
	return d
}

func (d *dnsRuntime) sync(policy *node.Policy, now node.Time) {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	if policy != d.policy {
		next := newDNSCatalog(policy)
		// Wake a stalled DNS writer before waiting for the old replies to
		// finish. The lock orders their writes before catalog publication.
		if d.cancelQueries != nil {
			d.cancelQueries()
		}
		d.mu.Lock()
		d.queryContext, d.cancelQueries = context.WithCancel(d.ctx)
		d.catalog = next
		d.remoteDNS = d.vpnDNS(policy)
		d.policy = policy
		d.mu.Unlock()
		d.retry = node.Never
		if policy == nil {
			d.err = nil
		} else if d.listeners[0].udp == nil || d.listeners[1].udp == nil {
			d.retry = now
		}
	}
	if now >= d.retry {
		d.err = d.listen()
		d.retry = node.Never
		if d.err != nil {
			d.retry = node.After(now, node.Second)
		}
	}
	if policy != nil {
		for _, listener := range d.listeners {
			if listener.udp != nil {
				d.resolved.update(policy, listener.udp.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), d.vpn.On, d.remoteDNS)
				break
			}
		}
	}
}

func (d *dnsRuntime) setVPN(vpn node.VPNSettings) {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	if d.vpn == vpn {
		return
	}
	if d.cancelQueries != nil {
		d.cancelQueries()
	}
	d.mu.Lock()
	d.queryContext, d.cancelQueries = context.WithCancel(d.ctx)
	d.vpn = vpn
	d.remoteDNS = d.vpnDNS(d.policy)
	d.mu.Unlock()
	if target := d.resolved.target.Load(); target != nil && d.policy != nil {
		d.resolved.update(d.policy, target.server, d.vpn.On, d.remoteDNS)
	}
}

func (d *dnsRuntime) vpnEnabled() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.vpn.On
}

func (d *dnsRuntime) vpnDNS(policy *node.Policy) netip.AddrPort {
	exit := d.vpn.ActiveExit()
	if policy == nil || exit.NodeID == 0 {
		return netip.AddrPort{}
	}
	grant := proxyGrant(policy.View.Outbound, exit.NodeID)
	if grant.Node != exit || !grant.Rights.Exit {
		return netip.AddrPort{}
	}
	address, _ := policy.Service.Address(exit.NodeID, false, false)
	return netip.AddrPortFrom(address, roster.DNSPort)
}

func (d *dnsRuntime) listen() error {
	var bindErr error
	listener := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		return markSocket(raw, linuxio.DNSListenerMark)
	}}
	for i, ipv6 := range []bool{false, true} {
		if d.listeners[i].udp != nil {
			continue
		}
		addr, _ := d.policy.Service.Address(d.policy.View.Self.Identity.NodeID, ipv6, false)
		port := netip.AddrPortFrom(addr, roster.DNSPort).String()
		udp, err := listener.ListenPacket(d.ctx, "udp", port)
		if err != nil {
			bindErr = errors.Join(bindErr, err)
			continue
		}
		tcp, err := listener.Listen(d.ctx, "tcp", port)
		if err != nil {
			_ = udp.Close()
			bindErr = errors.Join(bindErr, err)
			continue
		}
		bound := dnsListener{udp: udp.(*net.UDPConn), tcp: tcp.(*net.TCPListener)}
		d.listeners[i] = bound
		d.wg.Go(func() { d.serveUDP(bound.udp) })
		d.wg.Go(func() { d.acceptTCP(bound.tcp) })
	}
	return bindErr
}

func (d *dnsRuntime) stop() {
	for _, l := range d.listeners {
		if l.udp == nil {
			continue
		}
		_ = l.udp.Close()
		_ = l.tcp.Close()
	}
	d.wg.Wait()
}

func (d *dnsRuntime) listenerError() error {
	if d.err == nil && d.retrying.Load() != 0 {
		return errDNSListener
	}
	return d.err
}

// Only shutdown closes a bound DNS socket. Retry on the same socket so a
// read or accept error leaves the other protocol and address family running.
func (d *dnsRuntime) retryRead(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	d.retrying.Add(1)
	defer d.retrying.Add(-1)
	select {
	case <-d.ctx.Done():
		return false
	case <-time.After(time.Second):
		return true
	}
}

func (d *dnsRuntime) serveUDP(socket *net.UDPConn) {
	self := socket.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	var raw [maxCatalogQuery + 1]byte
	for {
		n, caller, err := socket.ReadFromUDPAddrPort(raw[:])
		if err != nil {
			if !d.retryRead(err) {
				return
			}
			continue
		}
		if n <= maxCatalogQuery {
			_ = d.reply(raw[:n], caller.Addr(), self, false, func(_ context.Context, out []byte) error {
				if err := socket.SetWriteDeadline(time.Now().Add(catalogWriteWait)); err != nil {
					return err
				}
				_, err := socket.WriteToUDPAddrPort(out, caller)
				return err
			})
		}
	}
}

func (d *dnsRuntime) acceptTCP(listener *net.TCPListener) {
	for {
		conn, err := listener.AcceptTCP()
		if err != nil {
			if !d.retryRead(err) {
				return
			}
			continue
		}
		select {
		case d.tcp <- struct{}{}:
			d.wg.Go(func() {
				defer func() { <-d.tcp }()
				d.serveTCP(conn)
			})
		default:
			_ = conn.Close()
		}
	}
}

func (d *dnsRuntime) serveTCP(conn *net.TCPConn) {
	defer conn.Close()
	stop := context.AfterFunc(d.ctx, func() { _ = conn.Close() })
	defer stop()
	caller := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
	self := conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr()
	var raw [maxCatalogQuery]byte
	for {
		if conn.SetReadDeadline(time.Now().Add(catalogReadWait)) != nil {
			return
		}
		if _, err := io.ReadFull(conn, raw[:2]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(raw[:2]))
		if size == 0 || size > len(raw) {
			return
		}
		if _, err := io.ReadFull(conn, raw[:size]); err != nil {
			return
		}
		if err := d.reply(raw[:size], caller, self, true, func(policy context.Context, out []byte) error {
			return writeTCPDNS(policy, conn, out)
		}); err != nil {
			return
		}
	}
}

func writeTCPDNS(policy context.Context, conn net.Conn, out []byte) error {
	if err := policy.Err(); err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(catalogWriteWait)); err != nil {
		return err
	}
	finished := make(chan struct{})
	stop := context.AfterFunc(policy, func() {
		_ = conn.SetWriteDeadline(time.Now())
		close(finished)
	})
	defer func() {
		// Let the callback finish before the next reply sets its deadline.
		if !stop() {
			<-finished
		}
	}()
	_, err := conn.Write(out)
	return err
}

func localDNSCaller(source, self netip.Addr) bool {
	// Linux delivers connections to its own mesh address via loopback. TUN
	// accepts only the authenticated peer's own source; the firewall drops
	// packets to mesh addresses from physical interfaces.
	return source.IsLoopback() || source == self
}

func (d *dnsRuntime) reply(raw []byte, caller, self netip.Addr, tcp bool, write dnsWriter) error {
	d.mu.RLock()
	policy := d.queryContext
	if policy.Err() != nil {
		d.mu.RUnlock()
		return nil
	}
	local := localDNSCaller(caller, self)
	if !local && d.bridges != nil {
		if snapshot := d.bridges.Load(); snapshot != nil {
			// The input filter already matched the bridge, its subnet and
			// this DNS socket. Mesh prefixes cannot overlap these subnets.
			local = slices.ContainsFunc(snapshot.Paths, func(path netpolicy.BridgePath) bool { return path.Prefix.Contains(caller) })
		}
	}
	response := d.catalog.response(raw, local)
	if response == nil {
		d.mu.RUnlock()
		return nil
	}
	if d.policy != nil && response.RCode == dnsmessage.RCodeRefused && len(response.Questions) == 1 {
		q := response.Questions[0]
		if q.Class == dnsmessage.ClassINET && !d.catalog.ownsZone(q.Name.String()) {
			key := dnsQueryKey{policy: policy, reverse: d.catalog.reverseZoneNames(), question: q}
			if local {
				key.catalog = d.catalog
				key.remote = d.remoteDNS
			} else {
				key.caller = d.exitDNSCaller(caller)
			}
			if !local || !d.vpn.On {
				key.servers = d.upstreams.active.Load()
			}
			if local || key.caller != 0 {
				d.mu.RUnlock()
				return d.forwardDNS(key, raw, response, tcp, write)
			}
		}
	}
	defer d.mu.RUnlock()
	return sendDNS(policy, response, tcp, write)
}

func (d *dnsRuntime) exitDNSCaller(caller netip.Addr) uint8 {
	if !d.exit || d.policy == nil || !d.policy.View.Self.Functions.Exit {
		return 0
	}
	id, ok := d.policy.Service.NodeAddress(caller, false)
	if !ok || !proxyGrant(d.policy.View.Inbound, id).Rights.Exit {
		return 0
	}
	return id
}

func sendDNS(policy context.Context, response *dnsmessage.Message, tcp bool, write dnsWriter) error {
	out, err := response.Pack()
	if err != nil {
		return nil
	}
	return sendDNSWire(policy, out, tcp, write)
}

func sendDNSWire(policy context.Context, out []byte, tcp bool, write dnsWriter) error {
	if tcp {
		out = append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...)
	}
	return write(policy, out)
}
