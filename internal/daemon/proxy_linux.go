package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/proxy"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

const (
	proxyHeaderTimeout  = 10 * time.Second
	proxyConnectTimeout = 10 * time.Second
	maxProxyPending     = 64
	maxProxyConnections = 256
)

// proxyRuntime owns the listeners and both halves of each CONNECT. Policy
// updates cancel revoked dials as well as closing established sockets.
type proxyRuntime struct {
	ctx context.Context
	mu  sync.Mutex
	wg  sync.WaitGroup

	policy     *rostersync.Policy
	selected   roster.NodeRef
	accepting  bool
	dns        *proxyDNSRuntime
	local, svc *net.TCPListener
	retrying   bool // One delayed retry covers both listeners.
	conns      map[*proxyConn]struct{}
	pending    int
	localErr   error
	serviceErr error
}

type proxyConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	client *net.TCPConn
	next   *net.TCPConn // Protected by the runtime mutex until attached.
	peer   roster.NodeRef
	// Keep all initial grants for a name until the address is known. The
	// forwarding client keeps them for the life of the tunnel because the
	// SOCKS5 reply carries the gateway socket's local address.
	required proxyRights
	remote   bool
	active   bool
}

type proxyRights uint8

const (
	proxyInternet proxyRights = 1 << iota
	proxyLAN
)

func newProxyRuntime(ctx context.Context, selected roster.NodeRef, dns *proxyDNSRuntime) *proxyRuntime {
	return &proxyRuntime{ctx: ctx, selected: selected, dns: dns, conns: make(map[*proxyConn]struct{})}
}

func (r *proxyRuntime) listenerErrors() (local, service error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.localErr, r.serviceErr
}

func (r *proxyRuntime) prepare(p *rostersync.Policy) {
	r.mu.Lock()
	r.accepting = false
	var closeList []*net.TCPConn
	for c := range r.conns {
		if c.peer.NodeID != 0 && !c.allowed(p) {
			closeList = append(closeList, c.abort()...)
		}
	}
	r.mu.Unlock()
	for _, conn := range closeList {
		_ = conn.Close()
	}
}

func (r *proxyRuntime) publish(p *rostersync.Policy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {
		return
	}
	r.policy, r.accepting = p, p != nil
	if !r.syncListeners() {
		r.retryListeners()
	}
}

// syncListeners runs with mu held and reports whether all required sockets
// are open. Only publish can resume accepting after a policy change.
func (r *proxyRuntime) syncListeners() bool {
	if r.local == nil {
		loopback := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), roster.ProxyPort)
		r.local, r.localErr = r.listen("tcp4", loopback)
	}
	p := r.policy
	if p != nil && (p.View.Self.Functions.Exit || p.View.Self.Functions.Lan) {
		if r.svc == nil {
			address, _ := p.Service.Address(p.View.Self.Identity.NodeID, true, true)
			r.svc, r.serviceErr = r.listen("tcp6", netip.AddrPortFrom(address, roster.ProxyPort))
		}
	} else {
		if r.svc != nil {
			_ = r.svc.Close()
		}
		r.svc, r.serviceErr = nil, nil
	}
	return r.localErr == nil && r.serviceErr == nil
}

// Called with mu held. Keep the retry off the packet loop and let shutdown
// interrupt the delay even when a port stays occupied.
func (r *proxyRuntime) retryListeners() {
	if r.retrying || !r.accepting || r.ctx.Err() != nil {
		return
	}
	r.retrying = true
	r.wg.Go(func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-r.ctx.Done():
			case <-ticker.C:
			}
			r.mu.Lock()
			if !r.accepting || r.ctx.Err() != nil || r.syncListeners() {
				r.retrying = false
				r.mu.Unlock()
				return
			}
			r.mu.Unlock()
		}
	})
}

// A fast roster update can rename peers without changing any effective grant.
func (r *proxyRuntime) refreshDirectory(p *rostersync.Policy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.accepting && r.policy != p && rostersync.KernelEqual(r.policy, p) {
		r.policy = p
	}
}

func (r *proxyRuntime) suspend() {
	r.mu.Lock()
	r.accepting = false
	var closeList []*net.TCPConn
	for c := range r.conns {
		closeList = append(closeList, c.abort()...)
	}
	r.mu.Unlock()
	for _, conn := range closeList {
		_ = conn.Close()
	}
}

func (r *proxyRuntime) stop() {
	r.suspend()
	r.mu.Lock()
	if r.local != nil {
		_ = r.local.Close()
	}
	if r.svc != nil {
		_ = r.svc.Close()
	}
	r.local, r.svc = nil, nil
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *proxyRuntime) listen(network string, address netip.AddrPort) (*net.TCPListener, error) {
	socket, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(address))
	if err != nil {
		return nil, err
	}
	r.wg.Go(func() {
		for {
			conn, err := socket.AcceptTCP()
			if err != nil {
				r.listenerFailed(socket, err)
				return
			}
			r.accept(socket, conn)
		}
	})
	return socket, nil
}

func (r *proxyRuntime) listenerFailed(socket *net.TCPListener, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Closing a retired listener can unblock AcceptTCP after its replacement
	// is already serving. Only the current socket can report a failure.
	switch socket {
	case r.local:
		r.local, r.localErr = nil, err
	case r.svc:
		r.svc, r.serviceErr = nil, err
	default:
		return
	}
	_ = socket.Close()
	r.retryListeners()
}

func (r *proxyRuntime) accept(socket *net.TCPListener, conn *net.TCPConn) {
	r.mu.Lock()
	defer r.mu.Unlock()
	remote := socket == r.svc
	if (!remote && socket != r.local) || !r.accepting || r.ctx.Err() != nil || r.pending >= maxProxyPending || len(r.conns) >= maxProxyConnections {
		_ = conn.Close()
		return
	}
	var peer roster.NodeRef
	if remote {
		source := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr()
		id, ok := r.policy.Service.NodeAddress(source, false)
		if !ok || !source.Is6() {
			_ = conn.Close()
			return
		}
		if id == r.policy.View.Self.Identity.NodeID {
			peer = r.policy.View.Self.Identity.Ref()
		} else {
			peer = proxyGrant(r.policy.View.Inbound, id).Node
		}
		if proxyGranted(r.policy, peer, true) == 0 {
			_ = conn.Close()
			return
		}
	}
	ctx, cancel := context.WithCancel(r.ctx)
	c := &proxyConn{ctx: ctx, cancel: cancel, client: conn, peer: peer, remote: remote}
	r.conns[c] = struct{}{}
	r.pending++
	r.wg.Go(func() { r.serve(c) })
}

func (r *proxyRuntime) serve(c *proxyConn) {
	defer func() {
		r.mu.Lock()
		closeList := c.abort()
		delete(r.conns, c)
		if !c.active {
			r.pending--
		}
		r.mu.Unlock()
		for _, conn := range closeList {
			_ = conn.Close()
		}
	}()
	if err := c.client.SetDeadline(time.Now().Add(proxyHeaderTimeout)); err != nil {
		return
	}
	request, err := proxy.ReadRequest(c.client, !c.remote)
	if err != nil {
		return
	}
	policy, rights, code := r.authorize(c, request)
	if code != proxy.Success {
		_ = request.Reply(c.client, code, netip.AddrPort{}, nil)
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, proxyConnectTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if err := c.client.SetDeadline(deadline); err != nil {
		return
	}
	stopWatch := linuxio.WatchPeerClose(ctx, c.client, cancel)
	defer stopWatch()
	var bound netip.AddrPort
	if c.remote || c.peer == policy.View.Self.Identity.Ref() {
		code, bound = r.openExternal(ctx, c, policy.Service, request.Target, rights)
	} else {
		code, bound = r.openMesh(ctx, c, policy, c.peer.NodeID, request.Target)
	}
	stopWatch()
	if code != proxy.Success || !r.activate(c) {
		if code == proxy.Success {
			code = proxy.Denied
		}
		_ = request.Reply(c.client, code, netip.AddrPort{}, nil)
		return
	}
	if c.next.SetDeadline(deadline) != nil || request.Reply(c.client, proxy.Success, bound, c.next) != nil ||
		c.client.SetDeadline(time.Time{}) != nil ||
		c.next.SetDeadline(time.Time{}) != nil {
		return
	}
	proxy.Relay(c.ctx, c.client, c.next)
}

func (r *proxyRuntime) authorize(c *proxyConn, req proxy.Request) (*rostersync.Policy, proxyRights, byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.policy
	if !r.accepting || c.ctx.Err() != nil {
		return nil, 0, proxy.Denied
	}
	if !c.remote {
		if req.User == "" {
			c.peer = r.selected
			if c.peer.NodeID == 0 {
				return nil, 0, proxy.NoExit
			}
			if proxyGranted(p, c.peer, false)&proxyInternet == 0 {
				return nil, 0, proxy.Denied
			}
		} else {
			c.peer, _ = selectProxy(p, req.User, 0)
		}
	}
	granted := proxyGranted(p, c.peer, c.remote)
	if granted == 0 {
		return nil, 0, proxy.Denied
	}
	c.required = granted
	if req.Target.Name == "" {
		c.required = proxyDestination(req.Target.Address, p.Service)
		if c.required == 0 || granted&c.required == 0 {
			return nil, 0, proxy.Denied
		}
	}
	return p, granted, proxy.Success
}

func selectProxy(p *rostersync.Policy, name string, need proxyRights) (roster.NodeRef, error) {
	id, err := strconv.ParseUint(strings.TrimPrefix(name, "node-"), 10, 8)
	if err != nil {
		for _, entry := range p.View.Names {
			if entry.Name == name {
				id = uint64(entry.NodeID)
				break
			}
		}
	}
	peer := proxyGrant(p.View.Outbound, uint8(id)).Node
	if id == uint64(p.View.Self.Identity.NodeID) {
		peer = p.View.Self.Identity.Ref()
	}
	if peer.NodeID == 0 {
		// Background peers can be visible without any application grant.
		for _, entry := range p.View.Names {
			if uint64(entry.NodeID) == id {
				return roster.NodeRef{}, node.ErrPolicy
			}
		}
		return roster.NodeRef{}, node.ErrUnknownPeer
	}
	if rights := proxyGranted(p, peer, false); rights == 0 || rights&need != need {
		return roster.NodeRef{}, node.ErrPolicy
	}
	return peer, nil
}

func proxyGrant(grants []roster.Grant, id uint8) roster.Grant {
	i, ok := slices.BinarySearchFunc(grants, id, func(g roster.Grant, node uint8) int {
		return int(g.Node.NodeID) - int(node)
	})
	if !ok {
		return roster.Grant{}
	}
	return grants[i]
}

func proxyServices(exit, lan bool) proxyRights {
	var rights proxyRights
	if exit {
		rights |= proxyInternet
	}
	if lan {
		rights |= proxyLAN
	}
	return rights
}

func proxyGranted(p *rostersync.Policy, peer roster.NodeRef, remote bool) proxyRights {
	if p == nil || peer.NodeID == 0 {
		return 0
	}
	self := p.View.Self.Functions
	if peer == p.View.Self.Identity.Ref() {
		return proxyServices(self.Exit, self.Lan)
	}
	grants := p.View.Outbound
	if remote {
		grants = p.View.Inbound
	}
	grant := proxyGrant(grants, peer.NodeID)
	if grant.Node != peer {
		return 0
	}
	rights := proxyServices(grant.Rights.Exit, grant.Rights.Lan)
	if remote {
		rights &= proxyServices(self.Exit, self.Lan)
	}
	return rights
}

func proxyDestination(address netip.Addr, service roster.Service) proxyRights {
	if ipcheck.PublicIPv4(address, service.IPv4) || ipcheck.PublicIPv6(address, service.IPv6) {
		return proxyInternet
	}
	if ipcheck.LANAddress(address, service.IPv4, service.IPv6) {
		return proxyLAN
	}
	return 0
}

func (c *proxyConn) allowed(p *rostersync.Policy) bool {
	rights := proxyGranted(p, c.peer, c.remote)
	return rights != 0 && rights&c.required == c.required
}

// abort cancels the connection under r.mu and returns its sockets so callers
// close them after unlocking without blocking policy updates.
func (c *proxyConn) abort() []*net.TCPConn {
	c.cancel()
	if c.next != nil {
		return []*net.TCPConn{c.client, c.next}
	}
	return []*net.TCPConn{c.client}
}

func (r *proxyRuntime) mayDial(c *proxyConn, need proxyRights) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return c.ctx.Err() == nil && proxyGranted(r.policy, c.peer, c.remote)&need == need
}

func (r *proxyRuntime) attach(c *proxyConn, next *net.TCPConn, need proxyRights) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.ctx.Err() != nil || c.next != nil {
		_ = next.Close()
		return false
	}
	if need != 0 {
		if proxyGranted(r.policy, c.peer, c.remote)&need != need {
			_ = next.Close()
			return false
		}
		c.required = need
	} else if !c.allowed(r.policy) {
		_ = next.Close()
		return false
	}
	c.next = next
	return true
}

func (r *proxyRuntime) activate(c *proxyConn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.ctx.Err() != nil || !c.allowed(r.policy) {
		return false
	}
	r.pending--
	c.active = true
	return true
}

func dialMeshTCP(ctx context.Context, p *rostersync.Policy, target netip.AddrPort) (*net.TCPConn, error) {
	ipv6 := target.Addr().Is6()
	self, _ := p.Service.Address(p.View.Self.Identity.NodeID, ipv6, false)
	network := "tcp4"
	if ipv6 {
		network = "tcp6"
	}
	dial := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(self, 0))}
	conn, err := dial.DialContext(ctx, network, target.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

func (r *proxyRuntime) openMesh(ctx context.Context, c *proxyConn, p *rostersync.Policy, peer uint8, target proxy.Target) (byte, netip.AddrPort) {
	exit, _ := p.Service.Address(peer, true, true)
	next, err := dialMeshTCP(ctx, p, netip.AddrPortFrom(exit, roster.ProxyPort))
	if err != nil {
		return proxy.Unreachable, netip.AddrPort{}
	}
	if !r.attach(c, next, 0) {
		return proxy.Denied, netip.AddrPort{}
	}
	stop := context.AfterFunc(ctx, func() {
		// Send an explicit TCP reset so the exit releases its pending CONNECT
		// slot immediately without treating client half-close FINs as aborts.
		_ = next.SetLinger(0)
		_ = next.Close()
	})
	deadline, _ := ctx.Deadline()
	if err := next.SetDeadline(deadline); err != nil {
		stop()
		return proxy.Failure, netip.AddrPort{}
	}
	code, bound, err := proxy.Connect(next, target)
	if !stop() || err != nil {
		return proxy.Unreachable, netip.AddrPort{}
	}
	return code, bound
}

func (r *proxyRuntime) openExternal(ctx context.Context, c *proxyConn, service roster.Service, target proxy.Target, granted proxyRights) (byte, netip.AddrPort) {
	mark := linuxio.ProxyMark | int(c.peer.NodeID)
	dial := net.Dialer{Control: func(_, _ string, raw syscall.RawConn) error {
		return markSocket(raw, mark)
	}}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return proxy.Failure, netip.AddrPort{}
	}
	allow := func(addr netip.Addr) bool {
		need := proxyDestination(addr, service)
		return granted&need != 0 && !slices.ContainsFunc(own, func(a net.Addr) bool {
			if p, ok := a.(*net.IPNet); ok {
				ip, _ := netip.AddrFromSlice(p.IP)
				return ip.Unmap() == addr
			}
			return false
		})
	}
	if target.Name == "" {
		addr := target.Address.Unmap()
		if !allow(addr) {
			return proxy.Denied, netip.AddrPort{}
		}
		attempt := r.dialProxyAddress(ctx, c, &dial, service, addr, target.Port)
		return attempt.code, attempt.value
	}
	reverse := meshReverseZones(service)
	if proxy.MeshName(target.Name) || inDNSZone(target.Name, reverse[0]) || inDNSZone(target.Name, reverse[1]) {
		return proxy.Denied, netip.AddrPort{}
	}
	dns := r.dns.active.Load()
	if dns == nil || dns.ctx.Err() != nil {
		return proxy.Unreachable, netip.AddrPort{}
	}
	bound, code := dialDualStack(ctx, dualStackOptions[netip.AddrPort]{
		dnsCancel: dns.ctx,
		lookup: func(query context.Context, ipv6 bool) ([]netip.Addr, error) {
			return proxy.Lookup(query, &dial, dns.addresses, target.Name, ipv6, reverse[:]...)
		},
		allow: allow,
		dial: func(dialCtx context.Context, addr netip.Addr) dualStackAttempt[netip.AddrPort] {
			return r.dialProxyAddress(dialCtx, c, &dial, service, addr, target.Port)
		},
	})
	return code, bound
}

func (r *proxyRuntime) dialProxyAddress(ctx context.Context, c *proxyConn, dial *net.Dialer, service roster.Service,
	addr netip.Addr, port uint16) dualStackAttempt[netip.AddrPort] {
	need := proxyDestination(addr, service)
	if !r.mayDial(c, need) {
		return dualStackAttempt[netip.AddrPort]{code: proxy.Denied, tried: true}
	}
	network := "tcp4"
	if addr.Is6() {
		network = "tcp6"
	}
	conn, err := dial.DialContext(ctx, network, netip.AddrPortFrom(addr, port).String())
	if err != nil {
		code := proxy.Unreachable
		if errors.Is(err, syscall.ECONNREFUSED) {
			code = proxy.Refused
		}
		return dualStackAttempt[netip.AddrPort]{code: code, tried: true}
	}
	next := conn.(*net.TCPConn)
	if !r.attach(c, next, need) {
		return dualStackAttempt[netip.AddrPort]{code: proxy.Denied, tried: true}
	}
	return dualStackAttempt[netip.AddrPort]{value: next.LocalAddr().(*net.TCPAddr).AddrPort(), code: proxy.Success, tried: true}
}

func (d *Daemon) ProxyExitStatus() (uint8, string) {
	r := d.proxy
	if r == nil {
		return 0, ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.selected.NodeID == 0 {
		return 0, ""
	}
	switch {
	case !r.accepting:
		return r.selected.NodeID, "policy_pending"
	case proxyGranted(r.policy, r.selected, false)&proxyInternet == 0:
		return r.selected.NodeID, "exit_denied"
	default:
		return r.selected.NodeID, "allowed"
	}
}
