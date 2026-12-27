package daemon

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gobwas/ws"
	"golang.org/x/net/netutil"

	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/proxy"
	"tam/internal/roster"
)

// The daemon loop owns listener and policy changes. HTTP workers register
// their credentials and destinations against an immutable policy snapshot.
type mobileRuntime struct {
	ctx           context.Context
	dns           *dnsRuntime
	kernelBlocked *atomic.Bool
	events        chan struct{}
	wg            sync.WaitGroup
	seen          *node.Policy
	ready         bool
	retry         node.Time
	err           error

	mu        sync.Mutex
	state     *mobilePolicy
	listener  *mobileListener
	accepting bool
	conns     map[*mobileConn]struct{}
	pending   int
}

func (r *mobileRuntime) wake() {
	if r.events == nil {
		return
	}
	select {
	case r.events <- struct{}{}:
	default:
	}
}

type mobileListener struct {
	wssServer
	socket  string
	failure atomic.Pointer[error]
}

type mobilePolicy struct {
	policy      *node.Policy
	entry       *roster.MobileView
	meshCatalog *dnsCatalog
	exitCatalog *dnsCatalog
	path        string
	dns4        netip.Addr
	dns6        netip.Addr
}

func (p *mobilePolicy) catalogFor(cred roster.MobileVerifier) *dnsCatalog {
	if cred.Mesh {
		return p.meshCatalog
	}
	return p.exitCatalog
}

type mobileConn struct {
	ctx        context.Context
	cancel     context.CancelFunc
	credential roster.MobileVerifier
	peer       roster.NodeRef
	port       uint16 // Zero with a peer means an internet connection through that exit.
	dns        bool
	active     bool
}

func findMobileVerifier(verifiers []roster.MobileVerifier, credential roster.MobileVerifier) (roster.MobileVerifier, bool) {
	for _, verifier := range verifiers {
		if verifier.Salt == credential.Salt && verifier.Digest == credential.Digest {
			return verifier, true
		}
	}
	return roster.MobileVerifier{}, false
}

func (c *mobileConn) allowed(p *mobilePolicy) bool {
	if p == nil {
		return false
	}
	verifier, ok := findMobileVerifier(p.entry.Verifiers, c.credential)
	if !ok || !verifier.Mesh && verifier.Exit.NodeID == 0 {
		return false
	}
	if c.peer == (roster.NodeRef{}) {
		return true // The authenticated worker has not picked a destination yet.
	}
	if c.port == 0 {
		// Switching a profile's exit closes streams through the previous exit.
		return verifier.Exit == c.peer && proxyGranted(p.policy, c.peer, false)&proxyInternet != 0
	}
	return verifier.Mesh && mobilePortAllowed(p.policy, c.peer, c.port)
}

func mobilePortAllowed(p *node.Policy, peer roster.NodeRef, port uint16) bool {
	grant := proxyGrant(p.View.Outbound, peer.NodeID)
	if grant.Node != peer {
		return false
	}
	return slices.ContainsFunc(grant.Rights.TCP, func(ports roster.Interval) bool {
		return ports[0] <= port && port <= ports[1]
	})
}

func (r *mobileRuntime) sync(p *node.Policy, ready bool, now node.Time) {
	if p == r.seen && ready == r.ready && now < r.retry &&
		(r.listener == nil || r.listener.failure.Load() == nil) {
		return
	}
	var old *mobileListener
	var failed error
	r.mu.Lock()
	if p != r.seen {
		prev := r.state
		r.state = nil
		if p != nil && p.Services != nil && p.Services.Mobile != nil {
			entry := p.Services.Mobile
			u, _ := url.Parse(entry.URL) // Validated before the view was published.
			id := p.View.Self.Identity.NodeID
			v4, _ := p.Service.Address(id, false, false)
			v6, _ := p.Service.Address(id, true, false)
			r.state = &mobilePolicy{
				policy:      p,
				entry:       entry,
				meshCatalog: newMobileDNSCatalog(p),
				exitCatalog: newEmptyDNSCatalog(p),
				path:        u.EscapedPath(),
				dns4:        v4,
				dns6:        v6,
			}
		}
		for c := range r.conns {
			if r.state == nil || prev == nil || prev.entry.MobileListener != r.state.entry.MobileListener || c.dns || !c.allowed(r.state) {
				c.cancel()
			}
		}
	}
	r.seen, r.ready = p, ready
	state := r.state
	if r.listener != nil {
		if err := r.listener.failure.Load(); err != nil {
			failed = *err
		}
		if state == nil || state.entry.Socket != r.listener.socket || failed != nil {
			old, r.listener = r.listener, nil
		}
	}
	r.accepting = ready && r.listener != nil
	r.mu.Unlock()
	if old != nil {
		old.close()
	}
	r.retry = node.Never
	if state == nil || r.listener != nil {
		r.err = nil
		return
	}
	if failed != nil && state.entry.Socket == old.socket {
		r.err = fmt.Errorf("accept on %s: %w", old.socket, failed)
		r.retry = node.After(now, node.Second)
		return
	}
	s := &mobileListener{socket: state.entry.Socket}
	if err := s.bind(s.socket, func(w http.ResponseWriter, req *http.Request) { r.upgrade(s, w, req) }); err != nil {
		r.err = fmt.Errorf("cannot listen on %s: %w", s.socket, err)
		r.retry = node.After(now, node.Second)
		return
	}
	r.mu.Lock()
	r.listener, r.accepting = s, ready
	r.mu.Unlock()
	r.err = nil
	r.wg.Go(func() {
		if err := s.server.Serve(netutil.LimitListener(s.listener, maxProxyConnections)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.failure.Store(&err)
			r.wake()
		}
	})
}

func (r *mobileRuntime) suspend() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepting = false
	for c := range r.conns {
		c.cancel()
	}
}

func (r *mobileRuntime) stop() {
	r.suspend()
	if r.listener != nil {
		r.listener.close()
	}
	r.wg.Wait()
}

// The kernel watcher can invalidate a policy before the loop reconciles it.
// Check its flag while holding mu, alongside the accepted policy snapshot.
func (r *mobileRuntime) canAccept() bool {
	return r.accepting && !r.kernelBlocked.Load()
}

func (r *mobileRuntime) upgrade(s *mobileListener, w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if r.listener != s || !r.canAccept() || !wssRequest(req, r.state.path) {
		r.mu.Unlock()
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.pending >= maxProxyPending || len(r.conns) >= maxProxyConnections || r.ctx.Err() != nil {
		r.mu.Unlock()
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithCancel(r.ctx)
	c := &mobileConn{ctx: ctx, cancel: cancel}
	if r.conns == nil {
		r.conns = make(map[*mobileConn]struct{})
	}
	r.conns[c] = struct{}{}
	r.pending++
	r.wg.Add(1)
	r.mu.Unlock()
	defer r.wg.Done()
	defer r.remove(c)

	raw, buffered, _, err := (ws.HTTPUpgrader{Timeout: proxyHeaderTimeout}).Upgrade(req, w)
	if raw != nil {
		defer raw.Close()
	}
	if err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	r.serve(c, linuxio.AcceptWSSStream(raw, buffered.Reader))
}

func (r *mobileRuntime) remove(c *mobileConn) {
	c.cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.conns, c)
	if !c.active {
		r.pending--
	}
}

func (r *mobileRuntime) authenticate(c *mobileConn, header [56]byte) *mobilePolicy {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.canAccept() || c.ctx.Err() != nil {
		return nil
	}
	var matched roster.MobileVerifier
	var found bool
	for _, verifier := range r.state.entry.Verifiers {
		digest := roster.MobileDigest(verifier.Salt, header)
		if subtle.ConstantTimeCompare(verifier.Digest[:], digest[:]) == 1 {
			matched, found = verifier, true
		}
	}
	if !found || !matched.Mesh && matched.Exit.NodeID == 0 {
		return nil
	}
	c.credential = matched
	return r.state
}

func (r *mobileRuntime) serve(c *mobileConn, conn net.Conn) {
	if conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout)) != nil {
		return
	}
	header, err := proxy.ReadTrojanPassword(conn)
	if err != nil {
		return
	}
	state := r.authenticate(c, header)
	clear(header[:])
	if state == nil {
		return
	}
	cmd, target, err := proxy.ReadTrojanRequest(conn)
	if err != nil {
		return
	}
	if state.dnsTarget(target) || cmd == proxy.TrojanDNS && target.Address.IsUnspecified() && target.Port == 0 {
		if r.register(c, state, roster.NodeRef{}, 0, true) && r.activate(c, state) {
			r.serveDNS(c.ctx, conn, state, c.credential, cmd)
		}
		return
	}
	if cmd != proxy.TrojanConnect || target.Port == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, proxyConnectTimeout)
	defer cancel()
	next := r.open(ctx, c, state, target)
	if next == nil {
		return
	}
	defer next.Close()
	if r.activate(c, state) && conn.SetDeadline(time.Time{}) == nil && next.SetDeadline(time.Time{}) == nil {
		cancel() // The relay uses the lifetime of the authenticated connection.
		proxy.Relay(c.ctx, conn, next)
	}
}

func (r *mobileRuntime) register(c *mobileConn, state *mobilePolicy, peer roster.NodeRef, port uint16, dns bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.canAccept() || r.state != state || c.ctx.Err() != nil {
		return false
	}
	c.peer, c.port, c.dns = peer, port, dns
	return c.allowed(state)
}

func (r *mobileRuntime) activate(c *mobileConn, state *mobilePolicy) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.canAccept() || r.state != state || c.ctx.Err() != nil {
		return false
	}
	r.pending--
	c.active = true
	return true
}

func (r *mobileRuntime) open(ctx context.Context, c *mobileConn, state *mobilePolicy, target proxy.Target) *net.TCPConn {
	p := state.policy
	ip := target.Address
	if c.credential.Mesh {
		if target.Name != "" {
			name := target.Name + "."
			id := state.meshCatalog.aliases[name]
			if proxy.InDNSZone(name, "tam") {
				id = state.meshCatalog.nodeID(name)
				if id == 0 {
					return nil
				}
			}
			if id != 0 {
				ip = netip.AddrFrom4(state.meshCatalog.v4[id])
			}
		}
		if id, ok := p.Service.NodeAddress(ip, false); ok {
			peer := proxyGrant(p.View.Outbound, id).Node
			if peer.NodeID == 0 || !r.register(c, state, peer, target.Port, false) {
				return nil
			}
			conn, _ := dialMeshTCP(ctx, p, netip.AddrPortFrom(ip, target.Port))
			return conn
		}
	} else if ip.IsValid() {
		if _, ok := p.Service.NodeAddress(ip, false); ok {
			return nil
		}
	}

	exit := c.credential.Exit
	if exit.NodeID == 0 || !r.register(c, state, exit, 0, false) {
		return nil
	}
	allow := func(addr netip.Addr) bool {
		return ipcheck.PublicIPv4(addr, p.Service.IPv4) || ipcheck.PublicIPv6(addr, p.Service.IPv6)
	}
	dialAddress := func(dialCtx context.Context, addr netip.Addr) dualStackAttempt[*net.TCPConn] {
		if conn := openMobileExit(dialCtx, p, exit, proxy.Target{Address: addr, Port: target.Port}); conn != nil {
			return dualStackAttempt[*net.TCPConn]{value: conn, code: proxy.Success, tried: true}
		}
		return dualStackAttempt[*net.TCPConn]{code: proxy.Unreachable, tried: true}
	}
	if ip.IsValid() {
		addr := ip.Unmap()
		if !allow(addr) {
			return nil
		}
		return dialAddress(ctx, addr).value
	}
	if state.exitCatalog.ownsZone(target.Name) {
		return nil
	}
	key := r.dnsRoute(ctx, state, c.credential)
	if !key.remote.IsValid() && key.servers == nil {
		return nil
	}
	var dnsCancel context.Context
	if key.servers != nil {
		if key.servers.ctx.Err() != nil {
			return nil
		}
		dnsCancel = key.servers.ctx
	}
	conn, _ := dialDualStack(ctx, dualStackOptions[*net.TCPConn]{
		dnsCancel: dnsCancel,
		lookup: func(query context.Context, ipv6 bool) ([]netip.Addr, error) {
			return r.lookupInternet(query, key, target.Name, ipv6)
		},
		allow: allow,
		dial:  dialAddress,
		discard: func(conn *net.TCPConn) {
			if conn != nil {
				_ = conn.Close()
			}
		},
	})
	return conn
}

func openMobileExit(ctx context.Context, p *node.Policy, exit roster.NodeRef, target proxy.Target) *net.TCPConn {
	address, _ := p.Service.Address(exit.NodeID, true, true)
	conn, err := dialMeshTCP(ctx, p, netip.AddrPortFrom(address, roster.ProxyPort))
	if err != nil {
		return nil
	}
	stop := context.AfterFunc(ctx, func() {
		// Send an explicit TCP reset so the exit releases its pending CONNECT
		// slot immediately when a racing attempt loses.
		_ = conn.SetLinger(0)
		_ = conn.Close()
	})
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		stop()
		_ = conn.Close()
		return nil
	}
	code, _, err := proxy.Connect(conn, target)
	if !stop() || err != nil || code != proxy.Success {
		_ = conn.Close()
		return nil
	}
	return conn
}
