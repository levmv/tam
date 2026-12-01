package daemon

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/linuxio"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

const (
	maxStreams      = 128
	streamQueue     = 1 // The engine waits for completion before admitting another record.
	streamHandshake = 10 * time.Second
)

type streamRecords interface {
	Read(time.Time) ([]byte, error)
	Write([]byte, int, time.Time) error
	Close() error
}

type streamServer struct {
	listener net.Listener
	endpoint *roster.Endpoint // Guarded by streamRuntime.mu. Nil after removal.
}

type streamRuntime struct {
	d         *Daemon
	ctx       context.Context
	mu        sync.Mutex
	work      sync.WaitGroup
	stopped   bool
	listeners map[netip.AddrPort]*streamServer // Reconciled by the engine owner.
	wss       *wssServer
	conns     map[*node.Stream]*streamConn
}

type streamConn struct {
	handle *node.Stream
	queue  chan node.Action
	tcp    *acceptedTCP // Guarded by streamRuntime.mu.
}

type acceptedTCP struct {
	server  *streamServer
	keys    envelope.KeySet
	records *linuxio.TCPRecords
	expiry  *time.Timer
}

func newStreamRuntime(d *Daemon, ctx context.Context) *streamRuntime {
	return &streamRuntime{d: d, ctx: ctx, conns: make(map[*node.Stream]*streamConn),
		listeners: make(map[netip.AddrPort]*streamServer)}
}

func markTransportSocket(_, _ string, raw syscall.RawConn) error {
	return markSocket(raw, linuxio.TransportMark)
}

func markSocket(raw syscall.RawConn, mark int) error {
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return optionErr
}

func (r *streamRuntime) sync(policy *node.Policy) error {
	return errors.Join(r.syncTCP(policy), r.syncWSS(policy))
}

func (r *streamRuntime) syncTCP(policy *node.Policy) error {
	desired := make(map[netip.AddrPort]roster.Endpoint)
	if policy != nil {
		for _, ep := range policy.View.Self.Endpoints {
			if ep.Profile == roster.TCP {
				desired[ep.Listen] = ep
			}
		}
	}
	for addr, server := range r.listeners {
		if ep, ok := desired[addr]; ok {
			r.updateTCPListener(server, &ep)
		} else {
			delete(r.listeners, addr)
			r.updateTCPListener(server, nil)
			_ = server.listener.Close()
		}
	}
	for addr, ep := range desired {
		if r.listeners[addr] != nil {
			continue
		}
		c := net.ListenConfig{Control: markTransportSocket}
		network := "tcp4"
		if addr.Addr().Is6() {
			network = "tcp6"
		}
		l, err := c.Listen(r.ctx, network, addr.String())
		if err != nil {
			return fmt.Errorf("bind TCP %s: %w", addr, err)
		}
		server := &streamServer{listener: l, endpoint: &ep}
		r.listeners[addr] = server
		r.work.Go(func() { r.acceptTCP(server) })
	}
	return nil
}

func (r *streamRuntime) updateTCPListener(server *streamServer, endpoint *roster.Endpoint) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := server.endpoint
	server.endpoint = endpoint
	if endpoint != nil && old.Envelope == endpoint.Envelope {
		return
	}
	now := time.Now()
	for _, c := range r.conns {
		accepted := c.tcp
		if accepted == nil || accepted.server != server {
			continue
		}
		if endpoint == nil || accepted.records == nil {
			c.handle.Close()
			continue
		}
		previous, selected := accepted.records.SelectedKey()
		if !selected {
			// A partial first record may still choose either of the old keys.
			c.handle.Close()
			continue
		}
		secret := accepted.keys.Current
		if previous {
			secret = accepted.keys.Previous
		}
		keys := endpoint.Envelope
		if secret == keys.Current {
			continue
		}
		if secret != keys.Previous || !keys.HasPreviousAt(now.Unix()) {
			c.handle.Close()
			continue
		}
		until := accepted.records.LimitExpiry(time.Unix(keys.PreviousUntil, 0))
		if accepted.expiry != nil {
			accepted.expiry.Stop()
		}
		accepted.expiry = time.AfterFunc(time.Until(until), c.handle.Close)
	}
}

func (r *streamRuntime) acceptTCP(server *streamServer) {
	for {
		conn, err := server.listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) && r.ctx.Err() == nil {
				r.d.fail(fmt.Errorf("accept TCP: %w", err))
			}
			return
		}
		r.mu.Lock()
		ep := server.endpoint
		if r.stopped || ep == nil || len(r.conns) >= maxStreams {
			r.mu.Unlock()
			_ = conn.Close()
			continue
		}
		c := r.start(node.NewAcceptedTCP(ep.Listen))
		c.tcp = &acceptedTCP{server: server, keys: ep.Envelope}
		r.work.Go(func() {
			defer r.remove(c)
			records, err := tcpRecords(conn, ep.Envelope, false, time.Time{})
			if err != nil {
				_ = conn.Close()
				return
			}
			r.mu.Lock()
			c.tcp.records = records
			r.mu.Unlock()
			if c.handle.Closed() {
				_ = conn.Close()
				return
			}
			r.exchange(c, records, tcpAddress(conn.LocalAddr()), tcpAddress(conn.RemoteAddr()))
		})
		r.mu.Unlock()
	}
}

// start runs under mu so map installation, queue ownership and worker
// accounting are established before any other producer can see the entry.
func (r *streamRuntime) start(s *node.Stream) *streamConn {
	c := &streamConn{handle: s, queue: make(chan node.Action, streamQueue)}
	r.conns[s] = c
	return c
}

func (r *streamRuntime) send(a node.Action) bool {
	s := a.Packet.Stream
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || s.Closed() {
		return false
	}
	c := r.conns[s]
	if c == nil {
		target, remote, dial := s.DialTarget()
		if !dial || len(r.conns) >= maxStreams {
			return false
		}
		c = r.start(s)
		r.work.Go(func() { r.dial(c, target, remote) })
	}
	select {
	case c.queue <- a:
		return true
	default:
		return false
	}
}

func (r *streamRuntime) dial(c *streamConn, target roster.DialEndpoint, remote netip.AddrPort) {
	defer r.remove(c)
	ctx, cancel := context.WithTimeout(r.ctx, streamHandshake)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-c.handle.Done():
			cancel()
		}
	}()
	dialer := net.Dialer{Control: markTransportSocket}
	stage := node.ProbeConnect
	advance := func(next node.ProbeStage, addr net.Addr) {
		stage = next
		c.handle.ObserveDial(stage, node.ProbePending, r.d.now(), tcpAddress(addr))
	}
	fail := func(err error) {
		if !c.handle.Closed() {
			c.handle.ObserveDial(stage, streamProbeFailure(ctx, err), r.d.now(), netip.AddrPort{})
		}
	}
	switch target.Profile {
	case roster.TCP:
		conn, err := dialer.DialContext(ctx, "tcp", remote.String())
		if err != nil {
			fail(err)
			return
		}
		advance(node.ProbeNoise, conn.RemoteAddr())
		secret, expiry := c.handle.TCPDialKey()
		records, err := tcpRecords(conn, envelope.KeySet{Current: secret}, true, expiry)
		if err != nil {
			_ = conn.Close()
			fail(err)
			return
		}
		r.exchange(c, records, tcpAddress(conn.LocalAddr()), tcpAddress(conn.RemoteAddr()))
	case roster.WSS:
		records, err := linuxio.DialWSS(ctx, &dialer, target.WSSURL, advance)
		if err != nil {
			fail(err)
			return
		}
		advance(node.ProbeNoise, nil)
		r.exchange(c, records, netip.AddrPort{}, netip.AddrPort{})
	}
}

func streamProbeFailure(ctx context.Context, err error) node.ProbeResult {
	if errors.Is(err, unix.ECONNREFUSED) {
		return node.ProbeRefused
	}
	if errors.Is(err, linuxio.ErrWSSCertificate) {
		return node.ProbeCertificate
	}
	var timeout net.Error
	if until, ok := ctx.Deadline(); ok && !time.Now().Before(until) || errors.As(err, &timeout) && timeout.Timeout() {
		return node.ProbeTimeout
	}
	return node.ProbeFailed
}

func tcpAddress(a net.Addr) netip.AddrPort {
	if ip, ok := a.(*net.TCPAddr); ok {
		p := ip.AddrPort()
		return netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
	}
	return netip.AddrPort{}
}

func tcpRecords(conn net.Conn, keys envelope.KeySet, dialed bool, expiry time.Time) (*linuxio.TCPRecords, error) {
	makePair := func(secret envelope.Secret, expiry time.Time) (linuxio.TCPKeyPair, error) {
		fromDialer, err := envelope.NewStream(secret, envelope.FromDialer)
		if err != nil {
			return linuxio.TCPKeyPair{}, err
		}
		fromListener, err := envelope.NewStream(secret, envelope.FromListener)
		if err != nil {
			return linuxio.TCPKeyPair{}, err
		}
		if dialed {
			return linuxio.TCPKeyPair{Read: fromListener, Write: fromDialer, Expires: expiry}, nil
		}
		return linuxio.TCPKeyPair{Read: fromDialer, Write: fromListener, Expires: expiry}, nil
	}
	current, err := makePair(keys.Current, expiry)
	if err != nil {
		return nil, err
	}
	var previous linuxio.TCPKeyPair
	if !dialed && keys.HasPreviousAt(time.Now().Unix()) {
		previous, err = makePair(keys.Previous, time.Unix(keys.PreviousUntil, 0))
		if err != nil {
			return nil, err
		}
	}
	return linuxio.NewTCPRecords(conn, current, previous, dialed, rand.Reader)
}

func (r *streamRuntime) exchange(c *streamConn, records streamRecords, local, remote netip.AddrPort) {
	_, _, outgoing := c.handle.DialTarget()
	var reader sync.WaitGroup
	reader.Go(func() {
		defer c.handle.Close()
		deadline := time.Now().Add(streamHandshake)
		for {
			message, err := records.Read(deadline)
			if err != nil && outgoing && !deadline.IsZero() && !c.handle.Closed() {
				c.handle.ObserveDial(node.ProbeNoise, streamProbeFailure(r.ctx, err), r.d.now(), remote)
			}
			if err != nil || c.handle.Closed() || len(message) > wire.MaxLinkMessage {
				return
			}
			deadline = time.Time{}
			b, ok := r.d.pool.Acquire()
			if !ok {
				return
			}
			b = b.Window(0, len(message))
			copy(b.Bytes(), message)
			if !r.d.loop.PushPacket(node.Event{Kind: node.ReceiveStream, At: r.d.now(),
				Packet: node.Packet{Buffer: b, Local: local, Remote: remote, Stream: c.handle}}) {
				return
			}
		}
	})
	defer func() {
		_ = records.Close()
		reader.Wait()
	}()
	// Interrupt an in-progress write when policy, the reader or shutdown
	// closes the handle.
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-stopped:
		case <-c.handle.Done():
			_ = records.Close()
		case <-r.ctx.Done():
			_ = records.Close()
		}
	}()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-c.handle.Done():
			return
		case a := <-c.queue:
			if c.handle.Closed() {
				r.finish(a, 0, net.ErrClosed)
				return
			}
			if !r.writeRecord(records, a) {
				return
			}
		}
	}
}

func (r *streamRuntime) writeRecord(records streamRecords, a node.Action) bool {
	now := r.d.now()
	var expires time.Time
	if a.Expires != 0 {
		if a.Expires <= now {
			r.finish(a, 0, node.ErrExpired)
			return false
		}
		expires = r.d.origin.Add(time.Duration(a.Expires))
	}
	message := a.Packet.Buffer.Bytes()
	pad := 0
	if len(message) >= 4 {
		kind := wire.Kind(binary.LittleEndian.Uint32(message))
		if kind == wire.KindInit || kind == wire.KindResp {
			pad = envelope.HandshakePadTo
		}
	}
	err := records.Write(message, pad, expires)
	r.finish(a, r.d.now(), err)
	return err == nil
}

func (r *streamRuntime) finish(a node.Action, at node.Time, err error) {
	a.Packet.Buffer.Release()
	if err != nil {
		r.d.sendDrops.Add(1)
	}
	if a.Report {
		r.d.complete(node.Event{Kind: node.SendDone, Op: a.Op, At: at, Err: err})
	}
}

func (r *streamRuntime) remove(c *streamConn) {
	c.handle.Close()
	r.mu.Lock()
	delete(r.conns, c.handle)
	if c.tcp != nil && c.tcp.expiry != nil {
		c.tcp.expiry.Stop()
	}
	close(c.queue)
	r.mu.Unlock()
	for a := range c.queue {
		r.finish(a, 0, net.ErrClosed)
	}
	r.d.loop.NotifyStreamChange()
}

func (r *streamRuntime) stop() {
	r.mu.Lock()
	r.stopped = true
	for _, c := range r.conns {
		c.handle.Close()
	}
	r.mu.Unlock()
	for _, server := range r.listeners {
		_ = server.listener.Close()
	}
	if r.wss != nil {
		r.wss.close()
	}
	r.work.Wait()
}
