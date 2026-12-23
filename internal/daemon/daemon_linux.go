// Package daemon connects the single-owner engine to bounded Linux workers.
package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"tam/internal/buffer"
	"tam/internal/ipcheck"
	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/session/envelope"
	"tam/internal/storage"
)

const (
	// Adapter queue capacities sized to absorb multi-hundred-packet UDP_GRO
	// bursts on 1-vCPU hosts without dropping in loop.packets, tunJobs, or
	// UDP send queues (~4.98 MiB pool backing array).
	daemonQueueCapacity = 512
	// Reserve enough pool slots for all adapter queues and in-flight I/O at
	// once: network ingress (loop.packets), TUN writes (tunJobs + active GRO
	// batch), up to two UDP send queues (IPv4 + IPv6), TUN ingress (loop.tun),
	// per-socket UDP rx/tx batches, and outstanding reported operations.
	daemonAdapterReserve = daemonQueueCapacity*4 + node.PacketCapacity + linuxio.TUNWriteBatchSize + 2*(linuxio.ReceiveBatchSize+linuxio.BatchSize) + node.MaxSendOperations + 8
	// Pool leaves room for daemonAdapterReserve (2504) plus engine control
	// (448) and DATA (632) queues so a busy relay never starves adapter ingress
	// or pushes readTUN into its discard fallback.
	daemonPoolBuffers = 3584
)

type Config struct {
	Directory      string
	Keys           *keys.Node // Borrowed for an established node until the daemon closes.
	Network        netpolicy.Config
	Limits         roster.Limits
	Join           bool   // Load the prepared key and invitation under the directory lock.
	NoSystemDNS    bool   // Disable automatic systemd-resolved management while keeping tam's local DNS listener.
	TransitMaxMbps uint32 // Forwarded DATA limit, as in node.Env.
	ExitMaxMbps    uint32 // Local ceiling on the total Internet exit rate.
}

type udpSocket interface {
	Local() netip.AddrPort
	Receive([]node.Packet) (int, error)
	SendBatch([]node.UDPSend) error
	Stats() linuxio.UDPStats
	Close() error
}

type udpWorker struct {
	socket udpSocket
	queue  chan node.UDPSend
}
type tunJob struct {
	packet     buffer.Buffer
	generation uint64
	// Policy changes share the packet queue so the same writer can drain
	// earlier jobs before applying the new policy.
	policy *node.Action
}

type tunReadFence struct {
	ctx   context.Context
	scope ipcheck.IPv4Scope
	self4 netip.Addr
	self6 netip.Addr
	done  chan error
}

type packetDevice interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

// Open and Run must use the same network namespace. Run owns the engine and
// waits for its workers before closing storage. Control, Stats and Close may
// be called while Run is active.
type Daemon struct {
	config  Config
	origin  time.Time
	files   *storage.OSFS
	pending *join.Pending
	store   *storage.Store
	roster  *rostersync.Worker
	node    *node.Node
	loop    *node.Loop
	pool    *buffer.Pool

	stopContext context.Context
	stop        context.CancelFunc
	done        chan struct{}
	closeErr    error
	started     atomic.Bool
	fatal       chan error

	mu          sync.Mutex
	importMu    sync.Mutex
	deliveryMu  sync.Mutex
	requests    map[uint64]chan node.Action
	sequence    uint64
	stopped     bool
	persist     chan node.Action
	rosterJobs  chan node.Action
	trafficJobs chan node.OpID

	socketMu         sync.RWMutex
	udp              []udpWorker
	openUDP          func(netip.AddrPort) (udpSocket, error) // Optional override for unit tests.
	streams          *streamRuntime
	proxy            *proxyRuntime
	mobile           *mobileRuntime
	proxyDNS         proxyDNSRuntime
	dns              *dnsRuntime
	listenerPolicy   *node.Policy
	desiredListeners *node.Policy
	listenerRetry    node.Time
	listenerErr      error

	tun           packetDevice
	tunOffload    bool
	tunJobs       chan tunJob
	tunJobLimit   int
	routeJobs     chan node.Action
	tunReady      chan struct{}
	tunOnce       sync.Once
	tunGeneration atomic.Uint64
	tunBlocked    atomic.Bool
	applyPolicy   func(context.Context, node.Action) error
	tunReadMu     sync.Mutex
	tunReadFence  *tunReadFence // The reader drains kernel TUN backlog before acknowledging.

	// policyMu serializes kernel policy updates and verification, including
	// the persisted VPN and explicit-route settings.
	policyMu          sync.Mutex
	filterWatcher     *netpolicy.Watcher
	routeWatcher      *netpolicy.Watcher
	filterFingerprint [32]byte
	exitBudgetDirty   bool
	exitBandwidth     atomic.Pointer[exitBandwidth]
	bridges           atomic.Pointer[netpolicy.BridgeSnapshot]
	vpnNetwork        atomic.Pointer[netpolicy.VPNSnapshot]
	meshConfigured    bool
	ipv4ExitEnabled   bool
	ipv6ExitEnabled   bool
	ipv4Routes        ipv4RouteState
	vpn               vpnState
	vpnEditMu         sync.Mutex // Keep control replies serialized through resolver verification.
	tunIndex          int
	kernelEvents      chan struct{}
	kernelNotices     atomic.Uint32

	steps, tunDrops, sendDrops atomic.Uint64
}

type Stats struct {
	Steps, TUNDrops, SendQueueDrops uint64
	Loop                            node.LoopStats
	UDP                             []linuxio.UDPStats
}

func Open(c Config) (d *Daemon, err error) {
	if c.ExitMaxMbps > roster.MaxExitMbps {
		return nil, netpolicy.ErrPolicy
	}
	if !c.Join {
		if c.Keys.IsClosed() {
			return nil, keys.ErrClosed
		}
		if err := netpolicy.Validate(c.Network, nil); err != nil {
			return nil, err
		}
	}
	if err = c.Limits.Validate(); err != nil {
		return nil, err
	}
	d = &Daemon{
		config: c, origin: time.Now(), requests: make(map[uint64]chan node.Action),
		persist:     make(chan node.Action, node.MaxStorageOperations),
		rosterJobs:  make(chan node.Action, node.MaxRosterOperations),
		trafficJobs: make(chan node.OpID, node.MaxTrafficOperations),
		tunJobs:     make(chan tunJob, daemonQueueCapacity+node.MaxPolicyOperations),
		tunJobLimit: daemonQueueCapacity,
		routeJobs:   make(chan node.Action, node.MaxPolicyOperations),
		tunReady:    make(chan struct{}),
	}
	d.kernelEvents = make(chan struct{}, 1)
	d.fatal = make(chan error, 1)
	d.listenerRetry = node.Never
	d.applyPolicy = d.applyKernelPolicy
	d.ipv4ExitEnabled = c.Network.IPv4Exit
	d.ipv6ExitEnabled = c.Network.IPv6Exit
	defer func(opened *Daemon) {
		if err != nil {
			_ = opened.closeFiles()
		}
	}(d)
	if d.files, err = storage.OpenOS(c.Directory); err != nil {
		return nil, err
	}
	var invite *join.Invite
	var anchor roster.Revision
	if c.Join {
		if err := d.files.CheckPrivate(); err != nil {
			return nil, err
		}
		d.pending, err = join.Prepare(d.files, nil, nil)
		if err != nil {
			return nil, err
		}
		i, err := d.pending.BootstrapInvitation()
		if err != nil {
			return nil, err
		}
		invite = &i
		anchor, err = d.pending.BootstrapAnchor(i)
		if err != nil {
			return nil, err
		}
		c.Keys = d.pending.Key()
		c.Network.SelfID = i.NodeID
		c.Network.Service = roster.Service{NetPublic: i.NetPublic, NetID: i.NetID()}
		if err := netpolicy.ValidateDevice(c.Network); err != nil {
			return nil, err
		}
		d.config = c
	}
	var target *storage.Snapshot
	if d.store, target, err = storage.OpenWithTarget(d.files, c.Network.Service.NetPublic, c.Limits); err != nil {
		return nil, fmt.Errorf("open saved roster: %w", err)
	}
	if invite != nil {
		d.roster, err = rostersync.NewInvited(d.store, *invite, c.Keys)
	} else {
		d.roster, err = rostersync.New(d.store, c.Network.Service, c.Keys)
	}
	if err != nil {
		if target != nil {
			err = errors.Join(err, target.Close())
		}
		return nil, err
	}
	local, err := d.roster.LoadTarget(target)
	if err != nil {
		return nil, err
	}
	if local != nil && local.Policy != nil && local.Policy.View.Self.Identity.NodeID != c.Network.SelfID {
		return nil, netpolicy.ErrPolicy
	}
	if local != nil && c.Join {
		d.config.Network.Service = local.Service
	}
	if d.ipv4Routes, err = loadIPv4Routes(d.files, d.config.Network.Service); err != nil {
		return nil, fmt.Errorf("read IPv4 routes: %w", err)
	}
	if d.vpn, err = loadVPNState(d.files, d.config.Network.SelfID); err != nil {
		return nil, fmt.Errorf("read VPN settings: %w", err)
	}
	d.config.Network.VPN = d.vpn.On
	if d.vpn.needsGuard() {
		_, guard := d.ipv4Routes.network(d.config.Network)
		guard.VPN, guard.VPNIPv6 = true, false
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, filterErr := netpolicy.Apply(ctx, guard, nil)
		cancel()
		if filterErr != nil {
			return nil, fmt.Errorf("install VPN startup filter: %w", filterErr)
		}
	}
	if c.Network.DNS || c.Network.SOCKS {
		d.proxyDNS.choice.addresses = d.config.Network.ProxyDNS
		if len(d.proxyDNS.choice.addresses) == 0 {
			d.proxyDNS.changed = make(chan struct{}, 1)
		}
	}
	if d.pool, err = buffer.NewPool(daemonPoolBuffers, envelope.MaxDatagram); err != nil {
		return nil, err
	}
	state := d.store.State()
	rosterConfig := node.RosterConfig{Pins: d.config.Network.Service, Limits: c.Limits, Invite: invite, Anchor: anchor}
	if invite != nil && state.Target.Version == 0 {
		rosterConfig.JoinBinds, err = d.openBootstrapListeners(invite.Bootstrap)
		if err != nil {
			return nil, err
		}
	}
	d.node = node.New(node.Env{Rand: rand.Reader, Pool: d.pool, AdapterReserve: daemonAdapterReserve, Keys: c.Keys, Instance: 1, WallOrigin: d.origin, Roster: &rosterConfig,
		TransitMaxMbps: c.TransitMaxMbps, IPv4Exit: c.Network.IPv4Exit, IPv6Exit: c.Network.IPv6Exit, IPv4Routes: d.ipv4Routes.Routes, VPN: d.vpn.VPNSettings, SOCKS: c.Network.SOCKS,
		WallNow: time.Now, StatusIssues: d.addStatusIssues},
		node.LoadedState{BootEpoch: state.BootEpoch, Target: state.Target, PolicyPending: state.PolicyPending, Local: local, Branches: state.Branches})
	d.loop = node.NewLoopWithCapacity(d.node, daemonQueueCapacity, node.PacketCapacity)
	if status := d.node.Status(); status.Phase == node.Failed {
		return nil, status.Err
	}
	if d.tun, d.tunOffload, err = linuxio.OpenTUNOffload(c.Network.Interface); err != nil {
		return nil, fmt.Errorf("create TUN interface %s: %w", c.Network.Interface, err)
	}
	iface, err := net.InterfaceByName(c.Network.Interface)
	if err != nil {
		return nil, err
	}
	d.tunIndex = iface.Index
	if d.filterWatcher, err = netpolicy.OpenWatcher(); err != nil {
		return nil, fmt.Errorf("watch packet filters: %w", err)
	}
	if d.routeWatcher, err = netpolicy.OpenNetworkWatcher(d.config.Network, d.tunIndex); err != nil {
		return nil, fmt.Errorf("watch network routes: %w", err)
	}
	d.stopContext, d.stop = context.WithCancel(context.Background())
	if c.Network.SOCKS {
		d.proxy = newProxyRuntime(d.stopContext, d.vpn.Exit, &d.proxyDNS)
	}
	d.done = make(chan struct{})
	return d, nil
}

// Close also releases an instance that has not been run. During Run it requests
// cancellation and waits for all workers; only the owner closes the engine.
func (d *Daemon) Close() error {
	d.stop()
	if d.started.CompareAndSwap(false, true) {
		d.closeRequests()
		d.closeErr = d.closeFiles()
		close(d.done)
	}
	<-d.done
	return d.closeErr
}

func (d *Daemon) now() node.Time         { return node.Time(time.Since(d.origin)) }
func (d *Daemon) complete(ev node.Event) { d.loop.PushCompletion(ev) }

// NodeID is the configured identity for this daemon instance.
func (d *Daemon) NodeID() uint8 { return d.config.Network.SelfID }

// MeshInterface identifies the TUN in the daemon's network namespace.
func (d *Daemon) MeshInterface() (string, int) { return d.config.Network.Interface, d.tunIndex }

// Control submits a request and waits for its reply. It returns ErrBusy when
// the request budget is full. If ctx ends early, the caller returns and the
// daemon tries to queue a cancellation.
func (d *Daemon) Control(ctx context.Context, c node.Control) (node.Action, error) {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return node.Action{}, node.ErrClosed
	}
	if len(d.requests) >= node.ControlCapacity || d.sequence == ^uint64(0) {
		d.mu.Unlock()
		return node.Action{}, node.ErrBusy
	}
	d.sequence++
	c.ID = d.sequence
	if deadline, ok := ctx.Deadline(); ok {
		c.Deadline = node.After(d.now(), node.Time(max(0, time.Until(deadline))))
	}
	response := make(chan node.Action, 1)
	d.requests[c.ID] = response
	d.mu.Unlock()
	defer func() { d.mu.Lock(); delete(d.requests, c.ID); d.mu.Unlock() }()
	if err := d.loop.PushControl(node.Event{Kind: node.ControlRequest, Control: c}); err != nil {
		return node.Action{}, err
	}
	select {
	case a := <-response:
		return a, a.Err
	case <-ctx.Done():
		_ = d.loop.PushControl(node.Event{Kind: node.ControlRequest, Control: node.Control{Kind: node.ControlCancel, ID: c.ID}})
		return node.Action{}, ctx.Err()
	}
}

func (d *Daemon) Stats() Stats {
	d.socketMu.RLock()
	defer d.socketMu.RUnlock()
	s := Stats{Steps: d.steps.Load(), TUNDrops: d.tunDrops.Load(), SendQueueDrops: d.sendDrops.Load(), Loop: d.loop.Stats()}
	for _, u := range d.udp {
		s.UDP = append(s.UDP, u.socket.Stats())
	}
	return s
}

func (d *Daemon) closeRequests() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	for id, ch := range d.requests {
		ch <- node.Action{Err: node.ErrClosed}
		delete(d.requests, id)
	}
}

func (d *Daemon) closeFiles() error {
	var err error
	if d.filterWatcher != nil {
		d.filterWatcher.Close()
	}
	if d.routeWatcher != nil {
		d.routeWatcher.Close()
	}
	for _, u := range d.udp {
		err = errors.Join(err, u.socket.Close())
	}
	if d.tun != nil {
		err = errors.Join(err, d.tun.Close())
	}
	if d.loop != nil {
		d.loop.Close()
	}
	if d.roster != nil {
		err = errors.Join(err, d.roster.Close())
	}
	if d.store != nil {
		err = errors.Join(err, d.store.Close())
	}
	if d.pending != nil {
		d.pending.Close()
	}
	if d.files != nil {
		err = errors.Join(err, d.files.Close())
	}
	return err
}
