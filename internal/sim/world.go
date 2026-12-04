package sim

import (
	"errors"
	"net/netip"
	"time"

	"tam/internal/buffer"
	"tam/internal/keys"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/session/envelope"
	"tam/internal/storage"
	"tam/internal/wire"
)

type HostID uint16
type Factory func(node.Env, node.LoadedState) node.Engine

const wallOriginUnix = 1_800_000_000

var (
	ErrConfig    = errors.New("sim: invalid configuration")
	ErrHost      = errors.New("sim: invalid or stopped host")
	ErrEvents    = errors.New("sim: event capacity or time limit exceeded")
	ErrTraceFull = errors.New("sim: trace capacity exceeded")
	ErrSteps     = errors.New("sim: step budget exhausted")
	ErrAction    = errors.New("sim: invalid adapter action")
	ErrCapture   = errors.New("sim: capture capacity exceeded")
)

// Options bounds simulation resources. Zero fields select the defaults in New.
// A full network pool or queue produces a traced drop. Failure to schedule a
// required completion, or a full trace/capture buffer, stops the scenario.
type Options struct {
	MaxEvents        int
	MaxTrace         int
	NetworkBuffers   int
	HostBuffers      int
	Captures         int    // Capacity of each host's TUN capture and control response slices.
	MaxSteps         int    // Maximum scheduler iterations per RunUntil call.
	StreamWindowCap  uint64 // Upper limit for stream-window measurements.
	StreamAckDelay   node.Time
	DisableDataCoDel bool
}

type Capture struct {
	At   node.Time
	Size int
	Data [wire.MaxPacket]byte
}

type Response struct {
	At        node.Time
	ID        uint64
	Status    node.Status
	Err       error
	Echo      node.EchoResult
	Route     wire.RouteReport
	RoutePlan *node.RoutePlan
	Topology  *node.TopologySnapshot
	Health    *wire.HealthReport
	Peers     []node.PeerStatus
}

type host struct {
	id            HostID
	address       netip.AddrPort
	other         netip.AddrPort
	nat           [2]netip.AddrPort
	natTimeout    [2]node.Time
	natWriteAt    [2]node.Time
	instance      uint32
	envelopeRand  *stream
	pool          *buffer.Pool
	store         *Store
	factory       Factory
	engine        node.Engine
	loop          *node.Loop
	pending       map[node.OpID]node.OperationKind
	counts        [node.OperationKindCount]int
	storage       []StoragePlan
	sends         []SendPlan
	tun           []Capture
	responses     []Response
	roster        *node.RosterConfig
	keys          *keys.Node
	worker        *rostersync.Worker
	policies      []PolicyPlan
	policyApplied *node.Policy
	policyResets  int
	policyWrites  int
	tunWrites     []TunPlan
	tunGeneration uint64
	imports       map[roster.Revision]*storage.Snapshot

	interfaceTraffic []wire.InterfaceTraffic
}

// World owns hosts, a virtual network, storage and a monotonic clock. One caller
// drives it; identical seeds and inputs produce identical event ordering and
// trace metadata. Datagrams in flight use a separate pool from host buffers.
type World struct {
	seed        uint64
	options     Options
	now         node.Time
	instance    uint32
	sequence    uint64
	hosts       []*host
	listeners   map[netip.AddrPort]HostID
	paths       map[pathKey]Path
	streams     map[*node.Stream]*streamPair
	streamPaths map[streamPath]StreamPath
	network     *buffer.Pool
	random      *stream
	heap        []scheduled
	peakEvents  int
	trace       []Entry
	output      []node.Action
	err         error
	closed      bool
}

func New(seed uint64, options Options) (*World, error) {
	if options.MaxEvents == 0 {
		options.MaxEvents = 4096
	}
	if options.MaxTrace == 0 {
		options.MaxTrace = 65536
	}
	if options.NetworkBuffers == 0 {
		options.NetworkBuffers = 512
	}
	if options.HostBuffers == 0 {
		options.HostBuffers = 256
	}
	if options.Captures == 0 {
		options.Captures = 128
	}
	if options.MaxSteps == 0 {
		options.MaxSteps = 1_000_000
	}
	if options.MaxEvents < 1 || options.MaxEvents > 65536 || options.MaxTrace < 1 || options.MaxTrace > 1_000_000 ||
		options.Captures < 1 || options.Captures > 1024 || options.MaxSteps < 1 || options.MaxSteps > 10_000_000 ||
		options.HostBuffers < 1 || options.HostBuffers > buffer.MaxBuffers {
		return nil, ErrConfig
	}
	pool, err := buffer.NewPool(options.NetworkBuffers, envelope.MaxDatagram)
	if err != nil {
		return nil, err
	}
	return &World{seed: seed, options: options, listeners: make(map[netip.AddrPort]HostID),
		paths: make(map[pathKey]Path), network: pool, random: newStream(seed, 0, 0, 1),
		heap: make([]scheduled, 0, options.MaxEvents), trace: make([]Entry, 0, options.MaxTrace),
		output: make([]node.Action, 0, 1024)}, nil
}

func normalize(addr netip.AddrPort) netip.AddrPort {
	if addr.IsValid() {
		return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	}
	return addr
}

func (w *World) get(id HostID) *host {
	if id == 0 || int(id) > len(w.hosts) {
		return nil
	}
	return w.hosts[id-1]
}

func (w *World) live(id HostID) *host {
	h := w.get(id)
	if h == nil || h.engine == nil || w.closed {
		return nil
	}
	return h
}

func (w *World) Add(address netip.AddrPort, initial node.LoadedState, factory Factory) (HostID, error) {
	store := NewStore(initial)
	id, err := w.add(address, store, nil, nil, factory)
	if err != nil && store.backend != nil {
		_ = store.backend.Close()
	}
	return id, err
}

func (w *World) add(address netip.AddrPort, store *Store, key *keys.Node, config *node.RosterConfig, factory Factory) (HostID, error) {
	address = normalize(address)
	if w.closed || len(w.hosts) == 254 || !address.IsValid() || address.Port() == 0 || w.listeners[address] != 0 {
		return 0, ErrConfig
	}
	pool, err := buffer.NewPool(w.options.HostBuffers, envelope.MaxDatagram)
	if err != nil {
		return 0, err
	}
	if factory == nil {
		factory = func(env node.Env, st node.LoadedState) node.Engine { return node.New(env, st) }
	}
	h := &host{id: HostID(len(w.hosts) + 1), address: address, pool: pool, store: store, factory: factory, keys: key, roster: config,
		pending:   make(map[node.OpID]node.OperationKind, node.MaxOperations),
		responses: make([]Response, 0, w.options.Captures)}
	if err := w.start(h); err != nil {
		return 0, err
	}
	w.hosts = append(w.hosts, h)
	w.listeners[address] = h.id
	return h.id, w.err
}

func (w *World) start(h *host) error {
	if w.instance == ^uint32(0) {
		return node.ErrOperation
	}
	w.instance++
	h.instance = w.instance
	h.envelopeRand = newStream(w.seed, uint32(h.id), h.instance, 3)
	env := node.Env{Instance: h.instance, Pool: h.pool, Rand: newStream(w.seed, uint32(h.id), h.instance, 2), Keys: h.keys, Roster: h.roster,
		WallOrigin: time.Unix(wallOriginUnix, 0), StreamWindowCap: w.options.StreamWindowCap, StreamAckDelay: w.options.StreamAckDelay,
		DisableDataCoDel: w.options.DisableDataCoDel}
	loaded := h.store.Load()
	if h.roster != nil && loaded.Err == nil {
		var err error
		if h.roster.Invite != nil {
			h.worker, err = rostersync.NewInvited(h.store.backend, *h.roster.Invite, h.keys)
		} else {
			h.worker, err = rostersync.New(h.store.backend, h.roster.Pins, h.keys)
		}
		if err == nil {
			loaded.Local, err = h.worker.Load()
		}
		if err != nil {
			loaded.Err = err
		} else if loaded.Local != nil {
			env.Policy = loaded.Local.Policy
		}
	}
	h.engine = h.factory(env, loaded)
	if h.engine == nil {
		if h.worker != nil {
			_ = h.worker.Close()
			h.worker = nil
		}
		return ErrConfig
	}
	h.loop = node.NewLoop(&observed{world: w, host: h, engine: h.engine})
	w.record(Entry{At: w.now, Host: h.id, Instance: h.instance, Kind: TraceStart})
	return nil
}

// Restart loads a crashed host's durable state into a new engine instance and
// random-stream domain, restoring both configured listeners. Datagrams already
// in flight can reach the new instance; old process completions cannot.
func (w *World) Restart(id HostID) error {
	h := w.get(id)
	if h == nil || h.engine != nil || w.closed {
		return ErrHost
	}
	var exposed [2]netip.AddrPort
	for i, local := range [2]netip.AddrPort{h.address, h.other} {
		if local.IsValid() {
			address := h.nat[udpFamily(local)]
			if !address.IsValid() {
				address = local
			}
			if w.listeners[address] != 0 {
				return ErrHost
			}
			exposed[i] = address
		}
	}
	if err := w.start(h); err != nil {
		return err
	}
	for _, address := range exposed {
		if address.IsValid() {
			w.listeners[address] = id
		}
	}
	return w.err
}

// Crash removes the host's listeners, queued input and unfinished adapter jobs.
// Durable writes survive even if StorageDone had not reached the engine.
func (w *World) Crash(id HostID) error {
	h := w.live(id)
	if h == nil {
		return ErrHost
	}
	for _, pair := range w.streams {
		if pair.ends[0].host == h || pair.ends[1].host == h {
			w.closeStream(pair)
		}
	}
	w.unlisten(id, h.address)
	w.unlisten(id, h.other)
	for _, a := range h.nat {
		w.unlisten(id, a)
	}
	h.loop.Close()
	h.engine, h.loop = nil, nil
	if h.worker != nil {
		_ = h.worker.Close()
		h.worker = nil
	}
	for rev, snapshot := range h.imports {
		_ = snapshot.Close()
		delete(h.imports, rev)
	}
	h.store.crash()
	clear(h.pending)
	clear(h.counts[:])
	// Already-sent datagrams are not bound to a process instance. They can
	// reach a freshly bound listener after restart; old adapter jobs cannot.
	kept := 0
	for _, e := range w.heap {
		if e.kind != deliverDatagram && e.host == id && e.instance == h.instance {
			e.action.Packet.Buffer.Release()
			e.event.Packet.Buffer.Release()
		} else {
			w.heap[kept] = e
			kept++
		}
	}
	clear(w.heap[kept:])
	w.heap = w.heap[:kept]
	for i := len(w.heap)/2 - 1; i >= 0; i-- {
		w.siftDown(i)
	}
	w.record(Entry{At: w.now, Host: id, Instance: h.instance, Kind: TraceCrash})
	return w.err
}

func (w *World) Now() node.Time { return w.now }
func (w *World) Engine(id HostID) node.Engine {
	if h := w.live(id); h != nil {
		return h.engine
	}
	return nil
}
func (w *World) Store(id HostID) *Store {
	if h := w.get(id); h != nil {
		return h.store
	}
	return nil
}
func (w *World) PoolInUse(id HostID) int {
	if h := w.get(id); h != nil {
		return h.pool.InUse()
	}
	return 0
}
func (w *World) NetworkInUse() int { return w.network.InUse() }
func (w *World) Responses(id HostID) []Response {
	if h := w.get(id); h != nil {
		return h.responses
	}
	return nil
}
func (w *World) Tun(id HostID) []Capture {
	if h := w.get(id); h != nil {
		return h.tun
	}
	return nil
}

// ClearCaptures invalidates the borrowed response/TUN views. No packet lease is
// retained by the virtual TUN writer after an action has been consumed.
func (w *World) ClearCaptures(id HostID) {
	if h := w.get(id); h != nil {
		clear(h.tun)
		h.tun = h.tun[:0]
		clear(h.responses)
		h.responses = h.responses[:0]
	}
}

func (w *World) Control(id HostID, request node.Control) error {
	h := w.live(id)
	if h == nil {
		return ErrHost
	}
	if err := h.loop.PushControl(node.Event{Kind: node.ControlRequest, Control: request}); err != nil {
		w.record(Entry{At: w.now, Host: id, Instance: h.instance, Kind: TraceBusy, Failed: true})
		w.respond(h, Response{At: w.now, ID: request.ID, Err: err})
		return err
	}
	return nil
}

// InjectTun copies data into an owned lease. Full ingress returns ErrBusy;
// PushPacket has already returned the rejected lease to its pool.
func (w *World) InjectTun(id HostID, data []byte) error {
	h := w.live(id)
	if h == nil {
		return ErrHost
	}
	if len(data) > wire.MaxPacket {
		return ErrAction
	}
	b, ok := h.pool.Acquire()
	if !ok {
		return node.ErrBusy
	}
	b = b.Window(0, len(data))
	copy(b.Bytes(), data)
	if !h.loop.PushPacket(node.Event{Kind: node.ReceiveTun, Packet: node.Packet{Buffer: b}}) {
		w.record(Entry{At: w.now, Host: id, Instance: h.instance, Kind: TraceDrop, Code: DropIngressQueue, Size: uint16(len(data))})
		return node.ErrBusy
	}
	return nil
}

// RunUntil includes events at limit. Equal-time adapter events use insertion
// order, in batches of up to 64; after each batch, runnable hosts receive one
// bounded iteration in ascending HostID order.
func (w *World) RunUntil(limit node.Time) error {
	if w.closed || limit < w.now || limit >= node.Never {
		return ErrConfig
	}
	for steps := 0; steps < w.options.MaxSteps; steps++ {
		if w.err != nil {
			return w.err
		}
		next := w.nextTime()
		if next == node.Never || next > limit {
			w.now = limit
			return nil
		}
		w.now = max(w.now, next)
		w.syncStreams()
		for range 64 {
			if len(w.heap) == 0 || w.heap[0].at > w.now {
				break
			}
			w.perform(w.pop())
			if w.err != nil {
				return w.err
			}
		}
		for _, h := range w.hosts {
			if h.engine == nil {
				continue
			}
			if !h.loop.HasWork() && h.engine.NextDeadline() > w.now {
				continue
			}
			w.output = w.output[:0]
			h.loop.Step(func() node.Time { return w.now }, &w.output)
			for i, action := range w.output {
				if err := w.Dispatch(h.id, action); err != nil {
					for _, pending := range w.output[i+1:] {
						pending.Packet.Buffer.Release()
					}
					return err
				}
			}
			clear(w.output)
			w.output = w.output[:0]
		}
		w.syncStreams()
	}
	if w.err != nil {
		return w.err
	}
	if next := w.nextTime(); next == node.Never || next > limit {
		w.now = limit
		return nil
	}
	return ErrSteps
}

func (w *World) nextTime() node.Time {
	next := node.Never
	if len(w.heap) != 0 {
		next = w.heap[0].at
	}
	for _, pair := range w.streams {
		if pair.expires != 0 {
			next = min(next, pair.expires)
		}
	}
	for _, h := range w.hosts {
		if h.engine == nil {
			continue
		}
		if h.loop.HasWork() {
			next = min(next, w.now)
		}
		next = min(next, h.engine.NextDeadline())
	}
	return next
}

// Close stops all hosts and releases both unfinished I/O and in-flight datagrams.
func (w *World) Close() {
	if w.closed {
		return
	}
	for _, h := range w.hosts {
		if h.engine != nil {
			_ = w.Crash(h.id)
		}
	}
	for len(w.heap) != 0 {
		e := w.pop()
		e.action.Packet.Buffer.Release()
		e.event.Packet.Buffer.Release()
	}
	w.closed = true
}

type observed struct {
	world  *World
	host   *host
	engine node.Engine
}

func (o *observed) NextDeadline() node.Time { return o.engine.NextDeadline() }
func (o *observed) Close()                  { o.engine.Close() }
func (o *observed) Handle(now node.Time, ev node.Event, out *[]node.Action) {
	o.world.record(Entry{At: now, Host: o.host.id, Instance: o.host.instance, Kind: TraceEvent,
		Code: uint8(ev.Kind), Op: ev.Op, Size: uint16(ev.Packet.Buffer.Len()), Failed: ev.Err != nil})
	start := len(*out)
	o.engine.Handle(now, ev, out)
	if ev.Kind == node.ControlRequest && ev.Control.Kind == node.ControlRosterImport {
		// Import pins belong to the originating request; callers may reuse
		// control IDs, so an unrelated reply must not release the file.
		for _, a := range (*out)[start:] {
			if a.Kind != node.ReplyControl || a.ControlID != ev.Control.ID {
				continue
			}
			if a.Err != nil {
				if snapshot := o.host.imports[ev.Control.Revision]; snapshot != nil {
					_ = snapshot.Close()
					delete(o.host.imports, ev.Control.Revision)
				}
			}
			break
		}
	}
	if kind, ok := ev.Kind.Operation(); ok {
		if o.host.pending[ev.Op] == kind {
			delete(o.host.pending, ev.Op)
			o.host.counts[kind]--
			if kind == node.StorageOperation {
				o.host.store.finish(ev.Op)
			}
		}
	}
}
