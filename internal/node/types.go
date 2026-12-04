// Package node implements the single-owner event engine. It does not perform
// I/O, read clocks, create goroutines or obtain implicit randomness.
// Adapters pass in TUN packets and transport records as events and perform
// the I/O requested by actions.
//
// Mesh IP traffic uses two independent Noise sessions, even on a direct
// route. The link session protects the routing header on each hop. A relay
// reads that header and seals the frame for the next hop. The IP packet stays
// encrypted under the end-to-end session, which is tied to the endpoint
// identities and can survive changes of route or transport. The destination
// checks addresses and access rights before handing the packet to TUN.
package node

import (
	"errors"
	"io"
	"math"
	"net/netip"
	"time"

	"tam/internal/buffer"
	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

// Time is a nonnegative monotonic timestamp or duration in nanoseconds. The
// engine and its adapters share an origin; sim substitutes a virtual clock.
type Time int64

// Never means no deadline. It is not a valid event timestamp.
const Never Time = math.MaxInt64
const Second Time = 1_000_000_000

// After saturates at Never. Actual event timestamps must be below Never.
func After(now, delay Time) Time {
	if now < 0 || delay < 0 || now >= Never || delay >= Never-now {
		return Never
	}
	return now + delay
}

// OpID identifies an asynchronous adapter operation. Instance distinguishes
// engine incarnations so a late completion cannot affect a restarted engine.
// Operations allocates Seq from 1 across all operation kinds, without reuse or
// wraparound within an instance.
type OpID struct {
	Instance uint32 // Nonzero; must change when restarting an engine in the same adapter environment.
	Seq      uint64
}

// Env supplies the engine's external resources. Rand is a CSPRNG in Linux and
// a deterministic stream in sim. All engine randomness, including Noise
// ephemerals, indices, tokens and padding, comes from this reader. It continues
// across attempts and layers; resetting it would reuse cryptographic inputs.
type Env struct {
	Rand io.Reader
	Pool *buffer.Pool // Session-enabled nodes require slots of at least wire.MaxLinkMessage bytes.
	// AdapterReserve is the number of pool slots kept outside the engine's
	// internal DATA queues for adapter ingress/egress queues and in-flight I/O.
	// Zero uses the default reserve sized for PacketCapacity.
	AdapterReserve int
	Instance       uint32
	// WallOrigin binds Time(0) to UTC for signed endpoint expiration times.
	WallOrigin time.Time
	// WallNow gives status reports elapsed time across suspend and the current
	// UTC clock for permit expiry. Simulations use WallOrigin and engine time.
	WallNow func() time.Time
	// StreamWindowCap overrides the default maximum for controlled comparisons.
	StreamWindowCap uint64
	// StreamAckDelay overrides the default coalescing delay in controlled tests.
	StreamAckDelay Time
	// DisableDataCoDel compares the same scheduler with tail drop only.
	DisableDataCoDel bool
	// TransitMaxMbps limits all forwarded DATA to this many decimal megabits
	// per second, measured in link-message bytes. Zero disables shaping.
	TransitMaxMbps uint32
	// Keys are borrowed for the engine's lifetime. The owner keeps the key
	// context open. Policy supplies the initial immutable snapshot when Roster
	// is nil; with neither snapshot nor Roster, only boot/storage control runs.
	Keys   *keys.Node
	Policy *Policy
	// Roster enables durable roster acceptance and exchange. The adapter loads
	// Local from the exact durable Target before constructing the engine.
	Roster *RosterConfig
	// IPv4Routes supplies the applied local routes. The engine copies the slice
	// and checks each binding against the current roster before using it.
	IPv4Routes []IPv4Route
	// VPN is the applied local mode and the identity selected for the default exit.
	VPN VPNSettings
	// IPv4Exit enables the adapter's IPv4 forwarding path. Forwarding also
	// requires an enabled exit service and a current grant for the caller.
	IPv4Exit bool
	// IPv6Exit enables the adapter's IPv6 forwarding path. Forwarding also
	// requires Exit and ExitIPv6 in the signed roster and a current Exit grant.
	IPv6Exit bool
	// SOCKS enables the adapter's TCP service on the IPv6 service addresses.
	SOCKS bool
	// StatusIssues adds adapter failures to an on-demand health report. It
	// runs on the engine owner and reads the adapter's current state.
	StatusIssues func(*Status)
}

type RosterConfig struct {
	Pins      roster.Service
	Limits    roster.Limits
	Anchor    roster.Revision   // First invitation's anchor, if different from the current one.
	Invite    *join.Invite      // Verified, durable invitation. Used until the first target is saved.
	JoinBinds [2]netip.AddrPort // Local UDP binds while joining, IPv4 then IPv6.
}

// Policy is an authenticated local session snapshot. Installation updates
// session admission; DATA readiness and durable acceptance are managed
// separately. Its slices remain immutable while an engine or adapter uses it.
type Policy = rostersync.Policy

// LoadedState is read by the storage adapter before New. Local is opened from
// exactly Target, including an own-view error if the container is valid but the
// node cannot participate. Err reports failure to load/authenticate the state.
type LoadedState struct {
	BootEpoch     uint64
	Err           error
	Target        roster.Revision
	PolicyPending bool
	Local         *rostersync.Local
	Branches      *roster.Branches
}

// Records is an immutable snapshot passed to Persist. Its durable replacement
// must be visible atomically when the next engine instance loads state.
type Records struct {
	BootEpoch     uint64
	Target        roster.Revision
	PolicyPending bool
	Branches      *roster.Branches
}

type Revision = roster.Revision

type EventKind uint8

const (
	Tick EventKind = iota + 1
	StorageDone
	PolicyDone
	SendDone
	ReceiveUDP
	ReceiveTun
	ControlRequest
	PolicyChanged
	NetworkChanged
	RosterDone
	KernelLost // Adapter detected missing or changed application filters.
	ReceiveStream
	StreamsChanged // One or more sockets closed. The connection handles carry their state.
	NetworkResumed // The host woke from sleep. Revalidate paths even if addresses stayed the same.
	TrafficDone
)

// Packet transfers one buffer lease with its event or action. A zero Local on
// Send lets the adapter choose a listener matching Remote's IP family.
type Packet struct {
	Buffer buffer.Buffer
	Local  netip.AddrPort // Receiving listener; optional source listener for Send.
	Remote netip.AddrPort // Source for ReceiveUDP; destination for Send.
	Stream *Stream        // Non-nil for one received or outgoing stream record.
}

type ControlKind uint8

const (
	ControlStatus ControlKind = iota + 1
	// ControlConnect requests a peer link for local work. It does not grant
	// permission; the view must admit UDP and a directory or verified address
	// must be available.
	ControlConnect
	ControlPing          // E2E ECHO; completes asynchronously through ReplyControl.
	ControlCancel        // Cancels the pending diagnostic identified by ID.
	ControlRosterImport  // Verify and accept an already staged, signed document.
	ControlPeerRoster    // Check an authenticated peer's advertised revision.
	ControlAccess        // Read effective local application rights.
	ControlBootstrap     // Temporarily dial a listener after approving its admission.
	ControlRefreshRoster // Probe connected peers before reserving an administrative edit.
	ControlRoute         // Ask Peer for its current route to RouteTarget.
	ControlRoutePlan     // Read the local route and two LSA estimates for Name.
	ControlTopology      // Read the accepted LSA topology, atomic route choices, and optional peer candidates.
	ControlIPv4RouteAdd
	ControlIPv4RouteDel
	ControlMeshTarget // Resolve a visible application target and optional TCP grant.
	ControlNodeList   // Read the local name directory and mesh addresses.
	ControlExitUse
	ControlVPNOn
	ControlVPNOff
	ControlHealth // Ask Peer for a brief report using the administrator's permit.
)

type Control struct {
	ID          uint64
	Kind        ControlKind
	Peer        uint8
	Name        string                      // Optional known name or numeric NodeID for status and ping.
	Size        uint16                      // ControlPing: 0 or 64 for short ECHO, 1280 for full ECHO.
	RouteTarget uint8                       // ControlRoute: destination being checked at Peer.
	Deadline    Time                        // Optional absolute deadline for ping or for starting a roster edit.
	Revision    roster.Revision             // Staged document for import, or approved revision for bootstrap.
	Base        roster.Revision             // ControlRosterImport: optional expected target for a local edit.
	Resolve     *roster.Branches            // Expected conflicts for a local resolution.
	Archive     *rostersync.ArchiveConflict // Verified multi-head import, with Base as the installed target.
	Since       Time                        // ControlRefreshRoster: count replies to probes sent since this time.
	Wait        bool                        // ControlRosterImport: wait for durable acceptance or an error.
	PeerKey     roster.Key                  // Expected link key for peer proof or bootstrap.
	Prefix      netip.Prefix                // Explicit IPv4 route to add or remove.
	Port        uint16                      // ControlMeshTarget: TCP port to check, or zero for lookup only.
	Health      *wire.HealthPermit
}

// Event delivers input to the engine. Kind determines which fields are used:
//   - Tick has no payload.
//   - StorageDone, PolicyDone and SendDone carry Op and Err.
//   - PolicyDone also echoes the requested Revision.
//   - SendDone carries At on success, even if delivery to the peer later fails.
//   - ReceiveUDP and ReceiveTun transfer Packet to Handle, including on a drop.
//   - ControlRequest carries Control.
//   - PolicyChanged installs an accepted snapshot in session-only engines;
//     durable engines receive updates through ROSTER or ControlRosterImport.
//   - RosterDone carries the matching worker Result and Err.
type Event struct {
	Kind EventKind
	Op   OpID
	// At is set on successful SendDone. The adapter samples time immediately
	// before the successful kernel write; retries take a fresh timestamp.
	// Completion delivery and event handling may happen later. ReceiveUDP may
	// also supply its arrival time here; zero uses the event handling time.
	At       Time
	Err      error
	Revision Revision
	Packet   Packet
	Control  Control
	Policy   *Policy                 // PolicyChanged: an accepted snapshot; nil disables participation.
	Roster   *rostersync.Result      // RosterDone: bounded worker result; nil means an empty result.
	Traffic  []wire.InterfaceTraffic // TrafficDone: a snapshot of default-route interfaces.
}

type ActionKind uint8

const (
	Persist ActionKind = iota + 1
	ApplyPolicy
	Send
	WriteTun
	ReplyControl
	RosterWork
	ReadInterfaceTraffic
)

// Action transfers work to an adapter:
//   - Persist writes Records and returns StorageDone after durable storage.
//   - ApplyPolicy applies the rostersync.PolicyChange in Target and removes
//     affected conntrack. PolicyDone acknowledges the TUN write barrier.
//     For a RouteChange it also acknowledges the read fence for affected
//     requests. Writes for independent flows can continue during a route edit.
//   - Send writes Packet and returns SendDone only when Report is set.
//   - WriteTun writes Packet without a completion.
//   - ReplyControl returns Status or Echo, and Err, for ControlID.
//   - RosterWork transfers its Request to a serialized file worker and returns
//     RosterDone. The worker lives until all dispatched jobs finish or the
//     adapter environment closes; cancellation cannot close a file in use.
//   - ReadInterfaceTraffic samples the kernel counters for an authorized
//     report. TrafficDone carries a snapshot, or an empty slice on failure.
//
// Operations with completions carry Op and produce exactly one result, even on
// error. Send and WriteTun transfer buffer ownership to the adapter, which
// releases the buffer after writing or dropping it. The engine must not retain
// or change a transferred packet or target snapshot.
type Action struct {
	Kind             ActionKind
	udpMaskData      bool
	Op               OpID
	Records          Records
	Revision         Revision
	Target           any              // Immutable snapshot of the requested adapter state.
	ResetConnections bool             // ApplyPolicy: discard all tam-owned conntrack entries during recovery.
	RouteChange      *IPv4RouteChange // ApplyPolicy: an explicit route edit, serialized with roster changes.
	VPNChange        *VPNSettings     // ApplyPolicy: new local VPN settings.
	TransportIPv4    []netip.Addr     // ApplyPolicy: current outer IPv4 paths for route preflight.
	Packet           Packet
	Report           bool               // Send: request a completion to start a handshake/probe timer.
	UDPSeal          *envelope.Datagram // Send: codec selected by the engine for this datagram.
	// Expires bounds actual Send writes, including adapter queueing. Zero has
	// no limit; at or after Expires the adapter drops with ErrExpired instead.
	Expires    Time
	ControlID  uint64
	Status     Status
	Peers      []PeerStatus      // ControlStatus: current peers, or the single requested peer.
	IPv4Routes []IPv4RouteStatus // ControlStatus: configured routes and pending local edits.
	VPN        VPNStatus         // ControlStatus: local VPN settings and exit availability.
	Err        error
	Echo       EchoResult
	Roster     rostersync.Request
}

type Phase uint8

const (
	Starting Phase = iota + 1
	WaitingStorage
	BootReady // BootEpoch acknowledged; does not imply network/session readiness.
	Failed
	Closed
)

type Counters struct {
	NotReady            uint64
	NoSession           uint64
	InvalidEvent        uint64
	IgnoredCompletion   uint64
	InvalidPacket       uint64
	Denied              uint64
	Authentication      uint64
	Replay              uint64
	Budget              uint64
	NoBuffer            uint64
	Random              uint64
	Timeout             uint64
	InvalidIP           uint64
	NoRoute             uint64
	QueueFull           uint64
	QueueExpired        uint64
	QueueCoDel          uint64
	DataSent            uint64
	DataReceived        uint64
	PolicyPaused        uint64
	StreamBytesSent     uint64 // Accounted inner bytes admitted to stream writers.
	StreamBytesAcked    uint64 // Admitted bytes confirmed by the immediate peer.
	StreamBytesReceived uint64 // Bytes authenticated before operation-level checks.
}

type Status struct {
	Phase          Phase
	BootEpoch      uint64
	WaitingSince   Time
	Pending        int
	Err            error
	Counters       Counters
	Links          int
	UsableLinks    int
	PendingLinks   int
	SessionErr     error
	NetworkErr     error // Mesh transport listener error.
	LocalProxyErr  error
	MeshProxyErr   error
	MobileErr      error
	DNSErr         error
	SystemDNS      string
	ExitDNSWarning string
	E2ESessions    int
	PendingE2E     int
	QueuedPackets  int
	QueuedBytes    int
	Accepted       roster.Revision
	Target         roster.Revision
	PolicyPending  bool
	DataReady      bool
	PolicyErr      error
	ViewErr        error
	ModuleErr      error
	RosterErr      error
	Branches       *roster.Branches
	EditErr        error // A known conflict can block an edit before its branch set is saved.
}

var (
	ErrIPv4Route      = errors.New("node: invalid explicit IPv4 route")
	ErrIPv4RouteLimit = errors.New("node: explicit IPv4 route limit exceeded")
	ErrVPNExit        = errors.New("node: select an available exit before enabling VPN")
	ErrVPNDNS         = errors.New("node: system DNS setup did not complete")
	// The adapter refused an edit before saving intent or changing the kernel.
	ErrRoutePreflight  = errors.New("node: route preflight failed")
	ErrEnvironment     = errors.New("node: invalid instance, randomness source or packet buffer pool")
	ErrEpoch           = errors.New("node: boot epoch exhausted")
	ErrBusy            = errors.New("node: busy")
	ErrBaseChanged     = errors.New("node: roster base changed")
	ErrClosed          = errors.New("node: closed")
	ErrUnsupported     = errors.New("node: unsupported operation")
	ErrExitDNSUpstream = errors.New("node: internet exit DNS has no upstream")
	ErrPolicy          = errors.New("node: unusable local policy or session admission")
	ErrUnknownPeer     = errors.New("node: peer is not in the local view")
	ErrIndex           = errors.New("node: unable to allocate a unique receive index")
	ErrTimeout         = errors.New("node: deadline exceeded")
	ErrRandomness      = errors.New("node: randomness source failed")
	ErrExpired         = errors.New("node: packet send lifetime expired")
)

// ErrDatagramTooLarge reports a UDP send rejected because of the packet size.
var ErrDatagramTooLarge = errors.New("node: datagram too large for the transport")
