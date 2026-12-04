// Package ctl implements the local, versioned control protocol. JSON frames
// start with a four-byte little-endian length. A reserved edit uses two
// exchanges on one stream. The client ends an import or publication by
// closing its write side after the bundle.
package ctl

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/join"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
	"tam/internal/wire"
)

const (
	Version        = 1
	DefaultSocket  = "/run/tam/control.sock"
	MaxTargetBytes = 63
	MaxPingTimeout = 30 * time.Second
	ImportTimeout  = 2 * time.Minute
	maxRequest     = 4 << 10
	// Status can include a quota counter for every member and limit type.
	maxResponse = 128 << 10
)

const (
	ExitOK = iota
	ExitLocal
	ExitUsage
	ExitDenied
	ExitNetwork
	ExitPartial
)

const (
	StatusOp     = "status"
	PingOp       = "ping"
	RouteOp      = "route"
	HealthOp     = "health"
	RoutePlanOp  = "route_plan"
	TopologyOp   = "topology"
	ImportOp     = "roster_import"
	ExportOp     = "roster_export"
	ReserveOp    = "roster_reserve"
	ResolveOp    = "roster_resolve"
	PublishOp    = "roster_publish"
	SnapshotOp   = "roster_snapshot"
	PeerRosterOp = "peer_roster"
	BootstrapOp  = "peer_bootstrap"
	DeliverOp    = "join_deliver"
	AccessOp     = "local_access"
	RouteAddOp   = "ipv4_route_add"
	RouteDelOp   = "ipv4_route_del"
	ExitUseOp    = "exit_use"
	VPNOnOp      = "vpn_on"
	VPNOffOp     = "vpn_off"
	MeshTargetOp = "mesh_target"
	NodeListOp   = "node_list"
)

const RouteEditTimeout = 30 * time.Second

// One copy of the port sets within the default 16K interval budget plus
// names, rights and grant references for at most 253 peers.
const maxAccessResponse = 1 << 20

// Worst-case dense LSA graph across 254 members fits well under 4 MiB in JSON.
const maxTopologyResponse = 4 << 20

var (
	errFrame         = errors.New("ctl: invalid frame")
	errUnavailable   = errors.New("ctl: unavailable socket")
	errControlSocket = errors.New("ctl: local control socket access denied")
)

// InvitationDelivery asks the daemon to deliver a signed invitation to the
// address inside it. The one-time secret protects the UDP exchange.
type InvitationDelivery struct {
	Text   []byte   `json:"text"`
	Secret [32]byte `json:"secret"`
}

type Request struct {
	Version     int                 `json:"schema_version"`
	Op          string              `json:"op"`
	Target      string              `json:"target,omitempty"`
	Size        uint16              `json:"size,omitempty"`
	Port        uint16              `json:"port,omitempty"`
	Destination uint8               `json:"destination,omitempty"` // RouteOp: target of the request sent to Target.
	Timeout     int64               `json:"timeout_ms,omitempty"`
	Base        *Revision           `json:"base,omitempty"` // Expected roster revision for edits, bootstrap, or health.
	PeerKey     *roster.Key         `json:"peer_key,omitempty"`
	Prefix      netip.Prefix        `json:"prefix,omitzero"`
	Health      *wire.HealthPermit  `json:"health_permit,omitempty"`
	Delivery    *InvitationDelivery `json:"delivery,omitempty"`
}

func (r Request) valid() bool {
	checkPeer := r.Op == PeerRosterOp || r.Op == BootstrapOp
	editRoute := r.Op == RouteAddOp || r.Op == RouteDelOp
	if r.Version != Version || len(r.Target) > MaxTargetBytes ||
		r.Op != PublishOp && r.Op != HealthOp && !checkPeer && r.Base != nil || !checkPeer && r.PeerKey != nil ||
		r.Op != RouteOp && r.Destination != 0 || r.Op != MeshTargetOp && r.Port != 0 || editRoute != r.Prefix.IsValid() ||
		(r.Op == HealthOp) != (r.Health != nil) ||
		(r.Op == DeliverOp) != (r.Delivery != nil) {
		return false
	}
	switch r.Op {
	case StatusOp, TopologyOp:
		return r.Size == 0 && r.Timeout == 0
	case PingOp:
		return r.Target != "" && (r.Size == 0 || r.Size == 64 || r.Size == 1280) && r.Timeout >= 0 && r.Timeout <= MaxPingTimeout.Milliseconds()
	case RouteOp:
		return r.Target != "" && r.Destination > 0 && r.Destination < 255 && r.Size == 0 &&
			r.Timeout >= 0 && r.Timeout <= MaxPingTimeout.Milliseconds()
	case HealthOp:
		return r.Target != "" && r.Base != nil && r.Size == 0 && r.Timeout > 0 && r.Timeout <= MaxPingTimeout.Milliseconds()
	case RoutePlanOp, ExitUseOp, MeshTargetOp:
		return r.Target != "" && r.Size == 0 && r.Timeout == 0
	case VPNOnOp:
		return r.Size == 0 && r.Timeout == 0
	case VPNOffOp:
		return r.Target == "" && r.Size == 0 && r.Timeout == 0
	case RouteAddOp, RouteDelOp:
		return (r.Op == RouteAddOp) == (r.Target != "") && r.Size == 0 && r.Timeout == 0 &&
			r.Prefix.Addr().Is4() && r.Prefix.Bits() > 0 && r.Prefix == r.Prefix.Masked()
	case ImportOp, ExportOp, ReserveOp, ResolveOp, SnapshotOp, AccessOp, NodeListOp:
		return r.Target == "" && r.Size == 0 && r.Timeout == 0
	case PublishOp:
		return r.Target == "" && r.Size == 0 && r.Timeout == 0 && r.Base != nil
	case PeerRosterOp, BootstrapOp:
		return r.Target != "" && r.Size == 0 && r.Timeout == 0 && r.Base != nil && r.PeerKey != nil
	case DeliverOp:
		return r.Target == "" && r.Size == 0 && r.Timeout == 0 && len(r.Delivery.Text) > 0 &&
			len(r.Delivery.Text) <= join.MaxInviteText && r.Delivery.Secret != ([32]byte{})
	default:
		return false
	}
}

// Problem contains a stable code and a safe summary. Raw I/O errors can
// contain state paths or endpoint addresses and do not cross the socket.
type Problem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Exit    int    `json:"exit_code"`
}

func problem(code, message string, exit int) *Problem {
	return &Problem{Code: code, Message: message, Exit: exit}
}

func Classify(err error) *Problem {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errControlSocket):
		return problem("access_denied", "Cannot access the local tam daemon. Check that this session has the control group (tam-control by default).", ExitDenied)
	case errors.Is(err, fs.ErrPermission):
		return problem("access_denied", "Access denied", ExitDenied)
	case errors.Is(err, node.ErrUnknownPeer):
		return problem("unknown_peer", "Peer is not in the local view", ExitDenied)
	case errors.Is(err, node.ErrIPv4Route):
		return problem("invalid_ipv4_route", "Expected a canonical, non-default IPv4 prefix with public addresses and no mesh overlap", ExitUsage)
	case errors.Is(err, node.ErrIPv4RouteLimit):
		return problem("ipv4_route_limit", fmt.Sprintf("The limit of %d explicit IPv4 routes was reached", node.MaxIPv4Routes), ExitLocal)
	case errors.Is(err, node.ErrExitDNSUpstream):
		return problem("no_exit_dns_upstream", "External DNS has no usable upstream. Set --proxy-dns to choose one.", ExitLocal)
	case errors.Is(err, node.ErrVPNExit):
		return problem("vpn_exit_required", "Choose a permitted remote exit with tam exit use PEER or tam vpn on --exit PEER", ExitUsage)
	case errors.Is(err, node.ErrVPNDNS):
		return problem("vpn_dns_setup", "VPN settings were applied, but system DNS setup is incomplete. See tam vpn status.", ExitPartial)
	case errors.Is(err, node.ErrPolicy):
		return problem("policy_denied", "The local policy or session admission does not permit this operation", ExitDenied)
	case errors.Is(err, node.ErrBusy):
		return problem("busy", "The daemon is busy", ExitLocal)
	case errors.Is(err, node.ErrBaseChanged):
		return problem("base_changed", "The roster base changed", ExitLocal)
	case errors.Is(err, node.ErrClosed), errors.Is(err, context.Canceled), errors.Is(err, errUnavailable):
		return problem("unavailable", "Cannot reach the local tam daemon", ExitLocal)
	case errors.Is(err, node.ErrTimeout), errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return problem("timeout", "The operation timed out", ExitNetwork)
	case errors.Is(err, roster.ErrNetwork):
		return problem("wrong_network", "The roster belongs to another network", ExitDenied)
	case errors.Is(err, roster.ErrHistory):
		return problem("roster_history", "The roster history is incomplete or incompatible", ExitDenied)
	case errors.Is(err, roster.ErrConflict):
		return problem("roster_conflict", "Conflicting roster branches need to be resolved", ExitDenied)
	case errors.Is(err, roster.ErrNoConflict):
		return problem("no_roster_conflict", "There is no active roster conflict", ExitLocal)
	case errors.Is(err, roster.ErrBranchLimit):
		return problem("roster_branch_limit", "The roster conflict branch limit was reached", ExitLocal)
	case errors.Is(err, storage.ErrHistoryLimit):
		return problem("roster_history_limit", "The signed roster history is full", ExitLocal)
	case errors.Is(err, storage.ErrLimit):
		return problem("roster_resource_limit", "The operation exceeds a local roster resource limit", ExitLocal)
	case errors.Is(err, roster.ErrSignature), errors.Is(err, roster.ErrHash):
		return problem("roster_authentication", "Roster authentication failed", ExitDenied)
	case errors.Is(err, rostersync.ErrImport), errors.Is(err, roster.ErrValue), errors.Is(err, roster.ErrSize), errors.Is(err, roster.ErrVersion):
		return problem("invalid_roster", "The roster bundle is invalid or exceeds a format limit", ExitLocal)
	case errors.Is(err, rostersync.ErrRevoked):
		return problem("revoked", "The local identity is no longer a member", ExitDenied)
	case errors.Is(err, netpolicy.ErrConflict):
		if conflict, ok := errors.AsType[*netpolicy.KernelConflict](err); ok {
			return problem("kernel_conflict", conflict.Error(), ExitLocal)
		}
		return problem("kernel_conflict", "A mesh interface, route or filter conflicts with the configuration", ExitLocal)
	case errors.Is(err, netpolicy.ErrChanged):
		if route, ok := errors.AsType[*netpolicy.RouteUnavailable](err); ok {
			return problem("route_unavailable", route.Error(), ExitLocal)
		}
		if err != netpolicy.ErrChanged {
			return problem("kernel_changed", err.Error(), ExitLocal)
		}
		return problem("kernel_changed", "Kernel configuration changed during verification", ExitLocal)
	case errors.Is(err, unix.EADDRINUSE):
		if listener, ok := errors.AsType[*net.OpError](err); ok && listener.Op == "listen" && listener.Addr != nil && errors.Is(listener, unix.EADDRINUSE) {
			message := fmt.Sprintf("%s %s is already in use", strings.ToUpper(listener.Addr.Network()), listener.Addr)
			return problem("address_in_use", message, ExitLocal)
		}
		return problem("address_in_use", "The configured address is already in use", ExitLocal)
	case errors.Is(err, unix.EMSGSIZE):
		return problem("message_too_large", "The kernel rejected an oversized message", ExitLocal)
	case errors.Is(err, unix.ENOSPC):
		return problem("no_space", "The state filesystem is full", ExitLocal)
	default:
		return problem("local_failure", "A local operation failed", ExitLocal)
	}
}

// Revision is the public JSON representation of a roster revision.
type Revision struct {
	Version uint64 `json:"version"`
	Hash    string `json:"hash,omitempty"`
}

func revision(r roster.Revision) Revision {
	if r.Version == 0 {
		return Revision{}
	}
	return Revision{Version: r.Version, Hash: hex.EncodeToString(r.Hash[:])}
}

type Status struct {
	State               string          `json:"state"`
	NodeID              uint8           `json:"node_id"`
	BootEpoch           uint64          `json:"boot_epoch"`
	DataReady           bool            `json:"data_ready"`
	Accepted            Revision        `json:"accepted"`
	Target              Revision        `json:"target"`
	PolicyPending       bool            `json:"policy_pending"`
	UsableLinks         int             `json:"usable_links"`
	E2ESessions         int             `json:"e2e_sessions"`
	QueuePackets        int             `json:"queued_packets"`
	DataSent            uint64          `json:"data_sent"`
	DataReceived        uint64          `json:"data_received"`
	StreamBytesSent     uint64          `json:"stream_bytes_sent,omitzero"`
	StreamBytesAcked    uint64          `json:"stream_bytes_acked,omitzero"`
	StreamBytesReceived uint64          `json:"stream_bytes_received,omitzero"`
	Peers               []Peer          `json:"peers"`
	Issues              []Issue         `json:"issues"`
	SystemDNS           string          `json:"system_dns,omitempty"`
	ExitDNSWarning      string          `json:"exit_dns_warning,omitempty"`
	Branches            []Revision      `json:"roster_branches,omitempty"`
	Overflow            *Revision       `json:"roster_branch_overflow,omitempty"`
	IPv4Routes          []IPv4Route     `json:"ipv4_routes,omitempty"`
	CurrentExit         *ExitStatus     `json:"current_exit,omitempty"`
	VPN                 *VPNStatus      `json:"vpn,omitempty"`
	ExitBandwidth       *ExitBandwidth  `json:"exit_bandwidth,omitempty"`
	ExitRejections      []ExitRejection `json:"exit_rejections,omitempty"`
}

type ExitBandwidth struct {
	EffectiveMbps uint32 `json:"effective_mbps"`
	RosterMbps    uint32 `json:"roster_mbps"`
	LocalMbps     uint32 `json:"local_mbps"`
}

type ExitRejection struct {
	NodeID  uint8  `json:"node_id"`
	Reason  string `json:"reason"`
	Packets uint64 `json:"packets"`
}

type ExitStatus struct {
	NodeID uint8  `json:"node_id"`
	Name   string `json:"name,omitempty"`
	State  string `json:"state"`
}

type VPNStatus struct {
	On       bool        `json:"on"`
	Applying bool        `json:"applying"`
	IPv6     bool        `json:"ipv6,omitzero"`
	Exit     *ExitStatus `json:"exit,omitempty"`
}

type IPv4Route struct {
	Prefix  netip.Prefix `json:"prefix"`
	Via     uint8        `json:"via_node_id,omitempty"`
	ViaName string       `json:"via_name,omitempty"`
	State   string       `json:"state"`
}

type Peer struct {
	ID                 uint8                     `json:"node_id"`
	Name               string                    `json:"name,omitempty"`
	Self               bool                      `json:"self,omitempty"`
	Functions          roster.Functions          `json:"functions,omitzero"`
	IPv4               netip.Addr                `json:"ipv4,omitzero"`
	IPv6               netip.Addr                `json:"ipv6,omitzero"`
	NextHop            uint8                     `json:"next_hop,omitzero"`
	UsableLinks        int                       `json:"usable_links"`
	E2EReady           bool                      `json:"e2e_ready"`
	LastSeenMS         *int64                    `json:"last_seen_ms,omitempty"`
	TransportAddresses []node.TransportAddresses `json:"transport_addresses,omitempty"`
}

type Issue struct {
	Component string `json:"component"`
	Code      string `json:"code"`
	Message   string `json:"message"`
}

func status(a node.Action, self uint8) *Status {
	s := a.Status
	v := &Status{State: "unknown", NodeID: self, BootEpoch: s.BootEpoch, DataReady: s.DataReady, Accepted: revision(s.Accepted), Target: revision(s.Target), PolicyPending: s.PolicyPending,
		UsableLinks: s.UsableLinks, E2ESessions: s.E2ESessions, QueuePackets: s.QueuedPackets, DataSent: s.Counters.DataSent, DataReceived: s.Counters.DataReceived,
		StreamBytesSent: s.Counters.StreamBytesSent, StreamBytesAcked: s.Counters.StreamBytesAcked, StreamBytesReceived: s.Counters.StreamBytesReceived,
		Peers: make([]Peer, 0, len(a.Peers)), Issues: make([]Issue, 0), SystemDNS: s.SystemDNS, ExitDNSWarning: s.ExitDNSWarning}
	for _, p := range a.Peers {
		peer := Peer{ID: p.ID, Name: p.Name, Self: p.Self, Functions: p.Functions,
			IPv4: p.IPv4, IPv6: p.IPv6, NextHop: p.NextHop, UsableLinks: p.UsableLinks, E2EReady: p.E2EReady,
			TransportAddresses: p.TransportAddresses}
		if p.LastReplyAge > 0 {
			age := time.Duration(p.LastReplyAge).Milliseconds()
			peer.LastSeenMS = &age
		}
		v.Peers = append(v.Peers, peer)
	}
	for _, r := range a.IPv4Routes {
		v.IPv4Routes = append(v.IPv4Routes, IPv4Route{Prefix: r.Prefix, Via: r.Via, ViaName: r.ViaName, State: r.State})
	}
	for _, issue := range []struct {
		component string
		err       error
	}{{"engine", s.Err}, {"policy", s.PolicyErr}, {"view", s.ViewErr}, {"network", s.NetworkErr},
		{"local_proxy", s.LocalProxyErr}, {"mesh_proxy", s.MeshProxyErr}, {"dns", s.DNSErr},
		{"module", s.ModuleErr}, {"roster", s.RosterErr}, {"roster", s.EditErr}, {"session", s.SessionErr}} {
		if p := Classify(issue.err); p != nil {
			v.Issues = append(v.Issues, Issue{Component: issue.component, Code: p.Code, Message: p.Message})
		}
	}
	if s.MobileErr != nil {
		v.Issues = append(v.Issues, Issue{Component: "mobile", Code: "mobile_listener", Message: s.MobileErr.Error()})
	}
	if s.Branches != nil {
		for _, tip := range s.Branches.Tips {
			v.Branches = append(v.Branches, revision(tip))
		}
		if s.Branches.Overflow.Version != 0 {
			overflow := revision(s.Branches.Overflow)
			v.Overflow = &overflow
		}
	}
	// State describes mesh readiness. Auxiliary service failures are reported
	// in Issues even when the mesh can carry traffic.
	switch {
	case s.Err != nil || s.PolicyErr != nil || s.ViewErr != nil || s.NetworkErr != nil:
		v.State = "error"
	case s.DataReady:
		v.State = "ready"
	case s.Phase == node.Starting || s.Phase == node.WaitingStorage || s.Phase == node.BootReady:
		v.State = "pending"
	}
	return v
}

type Echo struct {
	Peer            uint8    `json:"node_id"`
	Size            uint16   `json:"size"`
	RTT             int64    `json:"rtt_ns"`
	SessionWait     int64    `json:"session_wait_ns"`
	BudgetWait      int64    `json:"budget_wait_ns"`
	FirstHop        uint8    `json:"first_hop"`
	Transport       uint8    `json:"transport"`
	ReturnFirstHop  uint8    `json:"return_first_hop"`
	ReturnTransport uint8    `json:"return_transport"`
	Revision        Revision `json:"revision"`
}

func echo(e node.EchoResult) *Echo {
	return &Echo{Peer: e.Peer, Size: e.Size, RTT: int64(e.RTT), SessionWait: int64(e.SessionWait), BudgetWait: int64(e.BudgetWait), FirstHop: e.FirstHop, Transport: e.Transport,
		ReturnFirstHop: e.ReturnFirstHop, ReturnTransport: e.ReturnTransport, Revision: revision(e.Revision)}
}

type Route struct {
	Destination     uint8    `json:"destination"`
	NextHop         uint8    `json:"next_hop"`
	Transport       uint8    `json:"transport,omitempty"`
	Relay           bool     `json:"relay"`
	Generation      uint64   `json:"generation"`
	Revision        Revision `json:"revision"`
	CostMS          uint16   `json:"cost_ms,omitempty"`
	MTU             uint8    `json:"mtu_state"`
	MTUSize         uint16   `json:"mtu_size,omitempty"`
	RTTMicroseconds uint32   `json:"rtt_us,omitempty"`
	RTTAgeMS        uint32   `json:"rtt_age_ms,omitempty"`
	MTUAgeMS        uint32   `json:"mtu_age_ms,omitempty"`
}

func route(r wire.RouteReport) Route {
	return Route{Destination: r.Target, NextHop: r.NextHop, Transport: r.Transport, Relay: r.Relay, Generation: r.Generation,
		Revision: revision(roster.Revision{Version: r.RosterVersion, Hash: r.RosterHash}), CostMS: r.CostMS, MTU: r.MTU,
		MTUSize: r.MTUSize, RTTMicroseconds: r.RTTMicroseconds, RTTAgeMS: r.RTTAgeMS, MTUAgeMS: r.MTUAgeMS}
}

type RoutePlan struct {
	Self       uint8                  `json:"self"`
	Local      Route                  `json:"local"`
	Forward    [256]uint8             `json:"forward"`
	Backward   [256]uint8             `json:"backward"`
	Visible    [256]bool              `json:"visible"`
	Relays     [256]bool              `json:"relays"`
	Candidates []node.CandidateStatus `json:"candidates,omitempty"`
}

type TopologyNode struct {
	ID       uint8               `json:"node_id"`
	Relay    bool                `json:"relay,omitzero"`
	HasLSA   bool                `json:"has_lsa,omitzero"`
	Revision Revision            `json:"revision"`
	Links    []node.TopologyLink `json:"links,omitempty"`
}

type Topology struct {
	Self       uint8                  `json:"self"`
	Revision   Revision               `json:"revision"`
	Nodes      []TopologyNode         `json:"nodes"`
	Routes     []node.TopologyRoute   `json:"routes,omitempty"`
	Candidates []node.CandidateStatus `json:"candidates,omitempty"`
}

func topology(s *node.TopologySnapshot) *Topology {
	nodes := make([]TopologyNode, 0, len(s.Nodes))
	for _, entry := range s.Nodes {
		nodes = append(nodes, TopologyNode{
			ID:       entry.NodeID,
			Relay:    entry.Relay,
			HasLSA:   entry.HasLSA,
			Revision: revision(entry.Revision),
			Links:    entry.Links,
		})
	}
	return &Topology{
		Self:       s.Self,
		Revision:   revision(s.Revision),
		Nodes:      nodes,
		Routes:     s.Routes,
		Candidates: s.Candidates,
	}
}

type Response struct {
	Version       int                `json:"schema_version"`
	Status        *Status            `json:"status,omitempty"`
	Echo          *Echo              `json:"echo,omitempty"`
	Route         *Route             `json:"route,omitempty"`
	Health        *wire.HealthReport `json:"health,omitempty"`
	RoutePlan     *RoutePlan         `json:"route_plan,omitempty"`
	Topology      *Topology          `json:"topology,omitempty"`
	Revision      *Revision          `json:"revision,omitempty"`
	SnapshotBytes int64              `json:"snapshot_bytes,omitzero"` // Raw document bytes follow a successful reservation.
	Parents       []Revision         `json:"parents,omitempty"`       // Only a resolution reservation supplies parents.
	ArchiveBytes  int64              `json:"archive_bytes,omitzero"`
	Offline       bool               `json:"offline,omitzero"` // No peer answered the administrative refresh.
	Error         *Problem           `json:"error,omitempty"`
	Access        *roster.Access     `json:"access,omitempty"`
	MeshTarget    *MeshTarget        `json:"mesh_target,omitempty"`
	Nodes         []node.VisibleNode `json:"nodes,omitempty"`
}

type MeshTarget struct {
	NodeID    uint8         `json:"node_id"`
	Name      string        `json:"name"`
	Source    [2]netip.Addr `json:"source"`
	Address   [2]netip.Addr `json:"address"`
	Allowed   bool          `json:"tcp_allowed"`
	Interface string        `json:"interface"`
	Index     int           `json:"interface_index"`
}

func writeFrame(w io.Writer, value any, maxSize uint32) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(data)
	if len(data) == 0 || uint64(len(data)) > uint64(maxSize) {
		return errFrame
	}
	var size [4]byte
	binary.LittleEndian.PutUint32(size[:], uint32(len(data)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readFrame(r io.Reader, value any, maxSize uint32) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.LittleEndian.Uint32(size[:])
	if n == 0 || n > maxSize {
		return errFrame
	}
	data := make([]byte, n)
	defer clear(data)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, value, json.RejectUnknownMembers(true))
}

// Call holds one socket for the request. For an import it owns input and
// closes it on return, including when the daemon rejects an unfinished stream.
func Call(ctx context.Context, path string, request Request, input io.ReadCloser) (Response, error) {
	if input != nil {
		defer input.Close()
	}
	socket, closeSocket, err := openClient(ctx, path)
	if err != nil {
		return Response{}, err
	}
	defer closeSocket()
	return exchange(ctx, socket, request, input)
}

func openClient(ctx context.Context, path string) (*net.UnixConn, func(), error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
			err = errors.Join(errUnavailable, err)
		}
		return nil, nil, controlSocketError(path, err)
	}
	socket := conn.(*net.UnixConn)
	cancel := context.AfterFunc(ctx, func() { _ = socket.Close() })
	closeSocket := func() { cancel(); _ = socket.Close() }
	if deadline, ok := ctx.Deadline(); ok {
		if err := socket.SetDeadline(deadline); err != nil {
			closeSocket()
			return nil, nil, err
		}
	}
	return socket, closeSocket, nil
}

func controlSocketError(path string, err error) error {
	if path == DefaultSocket && errors.Is(err, fs.ErrPermission) {
		return errors.Join(errControlSocket, err)
	}
	return err
}

func exchange(ctx context.Context, socket *net.UnixConn, request Request, input io.Reader) (Response, error) {
	request.Version = Version
	writeErr := writeFrame(socket, request, maxRequest)
	var closeErr error
	var sent chan error
	if writeErr == nil && input != nil {
		sent = make(chan error, 1)
		go func() {
			_, err := io.Copy(socket, input)
			sent <- err
			_ = socket.CloseWrite()
		}()
	} else {
		closeErr = socket.CloseWrite()
	}
	var response Response
	responseSize := uint32(maxResponse)
	switch request.Op {
	case AccessOp:
		responseSize = maxAccessResponse
	case TopologyOp:
		responseSize = maxTopologyResponse
	}
	err := readFrame(socket, &response, responseSize)
	if sent != nil {
		select {
		case writeErr = <-sent:
		default:
			// Acceptance requires EOF on the request stream.
			writeErr = errFrame
		}
	}
	if err != nil {
		return Response{}, errors.Join(writeErr, closeErr, err, ctx.Err())
	}
	if response.Version != Version {
		return Response{}, errFrame
	}
	if response.Error == nil && writeErr != nil {
		return Response{}, writeErr
	}
	return response, nil
}
