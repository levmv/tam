package ctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"tam/internal/join"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

type Backend interface {
	Control(context.Context, node.Control) (node.Action, error)
	ImportRoster(context.Context, io.Reader) (roster.Revision, error)
}

type invitationBackend interface {
	DeliverInvitation(context.Context, []byte, *[32]byte) error
}

type vpnBackend interface {
	ChangeVPN(context.Context, node.Control) error
	ProxyExitStatus() (uint8, string)
}

type exitQuotaBackend interface {
	ExitBandwidth() (effective, roster, local uint32, enabled bool)
	ExitRejections(context.Context) ([]netpolicy.ExitRejection, error)
}

type networkStatusBackend interface {
	NetworkIssues(context.Context) []Issue
}

// Server owns the socket name and its lock until Serve returns. The backend
// must remain available while serving. Each accepted client occupies one slot.
type Server struct {
	listener *linuxio.UnixListener
	uid, gid uint32
	nodeID   uint8
	backend  Backend
	editMu   sync.Mutex
	exportMu sync.Mutex
}

// Listen opens a filesystem socket for the specified control group.
func Listen(path string, gid int, nodeID uint8, backend Backend) (*Server, error) {
	if gid < 0 || backend == nil {
		return nil, errors.New("ctl: invalid socket group or backend")
	}
	listener, err := linuxio.ListenUnix(path, gid)
	if err != nil {
		return nil, fmt.Errorf("ctl: %w", err)
	}
	return &Server{listener: listener, uid: uint32(os.Geteuid()), gid: uint32(gid), nodeID: nodeID, backend: backend}, nil
}

// Serve runs once. Cancellation closes the listener and all active streams
// before releasing the socket lock, including imports still reading input.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer s.listener.Release()
	stop := context.AfterFunc(ctx, func() { _ = s.listener.Close() })
	defer stop()
	var clients sync.WaitGroup
	defer func() { cancel(); clients.Wait() }()
	slots := make(chan struct{}, node.ControlCapacity)
	for {
		c, err := s.listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			clients.Go(func() {
				defer func() { <-slots }()
				s.serveClient(ctx, c)
			})
		default:
			sendResponse(c, Response{Error: Classify(node.ErrBusy)}, 50*time.Millisecond)
			_ = c.Close()
		}
	}
}

func sendResponse(c *net.UnixConn, response Response, timeout time.Duration) {
	_ = c.SetWriteDeadline(time.Now().Add(timeout))
	response.Version = Version
	_ = writeFrame(c, response, maxResponse)
}

func (s *Server) serveClient(parent context.Context, c *net.UnixConn) {
	defer c.Close()
	stop := context.AfterFunc(parent, func() { _ = c.Close() })
	defer stop()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := s.authorize(c); err != nil {
		sendResponse(c, Response{Error: Classify(controlSocketError(s.listener.Addr().String(), err))}, time.Second)
		return
	}
	var request Request
	err := readFrame(c, &request, maxRequest)
	if delivery := request.Delivery; delivery != nil {
		defer clear(delivery.Text)
		defer clear(delivery.Secret[:])
	}
	if err != nil || !request.valid() {
		sendResponse(c, Response{Error: problem("invalid_request", "Invalid control request", ExitUsage)}, time.Second)
		return
	}
	if request.Op == ReserveOp {
		s.serveEdit(parent, c)
		return
	}
	if request.Op == ResolveOp {
		s.serveResolve(parent, c)
		return
	}
	if request.Op == PublishOp {
		sendResponse(c, Response{Error: problem("invalid_request", "Publication requires a reservation", ExitUsage)}, time.Second)
		return
	}
	if request.Op != ImportOp {
		var trailing [1]byte
		if _, err := io.ReadFull(c, trailing[:]); err != io.EOF {
			sendResponse(c, Response{Error: problem("invalid_request", "Unexpected control request body", ExitUsage)}, time.Second)
			return
		}
	}
	limit := 3 * time.Second
	switch request.Op {
	case ImportOp:
		limit = ImportTimeout
	case ExportOp:
		limit = exportTimeout
	case SnapshotOp:
		limit = EditTimeout
	case RouteAddOp, RouteDelOp, ExitUseOp, VPNOnOp, VPNOffOp:
		limit = RouteEditTimeout
	case PingOp, RouteOp, HealthOp:
		limit = MaxPingTimeout
		if request.Timeout != 0 {
			limit = time.Duration(request.Timeout) * time.Millisecond
		}
	}
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	if request.Op == PingOp || request.Op == RouteOp || request.Op == HealthOp || request.Op == DeliverOp {
		defer linuxio.WatchPeerClose(ctx, c, cancel)()
	}
	deadline, _ := ctx.Deadline()
	_ = c.SetReadDeadline(deadline)
	var response Response
	switch request.Op {
	case StatusOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlStatus, Name: request.Target})
		if err == nil {
			response.Status = status(a, s.nodeID)
			if backend, ok := s.backend.(vpnBackend); ok && request.Target == "" {
				response.Status.VPN = &VPNStatus{On: a.VPN.On, Applying: a.VPN.Applying, IPv6: a.VPN.IPv6}
				if a.VPN.Exit != 0 {
					response.Status.VPN.Exit = &ExitStatus{NodeID: a.VPN.Exit, Name: a.VPN.ExitName, State: a.VPN.ExitState}
				}
				if id, state := backend.ProxyExitStatus(); id != 0 {
					response.Status.CurrentExit = &ExitStatus{NodeID: id, State: state}
					if vpn := response.Status.VPN; vpn.Exit != nil && !vpn.On && !vpn.Applying {
						vpn.Exit.State = state
					}
				}
			}
			if backend, ok := s.backend.(exitQuotaBackend); ok && request.Target == "" && response.Status.DataReady {
				if effective, signed, local, enabled := backend.ExitBandwidth(); enabled {
					response.Status.ExitBandwidth = &ExitBandwidth{EffectiveMbps: effective, RosterMbps: signed, LocalMbps: local}
					query, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
					rejections, err := backend.ExitRejections(query)
					cancel()
					if err != nil {
						response.Status.Issues = append(response.Status.Issues, Issue{Component: "exit", Code: "quota_counters_unavailable",
							Message: "Exit quota counters are unavailable"})
					}
					for _, rejection := range rejections {
						response.Status.ExitRejections = append(response.Status.ExitRejections, ExitRejection(rejection))
					}
				}
			}
			if backend, ok := s.backend.(networkStatusBackend); ok && request.Target == "" && response.Status.DataReady {
				query, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
				response.Status.Issues = append(response.Status.Issues, backend.NetworkIssues(query)...)
				cancel()
			}
		}
		response.Error = Classify(err)
	case PingOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlPing, Name: request.Target, Size: request.Size})
		if err == nil {
			response.Echo = echo(a.Echo)
		}
		response.Error = Classify(err)
	case RouteOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlRoute, Name: request.Target, RouteTarget: request.Destination})
		if err == nil {
			if snapshot, ok := a.Target.(wire.RouteReport); ok {
				report := route(snapshot)
				response.Route = &report
			} else {
				err = errFrame
			}
		}
		response.Error = Classify(err)
	case HealthOp:
		base, err := decodeRevision(request.Base)
		if err != nil {
			response.Error = problem("invalid_request", "Invalid health request revision", ExitUsage)
			break
		}
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlHealth, Name: request.Target,
			Base: base, Health: request.Health})
		if err == nil {
			if report, ok := a.Target.(wire.HealthReport); ok {
				response.Health = &report
			} else {
				err = errFrame
			}
		}
		response.Error = Classify(err)
	case RoutePlanOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlRoutePlan, Name: request.Target})
		if err == nil {
			if plan, ok := a.Target.(*node.RoutePlan); ok && plan != nil {
				response.RoutePlan = &RoutePlan{Self: plan.Self, Local: route(plan.Local), Forward: plan.Forward,
					Backward: plan.Backward, Visible: plan.Visible, Relays: plan.Relays, Candidates: plan.Candidates}
			} else {
				err = errFrame
			}
		}
		response.Error = Classify(err)
	case TopologyOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlTopology, Name: request.Target})
		if err == nil {
			if snap, ok := a.Target.(*node.TopologySnapshot); ok && snap != nil {
				response.Topology = topology(snap)
			} else {
				err = errFrame
			}
		}
		response.Error = Classify(err)
		response.Version = Version
		_ = c.SetWriteDeadline(deadline)
		_ = writeFrame(c, response, maxTopologyResponse)
		return
	case MeshTargetOp:
		backend, ok := s.backend.(interface{ MeshInterface() (string, int) })
		if !ok {
			response.Error = Classify(node.ErrUnsupported)
			break
		}
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlMeshTarget, Name: request.Target, Port: request.Port})
		if err == nil {
			if target, ok := a.Target.(node.MeshTarget); ok {
				name, index := backend.MeshInterface()
				response.MeshTarget = &MeshTarget{NodeID: target.NodeID, Name: target.Name, Source: target.Source,
					Address: target.Address, Allowed: target.Allowed, Interface: name, Index: index}
				response.Status = status(a, s.nodeID)
			} else {
				err = errFrame
			}
		}
		response.Error = Classify(err)
	case NodeListOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlNodeList})
		if err == nil {
			var ok bool
			if response.Nodes, ok = a.Target.([]node.VisibleNode); !ok {
				err = errFrame
			}
		}
		response.Error = Classify(err)
	case RouteAddOp, RouteDelOp:
		kind := node.ControlIPv4RouteAdd
		if request.Op == RouteDelOp {
			kind = node.ControlIPv4RouteDel
		}
		_, err := s.backend.Control(ctx, node.Control{Kind: kind, Prefix: request.Prefix, Name: request.Target})
		response.Error = Classify(err)
	case ExitUseOp, VPNOnOp, VPNOffOp:
		err := node.ErrUnsupported
		if backend, ok := s.backend.(vpnBackend); ok {
			kind := node.ControlExitUse
			if request.Op == VPNOnOp {
				kind = node.ControlVPNOn
			} else if request.Op == VPNOffOp {
				kind = node.ControlVPNOff
			}
			err = backend.ChangeVPN(ctx, node.Control{Kind: kind, Name: request.Target})
		}
		response.Error = Classify(err)
	case ImportOp:
		rev, err := s.backend.ImportRoster(ctx, c)
		if rev.Version != 0 {
			v := revision(rev)
			response.Revision = &v
		}
		response.Error = Classify(err)
	case ExportOp:
		s.serveExport(ctx, c)
		return
	case SnapshotOp:
		backend, ok := s.backend.(snapshotBackend)
		if !ok {
			response.Error = Classify(node.ErrUnsupported)
			break
		}
		_ = c.SetWriteDeadline(deadline)
		_, _ = sendSnapshot(ctx, c, backend.RosterSnapshot, false)
		return
	case AccessOp:
		a, err := s.backend.Control(ctx, node.Control{Kind: node.ControlAccess})
		if err == nil {
			if grants, ok := a.Target.(*node.LocalAccess); ok {
				access := roster.CompactAccess(grants.Names, grants.Inbound, grants.Outbound)
				response.Access = &access
			} else {
				err = node.ErrUnsupported
			}
		}
		response.Error = Classify(err)
		response.Version = Version
		_ = c.SetWriteDeadline(deadline)
		_ = writeFrame(c, response, maxAccessResponse)
		return
	case DeliverOp:
		backend, ok := s.backend.(invitationBackend)
		if !ok {
			response.Error = problem("delivery_unavailable", "The local daemon cannot deliver invitations", ExitLocal)
			break
		}
		err := backend.DeliverInvitation(ctx, request.Delivery.Text, &request.Delivery.Secret)
		response.Error = classifyInvitationDelivery(err)
	case PeerRosterOp, BootstrapOp:
		peer, err := strconv.ParseUint(request.Target, 10, 8)
		if err != nil || peer == 0 || peer == 255 {
			response.Error = problem("invalid_request", "Expected a valid peer ID", ExitUsage)
			break
		}
		rev, err := decodeRevision(request.Base)
		if err != nil || *request.PeerKey == (roster.Key{}) {
			response.Error = problem("invalid_request", "Expected an approved revision and peer key", ExitUsage)
			break
		}
		control := node.Control{Kind: node.ControlPeerRoster, Peer: uint8(peer), Revision: rev, PeerKey: *request.PeerKey}
		if request.Op == BootstrapOp {
			control.Kind = node.ControlBootstrap
		}
		_, err = s.backend.Control(ctx, control)
		response.Error = Classify(err)
	}
	sendResponse(c, response, time.Second)
}

func classifyInvitationDelivery(err error) *Problem {
	var socketError *net.OpError
	switch {
	case errors.Is(err, join.ErrInvite), errors.Is(err, join.ErrBootstrap):
		return problem("invalid_invitation", "The daemon could not verify the signed invitation", ExitDenied)
	case errors.Is(err, unix.ECONNREFUSED):
		return problem("udp_refused", "The network reported that the UDP port was unreachable", ExitNetwork)
	case errors.Is(err, unix.ENETUNREACH), errors.Is(err, unix.EHOSTUNREACH):
		return problem("udp_unreachable", "The route to the UDP destination was unreachable", ExitNetwork)
	case errors.As(err, &socketError) && !socketError.Timeout():
		return problem("udp_socket_error", fmt.Sprintf("UDP %s failed (%v)", socketError.Op, socketError.Err), ExitNetwork)
	default:
		return Classify(err)
	}
}

// The kernel captures the peer's credentials at connect. Supplementary
// groups are read from the socket too, avoiding a lookup by a reusable PID.
func (s *Server) authorize(c *net.UnixConn) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var result error
	if err := raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			result = err
			return
		}
		if cred.Uid == 0 || cred.Uid == s.uid || cred.Gid == s.gid {
			return
		}
		member, err := hasPeerGroup(fd, s.gid)
		if err != nil || !member {
			result = errors.Join(os.ErrPermission, err)
		}
	}); err != nil {
		return err
	}
	return result
}

func hasPeerGroup(fd uintptr, gid uint32) (bool, error) {
	var small [32]uint32
	groups := small[:]
	n, err := peerGroups(fd, groups)
	if err == unix.ERANGE && n > len(groups)*4 && n <= 65536*4 && n%4 == 0 {
		groups = make([]uint32, n/4)
		n, err = peerGroups(fd, groups)
	}
	if err != nil {
		return false, err
	}
	if n < 0 || n > len(groups)*4 || n%4 != 0 {
		return false, unix.EBADMSG
	}
	return slices.Contains(groups[:n/4], gid), nil
}

func peerGroups(fd uintptr, groups []uint32) (int, error) {
	length := uint32(len(groups) * 4)
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_PEERGROUPS,
		uintptr(unsafe.Pointer(&groups[0])), uintptr(unsafe.Pointer(&length)), 0)
	runtime.KeepAlive(groups)
	runtime.KeepAlive(&length)
	if errno != 0 {
		return int(length), errno
	}
	return int(length), nil
}
