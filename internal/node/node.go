package node

import "tam/internal/session"

// Node owns boot state, accepted local policy and link and E2E session state.
// All methods run on its single event-loop owner.
type Node struct {
	env             Env
	ops             Operations
	status          Status
	now             Time
	deadline        Time
	sessionDeadline Time
	sessionWork     bool
	bootOp          OpID
	bootEpoch       uint64
	sessions        *sessionEngine
	roster          *rosterEngine
}

// New prepares an engine without I/O. Its first Tick requests a durable
// BootEpoch increment; only successful StorageDone advances it to BootReady.
// Invalid inputs or a failed load leave the returned node in Failed state.
func New(env Env, st LoadedState) *Node {
	n := &Node{env: env, ops: NewOperations(env.Instance), deadline: 0, sessionDeadline: Never,
		status: Status{Phase: Starting, BootEpoch: st.BootEpoch}}
	// The session engine retains the active snapshot. Keeping the initial
	// snapshot in Env as well would prevent its release after policy updates.
	n.env.Policy = nil
	switch {
	case env.Instance == 0 || env.Rand == nil || env.Pool == nil || env.AdapterReserve < 0:
		n.fail(ErrEnvironment)
	case st.Err != nil:
		n.fail(st.Err)
	case st.BootEpoch == ^uint64(0):
		n.fail(ErrEpoch)
	default:
		n.bootEpoch = st.BootEpoch + 1
	}
	if n.status.Phase != Failed {
		routes, err := PrepareIPv4Routes(env.IPv4Routes)
		n.env.IPv4Routes = routes
		if err != nil {
			n.fail(err)
		}
	}
	if n.status.Phase != Failed && env.Roster != nil {
		var err error
		n.roster, err = newRosterEngine(n, env.Roster, st)
		if err != nil {
			n.fail(err)
		}
		env.Policy = nil
		// An invited node recovering a pending policy keeps its ordinary
		// listeners closed until the durable completion of that policy.
		if st.Local != nil && (env.Roster.Invite == nil || !st.PolicyPending) {
			env.Policy = st.Local.Policy
		}
	}
	if n.status.Phase != Failed && env.Policy != nil {
		var err error
		n.sessions, err = newSessionEngine(n, env.Policy)
		if err != nil {
			n.fail(err)
		}
	}
	if n.status.Phase != Failed && n.roster != nil && n.roster.records.Target.Version == 0 && n.roster.config.Invite != nil {
		e, err := newSessionEngine(n, nil)
		if err == nil {
			err = e.startBootstrap(*n.roster.config.Invite, n.roster.config.JoinBinds)
		}
		if err != nil {
			n.fail(err)
		} else {
			n.sessions = e
		}
	}
	n.env.Roster = nil
	return n
}

// NextDeadline tells the owner when to deliver Tick; Never means no timer is
// due. Reading it after each event avoids retaining stale timer requests.
// DATA may leave an earlier wakeup in place after moving a deadline later;
// maintenance recalculates it when that wakeup is delivered.
func (n *Node) NextDeadline() Time {
	next := n.deadline
	if n.status.Phase == BootReady && n.roster != nil {
		next = min(next, n.roster.deadline)
	}
	if n.status.Phase == BootReady && n.sessions != nil {
		return min(next, n.sessionDeadline)
	}
	return next
}

// Err reports a fatal engine failure without building a diagnostic snapshot.
func (n *Node) Err() error { return n.status.Err }

// Policy borrows the current immutable session snapshot. Only the engine owner
// may call it; adapters use it to follow local listener configuration.
func (n *Node) Policy() *Policy {
	if n.sessions != nil {
		return n.sessions.policy
	}
	return nil
}

// ReadyPolicy returns the snapshot currently available for application traffic.
// It is called by the engine owner, like Policy.
func (n *Node) ReadyPolicy() *Policy {
	if n.status.Phase == BootReady && n.dataReady() {
		return n.Policy()
	}
	return nil
}

func (n *Node) Status() Status {
	s := n.status
	s.Pending = n.ops.Pending()
	s.DataReady = n.ReadyPolicy() != nil
	if r := n.roster; r != nil {
		s.Target, s.PolicyPending = r.records.Target, r.records.PolicyPending
		s.Branches = r.records.Branches
		s.EditErr = r.editConflict()
		if r.accepted != nil {
			s.Accepted = r.accepted.Revision
		}
		if t := r.transition; t != nil && t.local != nil && r.records.Target == t.local.Revision {
			s.ViewErr, s.ModuleErr = t.local.Err, t.local.ModuleErr
		}
	}
	if n.sessions != nil {
		s.PendingE2E, s.QueuedPackets, s.QueuedBytes = n.sessions.e2ePending, n.sessions.queuedPackets, n.sessions.queuedBytes
		for _, p := range n.sessions.peers {
			if p != nil {
				if p.e2e != nil && p.e2e.current != nil {
					s.E2ESessions++
				}
				for _, l := range p.links {
					if l != nil {
						if l.pending != nil {
							s.PendingLinks++
						}
						if l.current != nil {
							s.Links++
						}
						if n.sessions.usable(l) {
							s.UsableLinks++
						}
					}
				}
			}
		}
	}
	return s
}

func (n *Node) fail(err error) {
	n.status.Phase, n.status.Err = Failed, err
	n.deadline = Never
}

// Handle consumes one event and appends actions to out. Calls are serialized by
// the engine's owner; now must never move backwards or reach Never. Appended
// actions belong to the caller, including any packet leases they carry.
func (n *Node) Handle(now Time, ev Event, out *[]Action) {
	if now < n.now || now < 0 || now >= Never {
		panic("node: invalid monotonic time")
	}
	n.now = now
	packetEvent := ev.Kind == ReceiveUDP || ev.Kind == ReceiveTun || ev.Kind == ReceiveStream
	if n.status.Phase == Closed {
		if packetEvent {
			ev.Packet.Buffer.Release()
		}
		return
	}
	if n.roster != nil && now >= n.roster.deadline {
		n.roster.expireReceivers()
	}
	if n.status.Phase == BootReady && n.sessions != nil {
		if ev.Kind == Tick || now >= n.sessionDeadline {
			n.sessions.expire()
			n.sessions.expireE2E()
			n.sessionWork = true
		}
	}
	if !packetEvent {
		n.sessionWork = true
	}
	defer func() {
		if n.status.Phase == BootReady && n.roster != nil && (!packetEvent || n.roster.work || now >= n.roster.deadline) {
			n.roster.drive(out)
		}
		if n.status.Phase == BootReady && n.sessions != nil && n.sessionWork {
			n.sessions.drive(out)
			n.sessionDeadline = n.sessions.nextDeadline()
		}
		n.sessionWork = false
	}()
	switch ev.Kind {
	case Tick:
		if n.status.Phase == Starting {
			id, err := n.ops.Start(StorageOperation)
			if err != nil {
				n.fail(err)
				return
			}
			n.bootOp = id
			n.status.Phase, n.status.WaitingSince = WaitingStorage, now
			n.deadline = Never
			records := Records{BootEpoch: n.bootEpoch}
			if n.roster != nil {
				records = n.roster.records
				records.BootEpoch = n.bootEpoch
			}
			*out = append(*out, Action{Kind: Persist, Op: id, Records: records})
		}
	case StorageDone, PolicyDone, SendDone, RosterDone, TrafficDone:
		if ev.Kind == PolicyDone && n.roster != nil && n.roster.transition != nil && n.roster.transition.local != nil && n.roster.transition.op == ev.Op {
			rev := n.roster.transition.local.Revision
			if ev.Revision != rev {
				n.status.Counters.IgnoredCompletion++
				return
			}
		}
		kind, _ := ev.Kind.Operation()
		found, active := n.ops.Complete(kind, ev.Op)
		if found && ev.Kind == SendDone && n.sessions != nil {
			n.sessions.completeStreamWrite(&ev)
		}
		if !found || !active {
			n.status.Counters.IgnoredCompletion++
			return
		}
		if ev.Kind == TrafficDone && n.sessions != nil {
			n.sessions.finishTrafficReports(ev.Traffic, out)
			return
		}
		if ev.Kind == SendDone && n.sessions != nil {
			n.sessions.sent(ev)
			n.sessions.e2eSent(ev)
		}
		if n.roster != nil {
			if ev.Kind == RosterDone {
				n.roster.completed(ev, out)
				return
			}
			if ev.Kind == StorageDone || ev.Kind == PolicyDone {
				if n.roster.policyCompleted(ev, out) {
					return
				}
			}
		}
		if ev.Kind == StorageDone && ev.Op == n.bootOp && n.status.Phase == WaitingStorage {
			if ev.Err != nil {
				n.fail(ev.Err)
			} else {
				n.status.BootEpoch, n.status.Phase = n.bootEpoch, BootReady
				if n.roster != nil {
					n.roster.records.BootEpoch = n.bootEpoch
				}
			}
		}
	case ReceiveUDP, ReceiveStream:
		if n.status.Phase == BootReady && n.sessions != nil && n.sessions.self != 0 {
			n.sessions.receive(ev, out)
			return
		}
		if ev.Packet.Stream != nil {
			ev.Packet.Stream.Close()
		}
		fallthrough
	case ReceiveTun:
		if ev.Kind == ReceiveTun && !n.dataReady() {
			n.status.Counters.PolicyPaused++
			ev.Packet.Buffer.Release()
			return
		}
		if ev.Kind == ReceiveTun && n.status.Phase == BootReady && n.sessions != nil && n.sessions.policy != nil {
			n.sessions.fromTun(ev.Packet.Buffer, out)
			return
		}
		if n.status.Phase != BootReady {
			n.status.Counters.NotReady++
		} else {
			n.status.Counters.NoSession++
		}
		ev.Packet.Buffer.Release()
	case ControlRequest:
		c := ev.Control
		if c.Kind == ControlRosterImport && n.roster != nil && n.status.Phase == BootReady {
			n.roster.controlImport(c, out)
			return
		}
		if c.Kind == ControlStatus {
			*out = append(*out, n.controlStatus(c))
			return
		}
		if c.Kind == ControlAccess {
			*out = append(*out, n.controlAccess(c))
			return
		}
		if c.Kind == ControlMeshTarget {
			*out = append(*out, n.controlMeshTarget(c))
			return
		}
		if c.Kind == ControlNodeList {
			*out = append(*out, n.controlNodeList(c))
			return
		}
		if c.Kind == ControlRefreshRoster {
			*out = append(*out, n.refreshRoster(c))
			return
		}
		if c.Kind == ControlRoutePlan {
			*out = append(*out, n.controlRoutePlan(c))
			return
		}
		if c.Kind == ControlTopology {
			*out = append(*out, n.controlTopology(c))
			return
		}
		if c.Kind == ControlIPv4RouteAdd || c.Kind == ControlIPv4RouteDel {
			n.controlIPv4Route(c, out)
			return
		}
		if c.Kind == ControlExitUse || c.Kind == ControlVPNOn || c.Kind == ControlVPNOff {
			n.controlVPN(c, out)
			return
		}
		if c.Kind == ControlPeerRoster {
			*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Err: n.peerAccepted(c)})
			return
		}
		if c.Kind == ControlBootstrap {
			*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Err: n.connectBootstrap(c)})
			return
		}
		diagnostic := c.Kind == ControlPing || c.Kind == ControlRoute || c.Kind == ControlHealth
		if n.status.Phase == BootReady && n.sessions != nil && (diagnostic || c.Kind == ControlCancel) {
			if c.Kind != ControlCancel && c.Name != "" {
				p := n.sessions.peers[n.sessions.knownID(c.Name)]
				if p == nil {
					*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Err: ErrUnknownPeer})
					return
				}
				c.Peer = p.identity.NodeID
			}
			n.sessions.controlDiagnostic(c, out)
			return
		}
		response := Action{Kind: ReplyControl, ControlID: ev.Control.ID, Status: n.Status()}
		if diagnostic {
			response.Err = ErrPolicy
		} else if ev.Control.Kind == ControlConnect {
			if n.status.Phase != BootReady || n.sessions == nil || !n.sessions.demand(ev.Control.Peer) {
				response.Err = ErrPolicy
			}
		} else {
			response.Err = ErrUnsupported
		}
		*out = append(*out, response)
	case PolicyChanged:
		if n.roster != nil {
			n.status.Counters.InvalidEvent++
			return
		}
		n.changePolicy(ev.Policy)
		if n.sessions != nil {
			n.sessions.failInvalidDiagnostics(out)
		}
	case NetworkChanged:
		if n.sessions != nil {
			n.sessions.networkChanged()
			n.connectVPN(false)
		}
	case NetworkResumed:
		if n.sessions != nil {
			n.sessions.networkResumed()
			n.connectVPN(true)
		}
	case StreamsChanged:
		if n.sessions != nil {
			n.sessions.streamsChanged()
		}
	case KernelLost:
		if r := n.roster; r != nil {
			r.kernelDirty = true
			r.pauseData()
			n.status.PolicyErr = ErrPolicy
			if ev.Err != nil {
				n.status.PolicyErr = ev.Err
			}
			if r.transition == nil && r.accepted != nil {
				r.startPolicy(r.accepted, 0)
			}
		}
	default:
		n.status.Counters.InvalidEvent++
	}
}

// Close releases session state. Queued input and dispatched adapter actions
// belong to their respective owners and are drained by Loop and the adapters.
func (n *Node) Close() {
	if n.sessions != nil {
		n.sessions.close()
		for i := range n.sessions.diagnostic {
			n.sessions.finishDiagnostic(i, nil, nil)
		}
	}
	n.status.Phase, n.deadline = Closed, Never
}

func (n *Node) changePolicy(policy *Policy) {
	if n.sessions == nil {
		var err error
		n.sessions, err = newSessionEngine(n, policy)
		n.status.SessionErr = err
		return
	}
	was, ever := n.sessions.policy, n.sessions.ever
	wasBootstrap := n.sessions.bootstrap != 0
	if n.roster != nil && n.roster.accepted != nil {
		ever = true
	}
	err := n.sessions.install(policy)
	n.status.SessionErr = err
	if err == nil && n.sessions.initStopped {
		if n.sessions.serial == ^uint64(0) {
			n.status.SessionErr = ErrOperation
		} else {
			n.status.SessionErr = session.ErrInitSeq
		}
	}
	if err != nil {
		return
	}
	if policy != nil && ever && !wasBootstrap && (was == nil || was.View.Self.Identity.NodeID != policy.View.Self.Identity.NodeID) && n.status.Phase == BootReady {
		if n.status.BootEpoch == ^uint64(0) {
			n.fail(ErrEpoch)
			return
		}
		n.bootEpoch = n.status.BootEpoch + 1
		n.status.Phase = Starting
		n.deadline = n.now
		n.sessions.issuer = session.InitIssuer{}
		n.sessions.initStopped = false
		n.status.SessionErr = nil
		for _, p := range n.sessions.peers {
			if p != nil {
				clear(p.sequence[:])
			}
		}
	}
}
