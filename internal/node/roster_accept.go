package node

import (
	"errors"
	"net/netip"

	"tam/internal/ipcheck"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

type policyStep uint8

const (
	saveGoal policyStep = iota + 1
	applyGoal
	clearPending
)

// policyTransition serializes roster and route changes through the same kernel
// barrier. A roster change saves its target and pending flag, applies the
// policy, then clears the flag. If the applied policy is current and unchanged,
// saving is enough. Local route and VPN edits enter at applyGoal and save
// their own intent.
type policyTransition struct {
	local                *rostersync.Local
	branches             *roster.Branches // With no local policy, only record the branch set.
	handle               uint64
	routeChange          *IPv4RouteChange
	vpnChange            *VPNSettings
	routeScope           ipcheck.IPv4Scope
	editControl          uint64
	step                 policyStep
	op                   OpID
	fast, startup, reset bool
	retry, timeout       Time
	failures             uint8
}

func (t *policyTransition) localEdit() bool { return t.routeChange != nil || t.vpnChange != nil }

func newRosterEngine(n *Node, config *RosterConfig, st LoadedState) (*rosterEngine, error) {
	validated := *config
	if config.Invite != nil {
		i := *config.Invite
		if err := i.Validate(); err != nil {
			return nil, err
		}
		validated.Invite = &i
		if validated.Anchor.Version == 0 {
			validated.Anchor = i.Anchor
		}
		if st.Target.Version != 0 && st.Local != nil {
			if st.Local.Service.NetPublic != i.NetPublic {
				return nil, roster.ErrNetwork
			}
			validated.Pins = st.Local.Service
		}
	}
	if validated.Invite == nil || st.Target.Version != 0 {
		if err := roster.ValidateService(validated.Pins); err != nil {
			return nil, err
		}
	}
	if err := config.Limits.Validate(); err != nil {
		return nil, err
	}
	if (validated.Anchor.Version == 0) != (validated.Anchor.Hash == (roster.Key{})) {
		return nil, ErrPolicy
	}
	if (st.Target.Version == 0) != (st.Target.Hash == (roster.Key{})) || st.PolicyPending && st.Target.Version == 0 {
		return nil, ErrPolicy
	}
	r := &rosterEngine{node: n, config: validated, records: Records{BootEpoch: st.BootEpoch, Target: st.Target, PolicyPending: st.PolicyPending, Branches: st.Branches}, paused: true, deadline: Never, sendBudget: newBucket(32, 1024, n.now)}
	if st.Target.Version != 0 {
		if st.Local == nil || st.Local.Revision != st.Target || roster.CheckNetwork(st.Local.Service, validated.Pins) != nil {
			return nil, ErrPolicy
		}
		r.transition = &policyTransition{local: st.Local, branches: st.Branches, step: applyGoal, startup: true, reset: st.PolicyPending, timeout: Never}
	}
	return r, nil
}

func (r *rosterEngine) startPolicy(local *rostersync.Local, handle uint64) {
	fast := !r.paused && r.accepted != nil && r.accepted.Err == nil && local.Err == nil && rostersync.KernelEqual(r.applied, local.Policy)
	r.transition = &policyTransition{local: local, handle: handle, step: saveGoal, fast: fast, timeout: Never, retry: r.node.now}
	if handle == 0 {
		r.transition.branches = r.records.Branches // Reapply the same policy after a kernel change.
	}
}

func (r *rosterEngine) editConflict() error {
	branches := r.records.Branches
	if t := r.transition; t != nil && t.local == nil {
		branches = t.branches
	}
	return branches.EditError()
}

func (r *rosterEngine) reservationError(base roster.Revision, resolve *roster.Branches) error {
	if r.records.Target != base {
		return ErrBaseChanged
	}
	if resolve == nil {
		return r.editConflict()
	}
	if !r.records.Branches.Equal(resolve) || r.transition != nil && r.transition.local == nil {
		return ErrBaseChanged
	}
	return nil
}

func (r *rosterEngine) drivePolicy(out *[]Action) {
	t := r.transition
	if t == nil {
		return
	}
	n := r.node
	if t.op.Seq != 0 {
		if n.now >= t.timeout {
			if t.local == nil {
				n.status.RosterErr = ErrTimeout
			} else {
				n.status.PolicyErr = ErrTimeout
			}
			r.replyPolicyImport(t.handle, ErrTimeout, out)
			t.replyEdit(ErrTimeout, out)
			if !t.fast && !t.localEdit() {
				r.pauseData()
			}
			t.timeout = Never
		}
		r.deadline = min(r.deadline, t.timeout)
		return
	}
	if n.now < t.retry {
		r.deadline = min(r.deadline, t.retry)
		return
	}
	// A new announcement can arrive between verification and the first
	// write. After dispatch, even a failed write may have saved the target.
	if t.local != nil && t.step == saveGoal && t.failures == 0 && r.bootstrapSuperseded(t.local.Revision) {
		for _, v := range r.receivers {
			if v != nil && v.handle == t.handle {
				r.discardReceive(v, ErrBaseChanged)
				break
			}
		}
		r.transition = nil
		return
	}
	kind := StorageOperation
	if t.step == applyGoal {
		kind = PolicyOperation
	}
	op, err := n.ops.Start(kind)
	if err != nil {
		if !errors.Is(err, ErrBusy) {
			n.fail(err)
			return
		}
		r.deadline = min(r.deadline, After(n.now, localRetry))
		return
	}
	t.op, t.timeout = op, After(n.now, 30*Second)
	r.deadline = min(r.deadline, t.timeout)
	if t.step == applyGoal {
		if !t.localEdit() {
			r.kernelDirty = false
		}
		var outer []netip.Addr
		if len(n.env.IPv4Routes) != 0 || t.routeChange != nil {
			outer = n.sessions.transportIPv4()
		}
		*out = append(*out, Action{Kind: ApplyPolicy, Op: op, Revision: t.local.Revision, Target: rostersync.PolicyChange{Before: r.applied, After: t.local.Policy},
			ResetConnections: t.reset, RouteChange: t.routeChange, VPNChange: t.vpnChange, TransportIPv4: outer})
		return
	}
	records := r.records
	records.BootEpoch = n.status.BootEpoch
	records.Branches = t.branches
	if t.local != nil {
		records.Target, records.PolicyPending = t.local.Revision, t.step == saveGoal && !t.fast
	}
	*out = append(*out, Action{Kind: Persist, Op: op, Records: records})
}

func (r *rosterEngine) policyCompleted(ev Event, out *[]Action) bool {
	t := r.transition
	if t == nil || t.op != ev.Op {
		return false
	}
	t.op, t.timeout = OpID{}, Never
	n := r.node
	if ev.Err != nil {
		if t.localEdit() && errors.Is(ev.Err, ErrRoutePreflight) {
			r.finishEdit(t, ev.Err, out)
			return true
		}
		if t.local == nil {
			n.status.RosterErr = ev.Err
		} else {
			n.status.PolicyErr = ev.Err
		}
		r.replyPolicyImport(t.handle, ev.Err, out)
		t.replyEdit(ev.Err, out)
		if !t.fast && !t.localEdit() {
			r.pauseData()
		}
		t.failures = min(t.failures+1, 5)
		t.retry = After(n.now, Time(1<<(t.failures-1))*Second)
		return true
	}
	if t.local == nil {
		r.records.Branches = t.branches
		n.status.RosterErr = nil
		r.replyPolicyImport(t.handle, t.branches.EditError(), out)
		r.release(t.handle, discardDocument)
		r.transition = nil
		if r.kernelDirty {
			r.startPolicy(r.accepted, 0)
		}
		return true
	}
	n.status.PolicyErr = nil
	t.failures, t.retry = 0, n.now
	if t.routeChange != nil {
		n.env.IPv4Routes = t.routeChange.After
		r.finishEdit(t, nil, out)
		return true
	}
	if t.vpnChange != nil {
		n.env.VPN = *t.vpnChange
		n.connectVPN(false)
		r.finishEdit(t, nil, out)
		return true
	}
	switch t.step {
	case saveGoal:
		r.records.Target, r.records.PolicyPending = t.local.Revision, !t.fast
		r.records.Branches = t.branches
		if t.fast {
			r.finishPolicy(out)
			return true
		}
		r.pauseData()
		if n.sessions == nil || n.sessions.bootstrap == 0 {
			n.changePolicy(t.local.Policy)
			if n.sessions != nil {
				n.sessions.failInvalidDiagnostics(out)
			}
		}
		t.step = applyGoal
	case applyGoal:
		r.applied = t.local.Policy
		if t.startup && !r.records.PolicyPending {
			r.finishPolicy(out)
			return true
		}
		t.step = clearPending
	case clearPending:
		r.records.PolicyPending = false
		r.finishPolicy(out)
	}
	return true
}

func (r *rosterEngine) finishEdit(t *policyTransition, err error, out *[]Action) {
	r.transition = nil
	if r.kernelDirty {
		r.startPolicy(r.accepted, 0)
	}
	t.replyEdit(err, out)
}

func (t *policyTransition) replyEdit(err error, out *[]Action) {
	if t.editControl != 0 {
		*out = append(*out, Action{Kind: ReplyControl, ControlID: t.editControl, Err: err})
		t.editControl = 0
	}
}

func (r *rosterEngine) finishPolicy(out *[]Action) {
	t := r.transition
	r.accepted, r.applied = t.local, t.local.Policy
	r.paused = t.local.Err != nil || t.local.Policy == nil
	r.node.changePolicy(t.local.Policy)
	if t.startup {
		r.node.connectVPN(false)
	}
	if r.node.sessions != nil {
		r.node.sessions.failInvalidDiagnostics(out)
	}
	r.node.status.ViewErr, r.node.status.ModuleErr = t.local.Err, t.local.ModuleErr
	if t.handle != 0 {
		r.replyPolicyImport(t.handle, nil, out)
		r.release(t.handle, acceptDocument)
	}
	r.transition = nil
	if r.kernelDirty {
		r.pauseData()
		r.startPolicy(r.accepted, 0)
	}
	// Announcements are sent immediately on live links. PROBE carries the
	// same accepted revision when a peer connects later.
	clear(r.announced[:])
}

func (r *rosterEngine) pauseData() {
	r.paused = true
	if e := r.node.sessions; e != nil {
		for _, p := range e.peers {
			if p != nil {
				r.node.status.Counters.PolicyPaused += uint64(e.dropQueue(p))
			}
		}
	}
}

func (n *Node) dataReady() bool { return n.roster == nil || !n.roster.paused }

func (n *Node) acceptedRevision() roster.Revision {
	if n.roster != nil {
		if n.roster.accepted != nil {
			return n.roster.accepted.Revision
		}
		return roster.Revision{}
	}
	if n.sessions != nil && n.sessions.policy != nil {
		return n.sessions.policy.Revision
	}
	return roster.Revision{}
}

func (n *Node) advertisedRevision() roster.Revision {
	if r := n.roster; r != nil && r.transition != nil && !r.transition.fast && !r.transition.localEdit() {
		return roster.Revision{}
	}
	return n.acceptedRevision()
}
