package sim

import (
	"errors"
	"net/netip"

	"tam/internal/keys"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

// RosterHost seeds durable storage through its normal authenticated file path.
// Factory can wrap the engine for observation; nil selects node.New.
type RosterHost struct {
	Keys          *keys.Node
	Config        node.RosterConfig
	Initial       []byte
	History       [][]byte
	BootEpoch     uint64
	PolicyPending bool
	Factory       Factory
}

func (w *World) AddRoster(address netip.AddrPort, setup RosterHost) (HostID, error) {
	public := setup.Config.Pins.NetPublic
	if setup.Config.Invite != nil {
		public = setup.Config.Invite.NetPublic
	}
	s := newStore(node.LoadedState{BootEpoch: setup.BootEpoch}, public, setup.Config.Limits)
	if s.err != nil {
		return 0, s.err
	}
	if len(setup.Initial) != 0 {
		snapshot, err := s.Stage(setup.Initial, setup.History...)
		if err != nil {
			_ = s.backend.Close()
			return 0, err
		}
		err = s.backend.Save(storage.State{BootEpoch: setup.BootEpoch, Target: snapshot.Document().Revision(), PolicyPending: setup.PolicyPending})
		err = errors.Join(err, snapshot.Close())
		if err != nil {
			_ = s.backend.Close()
			return 0, err
		}
	}
	id, err := w.add(address, s, setup.Keys, &setup.Config, setup.Factory)
	if err != nil {
		_ = s.backend.Close()
	}
	return id, err
}

// ImportRoster stages a full document as a control source, then asks the engine
// to validate lineage and accept it. The bounded staging pin is released when
// Open has given the worker its own snapshot, the request is rejected, or the
// host crashes.
func (w *World) ImportRoster(id HostID, raw []byte, headers ...[]byte) (roster.Revision, error) {
	h := w.live(id)
	if h == nil || h.worker == nil {
		return roster.Revision{}, ErrHost
	}
	if len(h.imports) == rostersync.MaxReceivers {
		return roster.Revision{}, node.ErrBusy
	}
	snapshot, err := h.store.Stage(raw, headers...)
	if err != nil {
		return roster.Revision{}, err
	}
	rev := snapshot.Document().Revision()
	if rev == h.store.backend.State().Target {
		_ = snapshot.Close()
		return rev, nil
	}
	if h.imports == nil {
		h.imports = make(map[roster.Revision]*storage.Snapshot)
	}
	if previous := h.imports[rev]; previous != nil {
		_ = snapshot.Close()
		return rev, nil
	}
	h.imports[rev] = snapshot
	err = w.Control(id, node.Control{Kind: node.ControlRosterImport, Revision: rev})
	if err != nil {
		delete(h.imports, rev)
		_ = snapshot.Close()
	}
	return rev, err
}

// PolicyPlan separates kernel work from its completion delivery. Applied also
// models an error reported after a successful side effect. A withheld result
// does not permit another policy operation to run concurrently.
type PolicyPlan struct {
	Delay, CompletionDelay node.Time
	Err                    error
	Applied                bool
}

type TunPlan struct{ Delay node.Time }

func (w *World) PlanPolicy(id HostID, plans ...PolicyPlan) error {
	h := w.live(id)
	if h == nil || len(h.policies)+len(plans) > 128 {
		return ErrConfig
	}
	for _, p := range plans {
		if p.Delay < 0 || p.CompletionDelay < 0 {
			return ErrConfig
		}
	}
	h.policies = append(h.policies, plans...)
	return nil
}

func (w *World) PlanTun(id HostID, plans ...TunPlan) error {
	h := w.live(id)
	if h == nil || len(h.tunWrites)+len(plans) > 128 {
		return ErrConfig
	}
	for _, p := range plans {
		if p.Delay < 0 {
			return ErrConfig
		}
	}
	h.tunWrites = append(h.tunWrites, plans...)
	return nil
}

func (w *World) applyPolicy(h *host, e scheduled) {
	// Every queued write carries the generation at dispatch. Advancing this
	// barrier also invalidates writes due later, including collected batches.
	h.tunGeneration++
	h.policyWrites++
	if e.policy.Err == nil || e.policy.Applied {
		h.policyApplied = e.action.Target.(rostersync.PolicyChange).After
		if e.action.ResetConnections {
			h.policyResets++
		}
	}
	if e.policy.CompletionDelay != node.Never {
		if !w.schedule(scheduled{at: node.After(w.now, e.policy.CompletionDelay), kind: deliverCompletion, host: h.id, instance: h.instance,
			event: node.Event{Kind: node.PolicyDone, Op: e.action.Op, Revision: e.action.Revision, Err: e.policy.Err}}) {
			w.err = ErrEvents
		}
	}
}

func (w *World) writeTun(h *host, e scheduled) {
	b := e.action.Packet.Buffer
	defer b.Release()
	if e.tunGeneration != h.tunGeneration {
		return
	}
	if len(h.tun) == w.options.Captures {
		w.err = ErrCapture
		return
	}
	if h.tun == nil {
		h.tun = make([]Capture, 0, w.options.Captures)
	}
	h.tun = append(h.tun, Capture{At: w.now, Size: b.Len()})
	copy(h.tun[len(h.tun)-1].Data[:], b.Bytes())
}
