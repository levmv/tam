package sim

import (
	"tam/internal/node"
	"tam/internal/rostersync"
	"tam/internal/wire"
)

// PlanStorage queues outcomes for successive Persist actions. When the plan
// queue is empty, subsequent writes use the zero StoragePlan.
func (w *World) PlanStorage(id HostID, plans ...StoragePlan) error {
	h := w.get(id)
	if h == nil || len(h.storage)+len(plans) > 128 {
		return ErrConfig
	}
	for _, p := range plans {
		if p.Delay < 0 || p.CompletionDelay < 0 || p.Outcome > Incomplete {
			return ErrConfig
		}
	}
	h.storage = append(h.storage, plans...)
	return nil
}

// PlanSend queues local write outcomes for successive Send actions; an empty
// queue uses the zero SendPlan. Network delivery is controlled by SetPath.
func (w *World) PlanSend(id HostID, plans ...SendPlan) error {
	h := w.get(id)
	if h == nil || len(h.sends)+len(plans) > 128 {
		return ErrConfig
	}
	for _, p := range plans {
		if p.Delay < 0 || p.Delay == node.Never || p.CompletionDelay < 0 {
			return ErrConfig
		}
	}
	h.sends = append(h.sends, plans...)
	return nil
}

func (w *World) respond(h *host, response Response) {
	if len(h.responses) == cap(h.responses) {
		w.err = ErrCapture
		return
	}
	h.responses = append(h.responses, response)
}

// Dispatch consumes an action, including its buffer, on both success and error.
// Injected actions must obey the same operation budgets as engine actions.
func (w *World) Dispatch(id HostID, a node.Action) (err error) {
	defer func() {
		if err != nil {
			w.err = err
		}
	}()
	h := w.live(id)
	if h == nil {
		a.Packet.Buffer.Release()
		return ErrHost
	}
	w.record(Entry{At: w.now, Host: id, Instance: h.instance, Kind: TraceAction,
		Code: uint8(a.Kind), Op: a.Op, Size: uint16(a.Packet.Buffer.Len()), Failed: a.Err != nil})
	if w.err != nil {
		a.Packet.Buffer.Release()
		return w.err
	}
	if a.Kind != node.Send && a.Kind != node.WriteTun && !a.Packet.Buffer.IsZero() {
		a.Packet.Buffer.Release()
		return ErrAction
	}
	kind, reported := a.Kind.Operation()
	if reported && (a.Kind != node.Send || a.Report) {
		limits := [node.OperationKindCount]int{
			node.StorageOperation: node.MaxStorageOperations,
			node.PolicyOperation:  node.MaxPolicyOperations,
			node.SendOperation:    node.MaxSendOperations,
			node.RosterOperation:  node.MaxRosterOperations,
			node.TrafficOperation: node.MaxTrafficOperations,
		}
		if a.Op.Instance != h.instance || a.Op.Seq == 0 || h.pending[a.Op] != 0 || h.counts[kind] == limits[kind] {
			a.Packet.Buffer.Release()
			return ErrAction
		}
		h.pending[a.Op] = kind
		h.counts[kind]++
	}
	switch a.Kind {
	case node.Persist:
		plan := StoragePlan{}
		if len(h.storage) != 0 {
			plan = h.storage[0]
			h.storage = h.storage[1:]
		}
		if err := h.store.begin(a.Op, a.Records); err != nil {
			return err
		}
		if plan.Delay == node.Never {
			return nil
		}
		if !w.schedule(scheduled{at: node.After(w.now, plan.Delay), kind: writeStorage, host: id, instance: h.instance, action: a, storage: plan}) {
			return ErrEvents
		}
	case node.Send:
		if a.Packet.Buffer.IsZero() {
			return ErrAction
		}
		plan := SendPlan{}
		if len(h.sends) != 0 {
			plan = h.sends[0]
			h.sends = h.sends[1:]
		}
		if a.Packet.Stream != nil {
			return w.queueStream(h, a, plan)
		}
		if !w.schedule(scheduled{at: node.After(w.now, plan.Delay), kind: writeUDP, host: id, instance: h.instance, action: a, send: plan}) {
			a.Packet.Buffer.Release()
			return ErrEvents
		}
	case node.RosterWork:
		if h.worker == nil {
			return ErrAction
		}
		if !w.schedule(scheduled{at: w.now, kind: workRoster, host: id, instance: h.instance, action: a}) {
			return ErrEvents
		}
	case node.ApplyPolicy:
		if _, ok := a.Target.(rostersync.PolicyChange); !ok {
			if !w.schedule(scheduled{at: w.now, kind: deliverCompletion, host: id, instance: h.instance, event: node.Event{Kind: node.PolicyDone, Op: a.Op, Revision: a.Revision, Err: node.ErrUnsupported}}) {
				return ErrEvents
			}
			return nil
		}
		plan := PolicyPlan{}
		if len(h.policies) != 0 {
			plan = h.policies[0]
			h.policies = h.policies[1:]
		}
		if plan.Delay != node.Never && !w.schedule(scheduled{at: node.After(w.now, plan.Delay), kind: writePolicy, host: id, instance: h.instance, action: a, policy: plan}) {
			return ErrEvents
		}
	case node.ReadInterfaceTraffic:
		if !w.schedule(scheduled{at: w.now, kind: deliverCompletion, host: id, instance: h.instance,
			event: node.Event{Kind: node.TrafficDone, Op: a.Op, Traffic: h.interfaceTraffic}}) {
			return ErrEvents
		}
	case node.WriteTun:
		if a.Packet.Buffer.IsZero() || a.Packet.Buffer.Len() > len(Capture{}.Data) {
			a.Packet.Buffer.Release()
			return ErrAction
		}
		plan := TunPlan{}
		if len(h.tunWrites) != 0 {
			plan = h.tunWrites[0]
			h.tunWrites = h.tunWrites[1:]
		}
		if plan.Delay == node.Never {
			a.Packet.Buffer.Release()
			return nil
		}
		if plan.Delay == 0 {
			w.writeTun(h, scheduled{action: a, tunGeneration: h.tunGeneration})
			return w.err
		}
		if !w.schedule(scheduled{at: node.After(w.now, plan.Delay), kind: writeTun, host: id, instance: h.instance, action: a, tunGeneration: h.tunGeneration}) {
			a.Packet.Buffer.Release()
			return ErrEvents
		}
	case node.ReplyControl:
		route, _ := a.Target.(wire.RouteReport)
		plan, _ := a.Target.(*node.RoutePlan)
		topo, _ := a.Target.(*node.TopologySnapshot)
		response := Response{At: w.now, ID: a.ControlID, Status: a.Status, Err: a.Err, Echo: a.Echo, Route: route, RoutePlan: plan, Topology: topo, Peers: a.Peers}
		if report, ok := a.Target.(wire.HealthReport); ok {
			response.Health = &report
		}
		w.respond(h, response)
	default:
		a.Packet.Buffer.Release()
		return ErrAction
	}
	return w.err
}

func (w *World) perform(e scheduled) {
	if e.kind == deliverDatagram {
		w.deliver(e)
		return
	}
	h := w.live(e.host)
	if h == nil || h.instance != e.instance {
		e.action.Packet.Buffer.Release()
		e.event.Packet.Buffer.Release()
		return
	}
	switch e.kind {
	case writeStorage:
		err := h.store.perform(e.action.Op, e.storage)
		if e.storage.CompletionDelay != node.Never {
			if !w.schedule(scheduled{at: node.After(w.now, e.storage.CompletionDelay), kind: deliverCompletion, host: h.id, instance: h.instance,
				event: node.Event{Kind: node.StorageDone, Op: e.action.Op, Err: err}}) {
				w.err = ErrEvents
			}
		}
	case writeUDP:
		w.writeUDP(h, e.action, e.send)
	case writeStream:
		w.writeStream(h, e.action, e.send)
	case deliverStream:
		w.deliverStream(h, e.event)
	case workRoster:
		result, err := h.worker.Do(e.action.Roster)
		if e.action.Roster.Kind == rostersync.Open {
			if snapshot := h.imports[e.action.Roster.Revision]; snapshot != nil {
				_ = snapshot.Close()
				delete(h.imports, e.action.Roster.Revision)
			}
		}
		if !w.schedule(scheduled{at: w.now, kind: deliverCompletion, host: h.id, instance: h.instance, event: node.Event{Kind: node.RosterDone, Op: e.action.Op, Err: err, Roster: &result}}) {
			w.err = ErrEvents
		}
	case writePolicy:
		w.applyPolicy(h, e)
	case writeTun:
		w.writeTun(h, e)
	case deliverCompletion:
		h.loop.PushCompletion(e.event)
	}
}
