package node

import "errors"

type OperationKind uint8

const (
	StorageOperation OperationKind = iota + 1
	PolicyOperation
	SendOperation
	RosterOperation
	TrafficOperation
	// OperationKindCount bounds arrays indexed by OperationKind, including zero.
	OperationKindCount
)

const (
	MaxStorageOperations = 1
	MaxPolicyOperations  = 1
	MaxSendOperations    = 64
	MaxRosterOperations  = 2
	MaxTrafficOperations = 1
	MaxOperations        = MaxStorageOperations + MaxPolicyOperations + MaxSendOperations + MaxRosterOperations + MaxTrafficOperations
)

var ErrOperation = errors.New("node: invalid or exhausted operation identity")

type operation struct {
	id     OpID
	kind   OperationKind
	active bool
}

// Operations tracks in-flight adapter work against per-kind concurrency limits.
// Cancelled operations keep their slots until Complete receives the matching
// completion, so cancellation cannot overcommit Loop's MaxOperations completion
// slots. Operations belongs to the engine's single owner.
type Operations struct {
	instance uint32
	sequence uint64
	slots    [MaxOperations]operation
	counts   [OperationKindCount]int
}

// Operation reports which kind of pending operation this event completes.
func (kind EventKind) Operation() (OperationKind, bool) {
	switch kind {
	case StorageDone:
		return StorageOperation, true
	case PolicyDone:
		return PolicyOperation, true
	case SendDone:
		return SendOperation, true
	case RosterDone:
		return RosterOperation, true
	case TrafficDone:
		return TrafficOperation, true
	default:
		return 0, false
	}
}

// Operation reports the kind used when this action requests a completion.
// Send requests one only when Action.Report is set.
func (kind ActionKind) Operation() (OperationKind, bool) {
	switch kind {
	case Persist:
		return StorageOperation, true
	case ApplyPolicy:
		return PolicyOperation, true
	case Send:
		return SendOperation, true
	case RosterWork:
		return RosterOperation, true
	case ReadInterfaceTraffic:
		return TrafficOperation, true
	default:
		return 0, false
	}
}

func NewOperations(instance uint32) Operations { return Operations{instance: instance} }

func operationLimit(kind OperationKind) int {
	switch kind {
	case StorageOperation:
		return MaxStorageOperations
	case PolicyOperation:
		return MaxPolicyOperations
	case SendOperation:
		return MaxSendOperations
	case RosterOperation:
		return MaxRosterOperations
	case TrafficOperation:
		return MaxTrafficOperations
	default:
		return 0
	}
}

func (o *Operations) Start(kind OperationKind) (OpID, error) {
	limit := operationLimit(kind)
	if o.instance == 0 || limit == 0 || o.sequence == ^uint64(0) {
		return OpID{}, ErrOperation
	}
	if o.counts[kind] == limit {
		return OpID{}, ErrBusy
	}
	for i := range o.slots {
		if o.slots[i].id.Seq == 0 {
			o.sequence++
			id := OpID{Instance: o.instance, Seq: o.sequence}
			o.slots[i] = operation{id: id, kind: kind, active: true}
			o.counts[kind]++
			return id, nil
		}
	}
	return OpID{}, ErrBusy
}

func (o *Operations) Cancel(id OpID) bool {
	for i := range o.slots {
		if id.Seq != 0 && o.slots[i].id == id {
			o.slots[i].active = false
			return true
		}
	}
	return false
}

// Complete returns (found, stillActive). A completion of the wrong kind cannot
// release a slot, even when its numeric identity is otherwise correct.
func (o *Operations) Complete(kind OperationKind, id OpID) (bool, bool) {
	if id.Instance != o.instance || id.Seq == 0 {
		return false, false
	}
	for i := range o.slots {
		if o.slots[i].id == id && o.slots[i].kind == kind {
			active := o.slots[i].active
			o.slots[i] = operation{}
			o.counts[kind]--
			return true, active
		}
	}
	return false, false
}

func (o *Operations) Pending() int {
	return o.counts[StorageOperation] + o.counts[PolicyOperation] + o.counts[SendOperation] + o.counts[RosterOperation] + o.counts[TrafficOperation]
}
