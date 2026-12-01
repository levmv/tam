package sim

import (
	"errors"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
)

// WriteOutcome determines what survives a crash, independently of when the
// engine receives its completion or whether that completion reports an error.
type WriteOutcome uint8

const (
	Durable    WriteOutcome = iota // Atomically replaces the last durable record.
	NotWritten                     // Leaves the previous record intact.
	Incomplete                     // Stages a partial replacement, discarded on crash.
)

var (
	ErrWrite      = errors.New("sim: storage write failed")
	ErrShortWrite = errors.New("sim: incomplete storage write")
	ErrNoSpace    = errors.New("sim: storage is full")
)

// StoragePlan models a Persist operation in two stages. At dispatch + Delay,
// Outcome is applied to Store. After a further CompletionDelay, StorageDone
// reports the result to the host's Loop.
//
// The zero value makes the write durable and completes it at the current time.
// Durable with a non-nil Err models a write that reached storage before the
// adapter reported an error; it survives a crash despite the failed completion.
type StoragePlan struct {
	Delay           node.Time // Dispatch-to-write delay; Never prevents the write.
	CompletionDelay node.Time // Write-to-completion delay; Never withholds StorageDone.
	Outcome         WriteOutcome
	Err             error
}

// Store runs the production byte store on a crashable filesystem. StoragePlan
// controls when the operation runs and when its result reaches the engine.
type Store struct {
	fs         *memfs.FS
	backend    *storage.Store
	err        error
	op         node.OpID
	staged     node.Records
	incomplete bool
	public     roster.Key
	limits     roster.Limits
}

func NewStore(initial node.LoadedState) *Store {
	return newStore(initial, roster.Key{}, roster.DefaultLimits())
}

func newStore(initial node.LoadedState, public roster.Key, limits roster.Limits) *Store {
	s := &Store{fs: memfs.New(), err: initial.Err, public: public, limits: limits}
	var err error
	s.backend, err = storage.Create(s.fs, public, limits, initial.BootEpoch)
	if err != nil {
		s.err = err
	}
	return s
}
func (s *Store) Load() node.LoadedState {
	if s.err != nil {
		return node.LoadedState{Err: s.err}
	}
	if s.backend == nil {
		var err error
		s.backend, err = storage.Open(s.fs, s.public, s.limits)
		if err != nil {
			return node.LoadedState{Err: err}
		}
	}
	st := s.backend.State()
	return node.LoadedState{BootEpoch: st.BootEpoch, Target: st.Target, PolicyPending: st.PolicyPending, Branches: st.Branches}
}
func (s *Store) HasIncomplete() bool { return s.incomplete }

func (s *Store) begin(op node.OpID, records node.Records) error {
	if s.op.Seq != 0 {
		return node.ErrBusy
	}
	s.op, s.staged = op, records
	return nil
}

func (s *Store) perform(op node.OpID, plan StoragePlan) error {
	if s.op != op {
		return node.ErrOperation
	}
	if err := s.backend.Recover(); err != nil {
		return err
	}
	s.incomplete = false
	state := storage.State{BootEpoch: s.staged.BootEpoch, Target: s.staged.Target, PolicyPending: s.staged.PolicyPending, Branches: s.staged.Branches}
	switch plan.Outcome {
	case Durable:
		if err := s.backend.Save(state); err != nil {
			return err
		}
	case NotWritten:
		if plan.Err == nil {
			return ErrWrite
		}
	case Incomplete:
		s.fs.FailNextWrite(12, nil)
		_ = s.backend.Save(state)
		s.incomplete = true
		if plan.Err == nil {
			return ErrShortWrite
		}
	}
	return plan.Err
}

// Stage durably imports signed bytes and headers without accepting the target.
// The caller pins the returned snapshot until the engine has opened its own
// candidate or saved it as a target. No history or policy check is bypassed.
func (s *Store) Stage(raw []byte, headers ...[]byte) (*storage.Snapshot, error) {
	if err := s.backend.Recover(); err != nil {
		return nil, err
	}
	for _, header := range headers {
		if err := s.backend.AppendHeader(header); err != nil {
			return nil, err
		}
	}
	assembly, err := s.backend.BeginDocument(int64(len(raw)))
	if err != nil {
		return nil, err
	}
	if _, err = assembly.WriteAt(raw, 0); err != nil {
		_ = assembly.Abort()
		return nil, err
	}
	snapshot, err := assembly.Commit()
	if err != nil {
		_ = assembly.Abort()
	}
	return snapshot, err
}

func (s *Store) finish(op node.OpID) {
	if s.op == op {
		s.op, s.staged = node.OpID{}, node.Records{}
	}
}

func (s *Store) crash() {
	if s.backend != nil {
		_ = s.backend.Close()
		s.backend = nil
	}
	s.fs.Crash()
	s.op, s.staged, s.incomplete = node.OpID{}, node.Records{}, false
}
