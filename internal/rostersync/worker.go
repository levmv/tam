package rostersync

import (
	"errors"
	"io"
	"io/fs"

	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/wire"
)

const (
	MaxReceivers = 2
	// Reserve enough disk space in the budget for two maximum-size documents.
	MaxAssemblyBytes = MaxReceivers * roster.MaxDocumentBytes
	HistoryBatch     = 256
)

type WorkKind uint8

const (
	WriteChunk WorkKind = iota + 1
	Finish
	Open
	Check
	PutHeader
	ReadChunk
	Discard
	Accept
	CheckHint
	LookupRevision
)

// Request transfers ownership of Data to the worker. Each incoming document
// has a unique nonzero Handle. Discard releases the corresponding files.
// Check walks at most HistoryBatch revisions and can request a missing header.
// TrackBranches uses a durable target as the base for conflict detection.
// Accept keeps the candidate as the snapshot to serve to peers.
type Request struct {
	Kind             WorkKind
	Handle           uint64
	Revision, Anchor roster.Revision
	Branches         *roster.Branches // Verified tips against which Check runs.
	Pin              *roster.Branches // Open retains these additional archive bodies.
	TrackBranches    bool
	Object           uint8
	Offset, Total    uint32
	Data             []byte
}

// Result hands Data and Local to the caller. The worker keeps ownership of
// any open files.
type Result struct {
	Data     []byte
	Total    uint32
	Missing  roster.Revision
	More     bool
	Local    *Local
	Version  uint64           // LookupRevision returns zero when the hash is unknown.
	Older    bool             // Already covered by the target or a known branch.
	Branches *roster.Branches // Persist these tips without changing the policy.
}

type receiver struct {
	handle   uint64
	revision roster.Revision
	total    uint32
	assembly *storage.Assembly
	snapshot *storage.Snapshot
	pins     *storage.DocumentPins
	chunks   []uint64
	written  int
	history  *historyCheck
}

// Worker borrows Store and Keys until Close. The owner serializes Do and Close
// and closes the worker before its store. It holds up to two incoming files,
// the accepted snapshot, and one cached branch. Do performs I/O and section
// decryption outside the engine; it creates no goroutines or clocks.
type Worker struct {
	store     *storage.Store
	pins      roster.Service
	key       *keys.Node
	invite    *join.Invite
	limits    roster.Limits
	receivers [MaxReceivers]*receiver
	bytes     int64
	serving   *storage.Snapshot
	branch    *storage.Snapshot
	closed    bool
}

func New(store *storage.Store, pins roster.Service, key *keys.Node) (*Worker, error) {
	if store == nil || key.IsClosed() {
		return nil, storage.ErrState
	}
	if err := roster.ValidateService(pins); err != nil {
		return nil, err
	}
	public, limits := store.RosterConfig()
	if public != pins.NetPublic {
		return nil, roster.ErrNetwork
	}
	return &Worker{store: store, pins: pins, key: key, limits: limits}, nil
}

// NewInvited starts with just the network key pinned by the invitation. The
// first accepted document supplies the remaining pins for ordinary updates.
func NewInvited(store *storage.Store, i join.Invite, key *keys.Node) (*Worker, error) {
	if err := i.Validate(); err != nil {
		return nil, err
	}
	if store == nil || key.IsClosed() {
		return nil, storage.ErrState
	}
	public, limits := store.RosterConfig()
	if public != i.NetPublic {
		return nil, roster.ErrNetwork
	}
	return &Worker{store: store, key: key, limits: limits, invite: &i}, nil
}

// Load opens the saved target and keeps it for serving to peers until Accept
// replaces it. If its own view is unusable, Local.Err tells the engine to
// restore blocking filters on startup.
func (w *Worker) Load() (*Local, error) {
	if w.closed {
		return nil, storage.ErrClosed
	}
	st := w.store.State()
	if w.serving != nil {
		if err := w.serving.Close(); err != nil {
			w.serving = nil
			return nil, err
		}
		w.serving = nil
	}
	if st.Target.Version == 0 {
		return nil, nil
	}
	snapshot, err := w.store.OpenSnapshot(st.Target)
	if err != nil {
		return nil, err
	}
	return w.LoadTarget(snapshot)
}

// LoadTarget takes ownership of the snapshot from OpenWithTarget, even on
// error. It is for startup, before the worker has opened a serving snapshot.
func (w *Worker) LoadTarget(snapshot *storage.Snapshot) (*Local, error) {
	if w.closed || w.serving != nil {
		if snapshot != nil {
			return nil, errors.Join(storage.ErrState, snapshot.Close())
		}
		return nil, storage.ErrState
	}
	target := w.store.State().Target
	if snapshot == nil {
		if target == (roster.Revision{}) {
			return nil, nil
		}
		return nil, storage.ErrState
	}
	if snapshot.Document().Revision() != target {
		return nil, errors.Join(storage.ErrState, snapshot.Close())
	}
	document := snapshot.Document()
	if w.invite != nil {
		// This target survived the history and invitation checks before Save.
		w.pins = document.Service()
	}
	local, err := OpenLocal(document, w.pins, w.key)
	if err == nil && w.invite != nil && local.Policy != nil && local.Policy.View.Self.Identity.NodeID != w.invite.NodeID {
		err = join.ErrWrongNode
	}
	if err != nil {
		return nil, errors.Join(err, snapshot.Close())
	}
	w.serving = snapshot
	return local, nil
}

func (w *Worker) find(handle uint64) *receiver {
	for _, r := range w.receivers {
		if r != nil && r.handle == handle {
			return r
		}
	}
	return nil
}

func (w *Worker) add(q Request) (*receiver, error) {
	if q.Handle == 0 || q.Revision.Version == 0 || q.Revision.Hash == (roster.Key{}) {
		return nil, storage.ErrState
	}
	for i, r := range w.receivers {
		if r == nil {
			r = &receiver{handle: q.Handle, revision: q.Revision}
			w.receivers[i] = r
			return r, nil
		}
	}
	return nil, storage.ErrLimit
}

func (w *Worker) Do(q Request) (Result, error) {
	if w.closed {
		return Result{}, storage.ErrClosed
	}
	if q.Kind != Discard && q.Kind != Accept {
		if err := w.store.Recover(); err != nil {
			return Result{}, err
		}
	}
	switch q.Kind {
	case LookupRevision:
		rev, err := w.store.RevisionForHash(q.Revision.Hash)
		if errors.Is(err, fs.ErrNotExist) {
			return Result{}, nil
		}
		return Result{Version: rev.Version}, err
	case Discard:
		return Result{}, w.discard(q.Handle)
	case Accept:
		return Result{}, w.accept(q)
	case ReadChunk:
		return w.read(q)
	case PutHeader:
		return Result{}, w.store.AppendHeaderFor(q.Data, q.Revision)
	case Open:
		if w.find(q.Handle) != nil {
			return Result{}, storage.ErrState
		}
		r, err := w.add(q)
		if err != nil {
			return Result{}, err
		}
		r.snapshot, err = w.store.OpenSnapshot(q.Revision)
		if err == nil && q.Pin != nil {
			r.pins, err = w.store.PinDocuments(q.Pin.ResolutionParents(q.Revision))
		}
		if err != nil {
			_ = w.discard(q.Handle)
		}
		return Result{}, err
	case WriteChunk:
		return Result{}, w.write(q)
	case Finish:
		r := w.find(q.Handle)
		if r == nil || r.assembly == nil || r.revision != q.Revision || r.written != (int(r.total)+wire.RosterChunkBytes-1)/wire.RosterChunkBytes {
			return Result{}, storage.ErrState
		}
		snapshot, err := r.assembly.CommitRevision(q.Revision)
		if err != nil {
			return Result{}, err
		}
		r.assembly = nil
		r.snapshot = snapshot
		return Result{}, nil
	case Check, CheckHint:
		return w.check(q)
	default:
		return Result{}, storage.ErrState
	}
}

func (w *Worker) write(q Request) error {
	if q.Total == 0 || int64(q.Total) > int64(w.limits.Body)+roster.MaxHeaderBytes+roster.SignatureSize || q.Offset >= q.Total || q.Offset%wire.RosterChunkBytes != 0 || len(q.Data) != min(wire.RosterChunkBytes, int(q.Total-q.Offset)) {
		return roster.ErrSize
	}
	r := w.find(q.Handle)
	if r == nil {
		var err error
		r, err = w.add(q)
		if err != nil {
			return err
		}
	}
	if r.revision != q.Revision || r.snapshot != nil {
		return storage.ErrState
	}
	if r.assembly == nil {
		if w.bytes+int64(q.Total) > MaxAssemblyBytes {
			_ = w.discard(q.Handle)
			return storage.ErrLimit
		}
		var err error
		r.history = nil
		r.assembly, err = w.store.BeginDocument(int64(q.Total))
		if err != nil {
			_ = w.discard(q.Handle)
			return err
		}
		r.total = q.Total
		w.bytes += int64(q.Total)
		count := (int(q.Total) + wire.RosterChunkBytes - 1) / wire.RosterChunkBytes
		r.chunks = make([]uint64, (count+63)/64)
	}
	if r.total != q.Total {
		return storage.ErrState
	}
	chunk := q.Offset / wire.RosterChunkBytes
	mask := uint64(1) << (chunk % 64)
	if r.chunks[chunk/64]&mask != 0 {
		return roster.ErrValue
	}
	n, err := r.assembly.WriteAt(q.Data, int64(q.Offset))
	if err == nil && n != len(q.Data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return err
	}
	r.chunks[chunk/64] |= mask
	r.written++
	return nil
}

func (w *Worker) read(q Request) (Result, error) {
	if q.Offset%wire.RosterChunkBytes != 0 {
		return Result{}, roster.ErrValue
	}
	if q.Object == wire.RosterHeader {
		raw, err := w.store.Header(q.Revision)
		if err != nil {
			return Result{}, err
		}
		if uint64(q.Offset) >= uint64(len(raw)) {
			return Result{}, roster.ErrSize
		}
		return Result{Total: uint32(len(raw)), Data: raw[int(q.Offset):min(len(raw), int(q.Offset)+wire.RosterChunkBytes)]}, nil
	}
	if q.Object != wire.RosterDocument {
		return Result{}, roster.ErrValue
	}
	snapshot := w.serving
	if snapshot == nil || snapshot.Document().Revision() != q.Revision {
		snapshot = nil
		// Acceptance and its cleanup job can race the next persisted target.
		// The candidate's existing descriptor remains readable even if its
		// name has already been replaced; do not reopen or rehash the body.
		for _, r := range w.receivers {
			if r != nil && r.snapshot != nil && r.revision == q.Revision {
				snapshot = r.snapshot
				break
			}
		}
	}
	if snapshot == nil {
		if !w.store.State().Branches.Contains(q.Revision) {
			return Result{}, fs.ErrNotExist
		}
		if w.branch == nil || w.branch.Document().Revision() != q.Revision {
			if w.branch != nil {
				err := w.branch.Close()
				w.branch = nil
				if err != nil {
					return Result{}, err
				}
			}
			branch, err := w.store.OpenSnapshot(q.Revision)
			if err != nil {
				return Result{}, err
			}
			w.branch = branch
		}
		snapshot = w.branch
	}
	size := snapshot.Document().Size()
	if int64(q.Offset) >= size {
		return Result{}, roster.ErrSize
	}
	data := make([]byte, min(wire.RosterChunkBytes, int(size-int64(q.Offset))))
	n, err := snapshot.ReadAt(data, int64(q.Offset))
	if n != len(data) && err == nil {
		err = io.ErrUnexpectedEOF
	}
	return Result{Data: data, Total: uint32(size)}, err
}

func (w *Worker) discard(handle uint64) (err error) {
	for i, r := range w.receivers {
		if r == nil || r.handle != handle {
			continue
		}
		if r.assembly != nil {
			err = r.assembly.Abort()
		}
		if r.snapshot != nil {
			err = errors.Join(err, r.snapshot.Close())
		}
		if r.pins != nil {
			err = errors.Join(err, r.pins.Close())
		}
		w.bytes -= int64(r.total)
		w.receivers[i] = nil
		break
	}
	if w.branch != nil && !w.store.State().Branches.Contains(w.branch.Document().Revision()) {
		err = errors.Join(err, w.branch.Close())
		w.branch = nil
	}
	return err
}

func (w *Worker) accept(q Request) error {
	r := w.find(q.Handle)
	if r == nil || r.snapshot == nil || r.revision != q.Revision {
		return storage.ErrState
	}
	if w.serving != nil && w.serving.Document().Revision().Version > q.Revision.Version {
		return w.discard(q.Handle)
	}
	previous := w.serving
	w.serving, r.snapshot = r.snapshot, nil
	if w.invite != nil && w.pins.NetPublic == (roster.Key{}) {
		w.pins = w.serving.Document().Service()
	}
	err := w.discard(q.Handle)
	if previous != nil {
		err = errors.Join(err, previous.Close())
	}
	return err
}

func (w *Worker) Close() (err error) {
	if w.closed {
		return nil
	}
	w.closed = true
	for _, r := range w.receivers {
		if r != nil {
			err = errors.Join(err, w.discard(r.handle))
		}
	}
	if w.serving != nil {
		err = errors.Join(err, w.serving.Close())
		w.serving = nil
	}
	if w.branch != nil {
		err = errors.Join(err, w.branch.Close())
		w.branch = nil
	}
	return err
}

func (w *Worker) checkInvitation(document *roster.Document) (Result, error) {
	local, err := OpenLocal(document, document.Service(), w.key)
	if err != nil {
		return Result{}, err
	}
	if local.Err != nil {
		return Result{}, local.Err
	}
	if err := w.invite.CheckView(local.Policy.View); err != nil {
		return Result{}, err
	}
	return Result{Local: local}, nil
}
