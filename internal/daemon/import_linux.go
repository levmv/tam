package daemon

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"slices"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

// ImportRoster stages one local stream at a time within the shared storage
// quotas. The engine checks ancestry against the current target and replies
// after durable acceptance. Once policy application starts it can outlive ctx.
func (d *Daemon) ImportRoster(ctx context.Context, input io.Reader) (_ roster.Revision, err error) {
	return d.importRoster(ctx, input, roster.Revision{}, nil)
}

// RosterSnapshot pins the signed document for the current accepted revision.
// An update can advance the target while the caller is editing this snapshot.
func (d *Daemon) RosterSnapshot(ctx context.Context) (*storage.Snapshot, error) {
	return d.rosterSnapshot(ctx, false)
}

func (d *Daemon) RosterEditSnapshot(ctx context.Context) (*storage.Snapshot, error) {
	return d.rosterSnapshot(ctx, true)
}

// RefreshRoster waits for fresh replies and for the advertised revisions to
// settle. Lack of a responding peer permits an explicitly offline edit.
func (d *Daemon) RefreshRoster(ctx context.Context) (offline bool, err error) {
	since := d.now()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		a, err := d.Control(ctx, node.Control{Kind: node.ControlRefreshRoster, Since: since})
		if err == nil {
			refresh, ok := a.Target.(node.RosterRefresh)
			if !ok {
				return false, node.ErrOperation
			}
			return !refresh.Online, nil
		}
		if !errors.Is(err, node.ErrBusy) {
			return false, err
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (d *Daemon) rosterSnapshot(ctx context.Context, edit bool) (*storage.Snapshot, error) {
	a, err := d.Control(ctx, node.Control{Kind: node.ControlStatus})
	if err != nil {
		return nil, err
	}
	s := a.Status
	if edit && s.EditErr != nil {
		return nil, s.EditErr
	}
	if s.Accepted.Version == 0 || s.Target != s.Accepted || s.PolicyPending {
		return nil, node.ErrBusy
	}
	if edit {
		if err := d.store.CheckEditBudget(); err != nil {
			return nil, err
		}
	}
	snapshot, err := d.store.OpenSnapshot(s.Accepted)
	if errors.Is(err, fs.ErrNotExist) && d.store.State().Target != s.Accepted {
		return nil, node.ErrBaseChanged
	}
	return snapshot, err
}

func (d *Daemon) PublishRoster(ctx context.Context, base roster.Revision, input io.Reader) (roster.Revision, error) {
	st := d.store.State()
	if err := st.Branches.EditError(); err != nil {
		return roster.Revision{}, err
	}
	if base.Version == 0 || st.Target != base {
		return roster.Revision{}, node.ErrBaseChanged
	}
	return d.importRoster(ctx, input, base, nil)
}

// ResolutionState captures the installed revision and complete conflict set.
func (d *Daemon) ResolutionState(ctx context.Context) (storage.State, error) {
	a, err := d.Control(ctx, node.Control{Kind: node.ControlStatus})
	if err != nil {
		return storage.State{}, err
	}
	s := a.Status
	if s.Accepted.Version == 0 || s.Target != s.Accepted || s.PolicyPending {
		return storage.State{}, node.ErrBusy
	}
	if s.Branches == nil {
		if s.EditErr != nil {
			return storage.State{}, node.ErrBusy
		}
		return storage.State{}, roster.ErrNoConflict
	}
	return storage.State{Target: s.Accepted, Branches: s.Branches}, nil
}

func (d *Daemon) ResolutionSnapshot(st storage.State, rev roster.Revision) (*storage.Snapshot, error) {
	if rev != st.Target && !st.Branches.Contains(rev) {
		return nil, roster.ErrHistory
	}
	current := d.store.State()
	if current.Target != st.Target || !current.Branches.Equal(st.Branches) {
		return nil, node.ErrBaseChanged
	}
	return d.store.OpenSnapshot(rev)
}

func (d *Daemon) PublishResolution(ctx context.Context, st storage.State, input io.Reader) (roster.Revision, error) {
	current, err := d.ResolutionState(ctx)
	if err != nil || current.Target != st.Target || !current.Branches.Equal(st.Branches) {
		return roster.Revision{}, node.ErrBaseChanged
	}
	return d.importRoster(ctx, input, st.Target, st.Branches)
}

func (d *Daemon) importRoster(ctx context.Context, input io.Reader, base roster.Revision, resolve *roster.Branches) (_ roster.Revision, err error) {
	if !d.importMu.TryLock() {
		return roster.Revision{}, node.ErrBusy
	}
	defer d.importMu.Unlock()
	if base.Version == 0 {
		buffered := bufio.NewReader(input)
		archive, err := rostersync.IsArchive(buffered)
		if err != nil {
			return roster.Revision{}, err
		}
		if archive {
			return d.importArchive(ctx, buffered)
		}
		input = buffered
	}
	var snapshot *storage.Snapshot
	if base.Version == 0 || resolve != nil {
		snapshot, err = rostersync.StageImport(d.store, input)
	} else {
		snapshot, err = rostersync.StageEdit(d.store, input, base)
	}
	if err != nil {
		return roster.Revision{}, err
	}
	defer func() { err = errors.Join(err, snapshot.Close()) }()
	if resolve != nil && !slices.Equal(snapshot.Document().Parents(), resolve.ResolutionParents(base)) {
		return roster.Revision{}, roster.ErrHistory
	}
	rev := snapshot.Document().Revision()
	if err := ctx.Err(); err != nil {
		return rev, err
	}
	_, err = d.Control(ctx, node.Control{Kind: node.ControlRosterImport, Revision: rev, Base: base, Resolve: resolve, Wait: true})
	return rev, err
}

func (d *Daemon) importArchive(ctx context.Context, input io.Reader) (_ roster.Revision, err error) {
	// Network pins are immutable after the first accepted roster. Read them
	// from the installed document so invited and initialized nodes agree.
	st := d.store.State()
	if st.Target.Version == 0 || st.PolicyPending {
		return roster.Revision{}, node.ErrBusy
	}
	current, err := d.store.OpenSnapshot(st.Target)
	if err != nil {
		return roster.Revision{}, err
	}
	network := current.Document().Service()
	if err := current.Close(); err != nil {
		return roster.Revision{}, err
	}
	revisions, pins, err := rostersync.StageArchive(ctx, d.store, input, network)
	if err != nil {
		return roster.Revision{}, err
	}
	defer func() { err = errors.Join(err, pins.Close()) }()
	if len(revisions) == 1 {
		rev := revisions[0]
		_, err := d.Control(ctx, node.Control{Kind: node.ControlRosterImport, Revision: rev, Wait: true})
		return rev, err
	}
	st = d.store.State()
	if st.PolicyPending {
		return roster.Revision{}, node.ErrBusy
	}
	conflict, err := rostersync.ReconcileArchive(ctx, d.store, st, revisions)
	if err != nil || conflict == nil {
		return st.Target, err
	}
	_, err = d.Control(ctx, node.Control{Kind: node.ControlRosterImport, Base: st.Target, Archive: conflict, Wait: true})
	return st.Target, err
}

// ExportRoster opens a consistent archive before write gets control. The
// callback writes its framing and copies the stream to the requesting client.
func (d *Daemon) ExportRoster(ctx context.Context, write func(int64, func(io.Writer) error) error) (err error) {
	a, err := d.Control(ctx, node.Control{Kind: node.ControlStatus})
	if err != nil {
		return err
	}
	if a.Status.Accepted.Version == 0 || a.Status.Target != a.Status.Accepted || a.Status.PolicyPending {
		return node.ErrBusy
	}
	view, err := d.store.OpenArchive(storage.State{Target: a.Status.Accepted, Branches: a.Status.Branches})
	if errors.Is(err, storage.ErrState) {
		return node.ErrBaseChanged
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, view.Close()) }()
	return write(rostersync.ArchiveBytes(view), func(out io.Writer) error {
		return rostersync.WriteArchive(ctx, d.store, view, out)
	})
}
