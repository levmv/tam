package rostersync

import (
	"errors"
	"io/fs"
	"slices"

	"tam/internal/roster"
	"tam/internal/storage"
)

// The two receivers together use less than 2 MiB for the pending revisions,
// including slice growth. Wide or incomplete graphs cannot grow unbounded.
const maxFrontier = 12 << 10

type historyEntry struct {
	revision roster.Revision
	origins  uint64 // Search roots that reach this revision.
}

type historyFrontier []historyEntry

// Traversal visits revisions in descending order. All edges to a revision
// are queued by the time it reaches the top, so duplicates are removed without
// a visited map. Known tips bound the candidate walk. If needed, a second
// walk checks whether the candidate is older or shares the installed genesis.
type historyCheck struct {
	anchor, genesis roster.Revision
	branches        *roster.Branches
	track           bool
	hint            bool
	heads           []roster.Revision
	covered         uint32
	frontier        historyFrontier
	walkingKnown    bool
	visited         int
}

func newHistoryCheck(q Request, offered roster.Revision) *historyCheck {
	h := &historyCheck{anchor: q.Anchor, branches: q.Branches, track: q.TrackBranches,
		frontier: historyFrontier{{revision: q.Revision}}}
	if q.Anchor.Version != 0 {
		h.heads = append(h.heads, q.Anchor)
	}
	if q.TrackBranches && q.Branches != nil {
		h.heads = append(h.heads, q.Branches.Tips...)
		if q.Branches.Overflow.Version != 0 {
			h.heads = append(h.heads, q.Branches.Overflow)
		}
	}
	if offered.Version != 0 && offered != q.Anchor {
		h.heads = append(h.heads, offered)
	}
	if q.Kind == CheckHint {
		h.hint, h.walkingKnown = true, true
		h.frontier = h.frontier[:0]
		for _, head := range h.heads {
			if head.Version >= q.Revision.Version {
				h.frontier.push(historyEntry{revision: head})
			}
		}
	}
	return h
}

func (w *Worker) check(q Request) (Result, error) {
	r := w.find(q.Handle)
	hint := q.Kind == CheckHint
	if hint && r == nil {
		var err error
		r, err = w.add(q)
		if err != nil {
			return Result{}, err
		}
	}
	if r == nil || r.revision != q.Revision || !hint && r.snapshot == nil {
		return Result{}, storage.ErrState
	}
	var offered roster.Revision
	if w.invite != nil && w.pins.NetPublic == (roster.Key{}) {
		offered = w.invite.Anchor
	}
	var document *roster.Document
	if !hint {
		document = r.snapshot.Document()
		if offered.Version == 0 {
			if err := roster.CheckNetwork(document.Service(), w.pins); err != nil {
				return Result{}, err
			}
		}
	}
	h := r.history
	if h == nil || h.anchor != q.Anchor || h.branches != q.Branches || h.track != q.TrackBranches || h.hint != hint {
		h = newHistoryCheck(q, offered)
		r.history = h
	}
	for used := 0; used < HistoryBatch; {
		if len(h.frontier) == 0 {
			if hint {
				return Result{}, nil
			}
			if h.walkingKnown {
				if h.genesis.Version != 0 {
					return Result{}, roster.ErrHistory
				}
				return h.conflict(q.Revision), nil
			}
			if !h.track {
				if !h.coversAll() {
					return Result{}, roster.ErrHistory
				}
				if offered.Version != 0 {
					return w.checkInvitation(document)
				}
				break
			}
			if h.genesis.Version == 0 && h.coversAll() {
				break
			}
			if h.branches != nil && h.branches.Overflow.Version != 0 && !h.coversAll() {
				// Under overflow, only a possible resolution warrants more
				// history work. Unknown branches get no additional slots.
				return Result{}, roster.ErrBranchLimit
			}
			h.walkingKnown, h.visited = true, 0
			for i, head := range h.heads {
				if i == 0 && h.genesis.Version != 0 || !h.covers(i) && head.Version >= q.Revision.Version {
					h.frontier.push(historyEntry{revision: head})
				}
			}
			continue
		}
		rev := h.frontier[0].revision
		trusted := false
		if h.walkingKnown {
			if rev == q.Revision {
				return Result{Older: true}, nil
			}
			if h.genesis.Version == 0 && rev.Version < q.Revision.Version {
				if hint {
					return Result{}, nil
				}
				return h.conflict(q.Revision), nil
			}
			if !hint && rev.Version == 1 && rev != h.genesis {
				return Result{}, roster.ErrHistory
			}
		} else {
			if !h.track && len(h.heads) != 0 && h.covered == 0 && rev.Version < h.heads[0].Version && offered.Version == 0 {
				return Result{}, roster.ErrHistory
			}
			if i := slices.Index(h.heads, rev); i >= 0 {
				h.covered |= 1 << i
				trusted = h.track
				if !h.track && offered.Version == 0 && h.coversAll() {
					break
				}
			}
		}
		// Remove all copies before deciding whether to read this header. An
		// already verified path can stop once it can no longer cover a tip.
		trusted = h.frontier.drop(rev) != 0 || trusted
		if trusted && !h.needsLowerHead(rev.Version) {
			continue
		}
		if h.visited >= storage.MaxHistoryHeaders {
			if hint {
				return Result{}, nil
			}
			return Result{}, storage.ErrLimit
		}
		header, err := w.store.SignedHeader(rev)
		if errors.Is(err, fs.ErrNotExist) {
			if hint {
				used++
				continue
			}
			// A proposed anchor must be known locally. Other missing headers can
			// be obtained from the sender, including during an invited join.
			if h.walkingKnown && rev == q.Anchor {
				return Result{}, roster.ErrHistory
			}
			h.frontier.push(historyEntry{revision: rev, origins: trustedOrigin(trusted)})
			return Result{Missing: rev}, nil
		}
		if err != nil {
			return Result{}, err
		}
		h.visited++
		used++
		if rev.Version == 1 && !trusted && !hint {
			if h.genesis.Version != 0 && h.genesis != rev {
				return Result{}, roster.ErrHistory
			}
			if h.walkingKnown {
				h.genesis = roster.Revision{}
				if h.coversAll() {
					break
				}
				return h.conflict(q.Revision), nil
			}
			h.genesis = rev
		}
		if len(h.frontier)+len(header.Parents) > maxFrontier {
			if hint {
				return Result{}, nil
			}
			return Result{}, storage.ErrLimit
		}
		for _, parent := range header.Parents {
			h.frontier.push(historyEntry{revision: parent, origins: trustedOrigin(trusted)})
		}
		if used == HistoryBatch {
			return Result{More: true}, nil
		}
	}
	local, err := OpenLocal(document, w.pins, w.key)
	return Result{Local: local}, err
}

func (h *historyCheck) covers(i int) bool { return h.covered&(1<<i) != 0 }
func (h *historyCheck) coversAll() bool   { return h.covered == (1<<len(h.heads))-1 }

func (h *historyCheck) needsLowerHead(version uint64) bool {
	for i, head := range h.heads {
		if !h.covers(i) && head.Version < version {
			return true
		}
	}
	return false
}

func (h *historyCheck) conflict(candidate roster.Revision) Result {
	branches := &roster.Branches{}
	for i, head := range h.heads[1:] {
		if !h.covers(i + 1) {
			branches.Tips = append(branches.Tips, head)
		}
	}
	if len(branches.Tips) == roster.MaxBranchHeads-1 {
		branches.Overflow = candidate
	} else {
		branches.Tips = append(branches.Tips, candidate)
		slices.SortFunc(branches.Tips, roster.CompareRevision)
	}
	return Result{Branches: branches}
}

func trustedOrigin(trusted bool) uint64 {
	if trusted {
		return 1
	}
	return 0
}

func (h *historyFrontier) push(entry historyEntry) {
	frontier := append(*h, entry)
	i := len(frontier) - 1
	for i > 0 {
		parent := (i - 1) / 2
		if roster.CompareRevision(frontier[parent].revision, entry.revision) >= 0 {
			break
		}
		frontier[i] = frontier[parent]
		i = parent
	}
	frontier[i] = entry
	*h = frontier
}

func (h *historyFrontier) drop(rev roster.Revision) (origins uint64) {
	frontier := *h
	for len(frontier) > 0 && frontier[0].revision == rev {
		origins |= frontier[0].origins
		end := len(frontier) - 1
		last := frontier[end]
		frontier = frontier[:end]
		if end == 0 {
			break
		}
		i := 0
		for child := 1; child < end; child = 2*i + 1 {
			if child+1 < end && roster.CompareRevision(frontier[child+1].revision, frontier[child].revision) > 0 {
				child++
			}
			if roster.CompareRevision(last.revision, frontier[child].revision) >= 0 {
				break
			}
			frontier[i] = frontier[child]
			i = child
		}
		frontier[i] = last
	}
	*h = frontier
	return origins
}
