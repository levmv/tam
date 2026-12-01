package rostersync

import (
	"context"
	"errors"
	"io/fs"
	"math/bits"
	"slices"

	"tam/internal/roster"
	"tam/internal/storage"
)

// ArchiveConflict is the verified outcome of importing several branch heads
// together. Persist it only while the original policy and tips are current.
type ArchiveConflict struct {
	Previous *roster.Branches
	Next     *roster.Branches
}

// ReconcileArchive verifies the union of installed and imported branch heads.
// It leaves policy selection to the engine. A multi-head archive cannot win
// by the order of its documents.
func ReconcileArchive(ctx context.Context, store *storage.Store, current storage.State, offered []roster.Revision) (*ArchiveConflict, error) {
	if current.Target.Version == 0 || len(offered) < 2 || len(offered) > roster.MaxBranchHeads+1 {
		return nil, ErrImport
	}
	roots := current.Branches.ResolutionParents(current.Target)
	var incoming uint64
	for _, rev := range offered {
		i := slices.Index(roots, rev)
		if i < 0 {
			i = len(roots)
			roots = append(roots, rev)
		}
		incoming |= 1 << i
	}
	maximal := (uint64(1) << len(roots)) - 1
	remoteMaximal := incoming
	var frontier historyFrontier
	for i, rev := range roots {
		frontier.push(historyEntry{revision: rev, origins: 1 << i})
	}
	var genesis roster.Revision
	for count := 0; len(frontier) != 0; count++ {
		if count >= storage.MaxHistoryHeaders {
			return nil, storage.ErrHistoryLimit
		}
		if count%HistoryBatch == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		rev := frontier[0].revision
		origins := frontier.drop(rev)
		if i := slices.Index(roots, rev); i >= 0 {
			self := uint64(1) << i
			if origins&^self != 0 {
				maximal &^= self
			}
			if (origins&incoming)&^self != 0 {
				remoteMaximal &^= self
			}
		}
		header, err := store.SignedHeader(rev)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, roster.ErrHistory
		}
		if err != nil {
			return nil, err
		}
		if rev.Version == 1 {
			if genesis.Version != 0 && genesis != rev {
				return nil, roster.ErrHistory
			}
			genesis = rev
		}
		if len(frontier)+len(header.Parents) > maxFrontier {
			return nil, storage.ErrHistoryLimit
		}
		for _, parent := range header.Parents {
			frontier.push(historyEntry{revision: parent, origins: origins})
		}
	}
	if bits.OnesCount64(remoteMaximal) < 2 {
		return nil, ErrImport
	}
	if bits.OnesCount64(maximal) == 1 {
		// This node has already accepted a descendant of the whole archive.
		return nil, nil
	}
	var tips []roster.Revision
	for i, rev := range roots {
		if maximal&(1<<i) != 0 && rev != current.Target {
			tips = append(tips, rev)
		}
	}
	if len(tips) > roster.MaxBranchHeads {
		return nil, roster.ErrBranchLimit
	}
	slices.SortFunc(tips, roster.CompareRevision)
	branches := &roster.Branches{Tips: tips}
	if len(tips) == roster.MaxBranchHeads {
		branches.Tips, branches.Overflow = tips[:len(tips)-1], tips[len(tips)-1]
	}
	if current.Branches.Equal(branches) {
		return nil, current.Branches.EditError()
	}
	return &ArchiveConflict{Previous: current.Branches, Next: branches}, nil
}
