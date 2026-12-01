package roster

import (
	"bytes"
	"cmp"
	"errors"
	"slices"
)

// MaxBranchHeads includes the installed revision. At the limit, the first
// extra branch is kept as evidence for recovery and further updates stop.
const MaxBranchHeads = 16

var (
	ErrConflict    = errors.New("roster: conflicting branches")
	ErrNoConflict  = errors.New("roster: no known conflict")
	ErrBranchLimit = errors.New("roster: conflict branch limit reached")
)

// Branches is an immutable list of verified branch tips besides the installed
// revision. Tips are ordered by revision. Overflow pins the first branch
// that exceeded the budget. A nil value means there is no known conflict.
type Branches struct {
	Tips     []Revision
	Overflow Revision
}

func (b *Branches) Contains(rev Revision) bool {
	return b != nil && (b.Overflow.Version != 0 && b.Overflow == rev || slices.Contains(b.Tips, rev))
}

func (b *Branches) EditError() error {
	if b == nil {
		return nil
	}
	if b.Overflow.Version != 0 {
		return ErrBranchLimit
	}
	return ErrConflict
}

func (b *Branches) Equal(other *Branches) bool {
	if b == nil || other == nil {
		return b == other
	}
	return b.Overflow == other.Overflow && slices.Equal(b.Tips, other.Tips)
}

// ResolutionParents returns the canonical parent list for a signed merge.
func (b *Branches) ResolutionParents(base Revision) []Revision {
	parents := []Revision{base}
	if b != nil {
		parents = append(parents, b.Tips...)
		if b.Overflow.Version != 0 {
			parents = append(parents, b.Overflow)
		}
	}
	slices.SortFunc(parents, CompareRevision)
	return parents
}

func CompareRevision(a, b Revision) int {
	if order := cmp.Compare(a.Version, b.Version); order != 0 {
		return order
	}
	return bytes.Compare(a.Hash[:], b.Hash[:])
}
