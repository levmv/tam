package sim

import (
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
)

func branchDocument(t *testing.T, s rosterWorld, parents ...roster.Revision) ([]byte, *roster.Document) {
	t.Helper()
	slices.SortFunc(parents, roster.CompareRevision)
	limits := roster.DefaultLimits()
	raw, err := s.f.Publish(parents[len(parents)-1].Version+1, parents, limits)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, s.f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	return raw, doc
}

func stageRoster(t *testing.T, s rosterWorld, raw []byte, headers ...[]byte) {
	t.Helper()
	if _, err := s.w.ImportRoster(s.hosts[0], raw, headers...); err != nil {
		t.Fatal(err)
	}
}

func advanceRoster(t *testing.T, s rosterWorld, raw []byte, headers ...[]byte) {
	t.Helper()
	stageRoster(t, s, raw, headers...)
	s.run(t, s.w.Now()+node.Second/10)
}

func TestRosterKeepsBranchesAndRequiresFullMerge(t *testing.T) {
	s := newRosterWorld(t, 1)
	id := s.hosts[0]
	target := s.initial
	var first roster.Revision
	for range 30 {
		raw, rev := s.publish(t, target.Version+1, target)
		if first.Version == 0 {
			first = rev
		}
		advanceRoster(t, s, raw)
		target = rev
	}
	store := s.w.Store(id).backend
	if st := s.status(0); st.Accepted != target || !st.DataReady || st.Branches != nil {
		t.Fatalf("linear history did not reach the tip: %+v", st)
	}
	if snap, err := store.OpenSnapshot(first); !errors.Is(err, fs.ErrNotExist) {
		if snap != nil {
			_ = snap.Close()
		}
		t.Fatalf("superseded linear body remained on disk: %v", err)
	}
	if _, err := store.Header(first); err != nil {
		t.Fatal(err)
	}
	_, orphan := branchDocument(t, s, s.initial)
	if err := store.AppendHeader(orphan.HeaderBytes()); err != nil {
		t.Fatal(err)
	}
	if st := s.status(0); st.EditErr != nil || st.Branches != nil {
		t.Fatal("the journal alone was treated as branch evidence")
	}

	branchRaw, branch := branchDocument(t, s, s.initial)
	if err := s.w.PlanStorage(id, StoragePlan{CompletionDelay: 3 * node.Second}); err != nil {
		t.Fatal(err)
	}
	advanceRoster(t, s, branchRaw)
	if st := s.status(0); st.Branches != nil || !st.DataReady || !errors.Is(st.EditErr, roster.ErrConflict) {
		t.Fatalf("pending branch write changed the active policy or allowed editing: %+v", st)
	}
	if err := s.w.Crash(id); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Restart(id); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+node.Second/10)
	store = s.w.Store(id).backend
	if st := s.status(0); st.Accepted != target || !st.DataReady || !st.Branches.Contains(branch.Revision()) {
		t.Fatalf("restart lost the conflict or changed the policy: %+v", st)
	}
	snap, err := store.OpenSnapshot(branch.Revision())
	if err != nil {
		t.Fatal("restart lost the conflict body", err)
	}
	if err := snap.Close(); err != nil {
		t.Fatal(err)
	}

	laterRaw, later := branchDocument(t, s, branch.Revision())
	advanceRoster(t, s, laterRaw)
	if st := s.status(0); st.Accepted != target || st.Branches.Contains(branch.Revision()) || !st.Branches.Contains(later.Revision()) {
		t.Fatalf("the tip of the other branch did not advance: %+v", st)
	}
	thirdRaw, third := branchDocument(t, s, s.initial)
	advanceRoster(t, s, thirdRaw)
	partialRaw, partial := branchDocument(t, s, target, later.Revision())
	advanceRoster(t, s, partialRaw)
	if st := s.status(0); st.Accepted != target || !st.Branches.Contains(partial.Revision()) || !st.Branches.Contains(third.Revision()) {
		t.Fatalf("partial merge did not leave the installed policy in place: %+v", st)
	}
	mergedRaw, merged := branchDocument(t, s, partial.Revision(), third.Revision())
	advanceRoster(t, s, mergedRaw)
	if st := s.status(0); st.Accepted != merged.Revision() || st.Branches != nil || st.EditErr != nil || !st.DataReady {
		t.Fatalf("complete merge did not resolve the conflict: %+v", st)
	}
	advanceRoster(t, s, branchRaw)
	if st := s.status(0); st.Accepted != merged.Revision() || st.Branches != nil || st.EditErr != nil {
		t.Fatal("reimporting a merged ancestor rolled back the roster or reopened the conflict")
	}
	lateRaw, late := branchDocument(t, s, s.initial)
	advanceRoster(t, s, lateRaw)
	if st := s.status(0); st.Accepted != merged.Revision() || !st.Branches.Contains(late.Revision()) {
		t.Fatalf("late branch was missed: %+v", st)
	}
}

func TestRosterMergeWaitsForMissingHistory(t *testing.T) {
	s := newRosterWorld(t, 1)
	currentRaw, current := branchDocument(t, s, s.initial)
	advanceRoster(t, s, currentRaw)
	_, branch := branchDocument(t, s, s.initial)
	_, child := branchDocument(t, s, branch.Revision())
	mergedRaw, merged := branchDocument(t, s, current.Revision(), child.Revision())
	advanceRoster(t, s, mergedRaw)
	if st := s.status(0); st.Accepted != current.Revision() || st.Branches != nil || !errors.Is(st.RosterErr, roster.ErrHistory) {
		t.Fatalf("incomplete history changed the roster: %+v", st)
	}
	advanceRoster(t, s, mergedRaw, branch.HeaderBytes(), child.HeaderBytes())
	if st := s.status(0); st.Accepted != merged.Revision() || st.Branches != nil || !st.DataReady {
		t.Fatalf("restored history did not allow the merge: %+v", st)
	}
	limits := roster.DefaultLimits()
	foreign, err := s.f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	genesis, err := roster.ParseDocument(foreign, s.f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	invalid, _ := branchDocument(t, s, merged.Revision(), genesis.Revision())
	advanceRoster(t, s, invalid, genesis.HeaderBytes())
	if st := s.status(0); st.Accepted != merged.Revision() || st.Branches != nil || !errors.Is(st.RosterErr, roster.ErrHistory) {
		t.Fatalf("a signed merge from another genesis changed the roster: %+v", st)
	}
}

func TestRosterPersistsConflictBudgetEvidence(t *testing.T) {
	s := newRosterWorld(t, 1)
	raw, installed := branchDocument(t, s, s.initial)
	advanceRoster(t, s, raw)
	parents := []roster.Revision{installed.Revision()}
	for range roster.MaxBranchHeads {
		raw, doc := branchDocument(t, s, s.initial)
		advanceRoster(t, s, raw)
		parents = append(parents, doc.Revision())
	}
	witness := parents[len(parents)-1]
	if st := s.status(0); st.Accepted != installed.Revision() || !errors.Is(st.EditErr, roster.ErrBranchLimit) || st.Branches.Overflow != witness || !st.DataReady {
		t.Fatalf("branch budget did not pin the overflow proof: %+v", st)
	}
	id := s.hosts[0]
	if err := s.w.Crash(id); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Restart(id); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+node.Second/10)
	if st := s.status(0); !errors.Is(st.EditErr, roster.ErrBranchLimit) || st.Branches.Overflow != witness || !st.DataReady {
		t.Fatalf("restart lost the budget witness: %+v", st)
	}
	missingRaw, _ := branchDocument(t, s, slices.Clone(parents[:len(parents)-1])...)
	advanceRoster(t, s, missingRaw)
	if st := s.status(0); st.Accepted != installed.Revision() || st.Branches.Overflow != witness {
		t.Fatalf("a merge omitting the witness changed the state: %+v", st)
	}
	allRaw, all := branchDocument(t, s, parents...)
	advanceRoster(t, s, allRaw)
	if st := s.status(0); st.Accepted != all.Revision() || st.Branches != nil || st.EditErr != nil {
		t.Fatalf("a merge covering the whole conflict did not resolve it: %+v", st)
	}
}

func TestPeersRetainDifferentInstalledBranchesAfterReconnect(t *testing.T) {
	s := newRosterWorld(t, 2)
	left, right := s.hosts[0], s.hosts[1]
	paths := [][2]netip.AddrPort{{sessionAddress(0), sessionAddress(1)}, {sessionAddress(1), sessionAddress(0)}}
	for _, path := range paths {
		if err := s.w.SetPath(path[0], path[1], Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	leftRaw, leftTwo := branchDocument(t, s, s.initial)
	advanceRoster(t, s, leftRaw)
	leftRaw, leftThree := branchDocument(t, s, leftTwo.Revision())
	advanceRoster(t, s, leftRaw)
	rightRaw, rightTwo := branchDocument(t, s, s.initial)
	if _, err := s.w.ImportRoster(right, rightRaw); err != nil {
		t.Fatal(err)
	}
	s.run(t, s.w.Now()+node.Second)
	for _, path := range paths {
		if err := s.w.SetPath(path[0], path[1], Path{MinDelay: node.Second / 100, MaxDelay: node.Second / 100}); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 45*node.Second)
	for index, own := range []roster.Revision{leftThree.Revision(), rightTwo.Revision()} {
		other := []roster.Revision{rightTwo.Revision(), leftThree.Revision()}[index]
		if st := s.status(index); st.Accepted != own || !st.Branches.Contains(other) || !st.DataReady {
			t.Fatalf("node %d switched branches or missed the conflict: %+v", index+1, st)
		}
	}
	s.sendData(t, 0)
	s.run(t, s.w.Now()+node.Second)
	if len(s.w.Tun(right)) != 1 || s.w.get(left).policyWrites != 1 || s.w.get(right).policyWrites != 1 {
		t.Fatal("recording the conflict interrupted the installed policy")
	}
}
