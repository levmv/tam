package node

import (
	"bytes"
	"math"

	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/wire"
)

const maxRosterServes = 32

// receiveStep tracks one candidate. Older peer hints are checked before
// download. Local imports open a staged document. When checkHistory needs
// an ancestor, fetchHeader and storeHeader run before it tries again.
// A verified candidate waits in localReady for the policy transition.
// Accept and discard release the slot after any in-flight job completes.
type receiveStep uint8

const (
	fetchDocument receiveStep = iota + 1
	checkHint
	openDocument
	finishDocument
	checkHistory
	fetchHeader
	storeHeader
	localReady
	discardDocument
	acceptDocument
)

type rosterReceive struct {
	handle                           uint64
	revision, missing, checkedAnchor roster.Revision
	checkedBranches                  *roster.Branches
	branch                           *roster.Branches
	base                             roster.Revision // Nonzero for an edit of a local snapshot.
	resolve                          *roster.Branches
	archive                          *rostersync.ArchiveConflict
	editDeadline                     Time       // Absolute deadline for starting to apply an edit. Zero means unset.
	peer                             *peerState // Admitted peer, or nil for a local import.
	step                             receiveStep
	busy                             bool // Wait for this worker job before discarding the file.
	local                            *rostersync.Local
	total, offset                    uint32 // Object size and start of the current window.
	received, written                uint64 // One bit per chunk received or written in this window.
	chunks                           [wire.RosterWindow][]byte
	header                           []byte
	retry, expires                   Time
	started                          bool
	controlID                        uint64 // Optional local caller waiting for durable acceptance.
	importErr                        error
}

type rosterServe struct {
	peer        *peerState
	revision    roster.Revision
	object      uint8
	offset, end uint32
	expires     Time
	busy        bool
	part        *wire.Roster
}

type rosterJob struct {
	op      OpID
	request rostersync.Request
	receive *rosterReceive
	serve   *rosterServe
}

type rosterEngine struct {
	node          *Node
	config        RosterConfig
	records       Records
	accepted      *rostersync.Local
	applied       *Policy
	transition    *policyTransition
	paused        bool
	kernelDirty   bool
	deadline      Time
	work          bool
	streamBlocked bool
	serial        uint64
	receivers     [rostersync.MaxReceivers]*rosterReceive
	serves        [maxRosterServes]*rosterServe
	jobs          [MaxRosterOperations]rosterJob
	announced     [256]roster.Revision
	sendBudget    tokenBucket
	serveCursor   int
	serveBranch   roster.Revision
	branchAfter   Time
}

func (r *rosterEngine) peerCurrent(p *peerState) bool {
	e := r.node.sessions
	return e != nil && e.self != 0 && p != nil && e.peers[p.identity.NodeID] == p && p.direct
}

func (r *rosterEngine) link(p *peerState) *linkState {
	if !r.peerCurrent(p) {
		return nil
	}
	e := r.node.sessions
	var confirmed *linkState
	for _, l := range p.links {
		if l == nil {
			continue
		}
		if e.pathUsable(l) {
			return l
		}
		if confirmed == nil && e.pathConfirmed(l) {
			// Short roster chunks can still pass before UDP proves its full MTU.
			confirmed = l
		}
	}
	return confirmed
}

func (r *rosterEngine) observe(p *peerState, rev roster.Revision) {
	if rev.Version == 0 || rev.Hash == (roster.Key{}) {
		return
	}
	if e := r.node.sessions; e != nil && e.bootstrap != 0 {
		a := r.config.Invite.Anchor
		if rev.Version < a.Version || rev.Version == a.Version && rev != a || rev.Version < p.rosterHint.Version {
			return
		}
	}
	p.rosterHint = rev
	r.work = true
}

func (r *rosterEngine) wantRoster(p *peerState) bool {
	return r.wantRevision(p, p.rosterHint) || r.wantRevision(p, r.lsaHint(p))
}

func (r *rosterEngine) lsaHint(p *peerState) roster.Revision {
	if r.node.now >= p.lsaHintUntil {
		return roster.Revision{}
	}
	return p.lsaRosterHint
}

func (r *rosterEngine) wantRevision(p *peerState, hint roster.Revision) bool {
	limited := hint == p.rosterOverLimit && p.rosterLimit == r.records.Branches
	return hint.Version != 0 && hint != r.records.Target && hint != p.rosterChecked && !limited && !r.records.Branches.Contains(hint)
}

func (r *rosterEngine) bootstrapSuperseded(rev roster.Revision) bool {
	e := r.node.sessions
	if e == nil || e.bootstrap == 0 {
		return false
	}
	hint := e.peers[r.config.Invite.Bootstrap.PeerID].rosterHint
	return hint.Version != 0 && hint.Version >= rev.Version && hint != rev
}

func (r *rosterEngine) newReceive(rev roster.Revision, peer *peerState, step receiveStep) error {
	if rev.Version == 0 || rev.Hash == (roster.Key{}) {
		return roster.ErrValue
	}
	for _, v := range r.receivers {
		if v == nil {
			continue
		}
		if v.revision == rev {
			return nil
		}
		if e := r.node.sessions; e != nil && e.bootstrap != 0 {
			return ErrBusy
		}
	}
	if rev == r.records.Target || r.records.Branches.Contains(rev) {
		return nil
	}
	if step == fetchDocument && rev.Version < r.records.Target.Version {
		step = checkHint
	}
	_, err := r.allocateReceive(rev, peer, step)
	return err
}

func (r *rosterEngine) allocateReceive(rev roster.Revision, peer *peerState, step receiveStep) (*rosterReceive, error) {
	for i, v := range r.receivers {
		if v != nil {
			continue
		}
		if r.serial == math.MaxUint64 {
			return nil, ErrOperation
		}
		r.serial++
		v := &rosterReceive{handle: r.serial, revision: rev, peer: peer, step: step, retry: r.node.now, expires: After(r.node.now, 30*Second)}
		r.receivers[i] = v
		return v, nil
	}
	return nil, ErrBusy
}

func (r *rosterEngine) importRevision(rev roster.Revision) error {
	// A duplicate local import has no worker to take over its staging pin.
	// Return busy so the control adapter can release that input immediately.
	for _, v := range r.receivers {
		if v != nil && v.revision == rev {
			return ErrBusy
		}
	}
	return r.newReceive(rev, nil, openDocument)
}

func (r *rosterEngine) controlImport(c Control, out *[]Action) {
	if c.Archive != nil {
		err := r.archiveError(c.Base, c.Archive)
		if err == nil {
			var v *rosterReceive
			v, err = r.allocateReceive(c.Base, nil, openDocument)
			if err == nil {
				v.base, v.archive, v.controlID, v.editDeadline = c.Base, c.Archive, c.ID, c.Deadline
				return
			}
		}
		*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Base, Err: err})
		return
	}
	if c.Base.Version != 0 {
		if err := r.reservationError(c.Base, c.Resolve); err != nil {
			*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Revision, Err: err})
			return
		}
	}
	if c.Base.Version != 0 && c.Deadline != 0 && r.node.now >= c.Deadline {
		*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Revision, Err: ErrTimeout})
		return
	}
	if c.Wait && r.accepted != nil && r.accepted.Revision == c.Revision && r.records.Target == c.Revision && !r.records.PolicyPending {
		*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Revision})
		return
	}
	if r.records.Branches.Contains(c.Revision) {
		*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Revision, Err: r.editConflict()})
		return
	}
	err := r.importRevision(c.Revision)
	if err == nil && (c.Wait || c.Base.Version != 0) {
		for _, v := range r.receivers {
			if v != nil && v.revision == c.Revision {
				v.base, v.resolve = c.Base, c.Resolve
				if c.Base.Version != 0 {
					v.editDeadline = c.Deadline
				}
				if c.Wait {
					v.controlID = c.ID
				} else {
					*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Revision})
				}
				return
			}
		}
		err = ErrBusy
	}
	*out = append(*out, Action{Kind: ReplyControl, ControlID: c.ID, Revision: c.Revision, Err: err})
}

func (r *rosterEngine) archiveError(base roster.Revision, archive *rostersync.ArchiveConflict) error {
	if base.Version == 0 || archive.Next == nil || r.records.Target != base || !r.records.Branches.Equal(archive.Previous) {
		return ErrBaseChanged
	}
	if r.transition != nil {
		return ErrBusy
	}
	return nil
}

func (r *rosterEngine) replyImport(v *rosterReceive, err error, out *[]Action) {
	if v.controlID != 0 {
		*out = append(*out, Action{Kind: ReplyControl, ControlID: v.controlID, Revision: v.revision, Err: err})
		v.controlID = 0
	}
}

func (r *rosterEngine) replyPolicyImport(handle uint64, err error, out *[]Action) {
	if handle == 0 {
		return
	}
	for _, v := range r.receivers {
		if v != nil && v.handle == handle {
			r.replyImport(v, err, out)
			return
		}
	}
}

func (r *rosterEngine) release(handle uint64, step receiveStep) {
	for _, v := range r.receivers {
		if v != nil && v.handle == handle {
			v.step, v.local, v.header = step, nil, nil
			clear(v.chunks[:])
		}
	}
}

func (r *rosterEngine) failed(v *rosterReceive, err error) {
	r.node.status.RosterErr = err
	if v.peer != nil {
		v.peer.rosterFailures = min(v.peer.rosterFailures+1, 5)
		v.peer.rosterAfter = After(r.node.now, Time(1<<v.peer.rosterFailures)*Second)
	}
	r.discardReceive(v, err)
}

func (r *rosterEngine) discardReceive(v *rosterReceive, err error) {
	v.importErr = err
	r.release(v.handle, discardDocument)
}

// Expire candidates before handling events. A worker result arriving after
// the deadline would otherwise make an expired candidate ready to apply.
func (r *rosterEngine) expireReceivers() {
	for _, v := range r.receivers {
		if v == nil || v.step == discardDocument || v.step == acceptDocument {
			continue
		}
		if r.transition != nil && r.transition.handle == v.handle {
			continue
		}
		if v.editDeadline != 0 && r.node.now >= v.editDeadline {
			r.discardReceive(v, ErrTimeout)
		} else if v.peer != nil && !r.peerCurrent(v.peer) || r.node.now >= v.expires {
			r.failed(v, ErrTimeout)
		}
	}
}

func (r *rosterEngine) drive(out *[]Action) {
	n := r.node
	r.work, r.streamBlocked, r.deadline = false, false, Never
	r.drivePolicy(out)
	if n.status.Phase != BootReady {
		return
	}
	r.expireReceivers()
	for _, v := range r.receivers {
		if v == nil {
			continue
		}
		owned := r.transition != nil && r.transition.handle == v.handle
		if !owned {
			r.driveReceive(v, out)
		}
		if n.status.Phase != BootReady {
			return
		}
	}
	if e := n.sessions; e != nil && e.self != 0 {
		accepted := n.advertisedRevision()
		for _, p := range e.peers {
			if p == nil || !p.direct {
				continue
			}
			if accepted.Version != 0 && r.announced[p.identity.NodeID] != accepted && r.link(p) != nil {
				if r.send(p, wire.Roster{Kind: wire.RosterAnnounce, Object: wire.RosterDocument, Version: accepted.Version, Hash: [32]byte(accepted.Hash)}, out) {
					r.announced[p.identity.NodeID] = accepted
				}
			}
			if r.wantRoster(p) {
				if n.now < p.rosterAfter {
					r.deadline = min(r.deadline, p.rosterAfter)
				} else {
					for _, hint := range [2]roster.Revision{p.rosterHint, r.lsaHint(p)} {
						if r.wantRevision(p, hint) {
							_ = r.newReceive(hint, p, fetchDocument)
						}
					}
				}
			}
		}
	}
	start := r.serveCursor
	for count := range len(r.serves) {
		i := (start + count) % len(r.serves)
		s := r.serves[i]
		if s == nil {
			continue
		}
		if !r.peerCurrent(s.peer) || n.now >= s.expires || s.object == wire.RosterDocument && !r.servesDocument(s.revision) {
			if !s.busy {
				r.serves[i] = nil
			}
			continue
		}
		r.deadline = min(r.deadline, s.expires)
		if s.part != nil {
			if !r.send(s.peer, *s.part, out) {
				continue
			}
			s.offset += uint32(len(s.part.Data))
			if s.offset >= s.end || s.offset >= s.part.Total {
				r.serves[i] = nil
				continue
			}
			s.part = nil
		}
		if !s.busy && r.link(s.peer) != nil {
			branch := s.object == wire.RosterDocument && s.revision != n.advertisedRevision()
			if branch && s.revision != r.serveBranch && n.now < r.branchAfter {
				r.deadline = min(r.deadline, r.branchAfter)
				continue
			}
			q := rostersync.Request{Kind: rostersync.ReadChunk, Revision: s.revision, Object: s.object, Offset: s.offset}
			if r.startJob(q, nil, s, out) {
				if branch && s.revision != r.serveBranch {
					// Opening a branch verifies its whole document. Limit cache
					// changes even if several peers request different branches.
					r.serveBranch, r.branchAfter = s.revision, After(n.now, 10*Second)
				}
				s.busy = true
				r.serveCursor = (i + 1) % len(r.serves)
			}
		}
	}
	// Newly admitted hints need an immediate first request. Other work waits
	// on completions or explicit retry/deadline timers rather than polling.
	for _, v := range r.receivers {
		if v != nil && v.step != discardDocument && v.step != acceptDocument && (r.transition == nil || r.transition.handle != v.handle) {
			r.deadline = min(r.deadline, v.expires)
			if v.editDeadline != 0 {
				r.deadline = min(r.deadline, v.editDeadline)
			}
			if !v.busy {
				r.deadline = min(r.deadline, v.retry)
			}
		}
	}
}

func (r *rosterEngine) startJob(q rostersync.Request, v *rosterReceive, s *rosterServe, out *[]Action) bool {
	for i, job := range r.jobs {
		if job.op.Seq != 0 {
			continue
		}
		op, err := r.node.ops.Start(RosterOperation)
		if err != nil {
			if err != ErrBusy {
				r.node.fail(err)
			}
			return false
		}
		r.jobs[i] = rosterJob{op, q, v, s}
		if v != nil {
			v.busy = true
		}
		*out = append(*out, Action{Kind: RosterWork, Op: op, Roster: q})
		return true
	}
	return false
}

func (r *rosterEngine) send(peer *peerState, message wire.Roster, out *[]Action) bool {
	l := r.link(peer)
	if l == nil {
		r.deadline = min(r.deadline, After(r.node.now, Second))
		return false
	}
	size := wire.RosterPrefixSize + len(message.Data)
	if !r.node.sessions.streamAllows(l, wire.TypeRoster, wire.FrameHeaderSize+size) {
		r.streamBlocked = true
		return false
	}
	if next := r.sendBudget.when(r.node.now); next > r.node.now {
		r.deadline = min(r.deadline, next)
		return false
	}
	ok := r.node.sessions.framePacket(l, l.current, l.current.endpoint, l.current.local, wire.TypeRoster, false, size, func(dst []byte) bool { _, err := wire.EncodeRoster(dst, message); return err == nil }, nil, out)
	if !ok {
		r.deadline = min(r.deadline, After(r.node.now, localRetry))
		return false
	}
	r.sendBudget.take(r.node.now)
	return true
}

func (r *rosterEngine) receive(peer *peerState, message wire.Roster) {
	r.work = true
	rev := roster.Revision{Version: message.Version, Hash: roster.Key(message.Hash)}
	switch message.Kind {
	case wire.RosterAnnounce:
		r.observe(peer, rev)
	case wire.RosterRequest:
		if r.node.acceptedRevision().Version == 0 || !r.node.sessions.allowService(peer) {
			return
		}
		if message.Object == wire.RosterDocument && !r.servesDocument(rev) {
			return
		}
		count := 0
		for _, s := range r.serves {
			if s != nil && s.peer == peer {
				count++
				if s.revision == rev && s.object == message.Object && s.offset <= message.Offset && uint64(message.Offset) < uint64(s.end) {
					return
				}
			}
		}
		if count >= 4 {
			r.node.status.Counters.Budget++
			return
		}
		end := uint64(message.Offset) + uint64(message.Count)*wire.RosterChunkBytes
		if end > math.MaxUint32 {
			return
		}
		for i, s := range r.serves {
			if s == nil {
				r.serves[i] = &rosterServe{peer: peer, revision: rev, object: message.Object, offset: message.Offset, end: uint32(end), expires: After(r.node.now, 30*Second)}
				return
			}
		}
		r.node.status.Counters.Budget++
	case wire.RosterPart:
		for _, v := range r.receivers {
			if v == nil || v.peer != peer {
				continue
			}
			object, expected := wire.RosterDocument, v.revision
			if v.step == fetchHeader {
				object, expected = wire.RosterHeader, v.missing
			} else if v.step != fetchDocument {
				continue
			}
			if message.Object != object || rev != expected {
				continue
			}
			r.part(v, message)
			return
		}
	}
}

func (r *rosterEngine) servesDocument(rev roster.Revision) bool {
	accepted := r.node.advertisedRevision()
	return accepted.Version != 0 && (rev == accepted || r.records.Branches.Contains(rev))
}

func (r *rosterEngine) part(v *rosterReceive, part wire.Roster) {
	ceiling := r.config.Limits.Body + roster.MaxHeaderBytes + roster.SignatureSize
	if v.step == fetchHeader {
		ceiling = roster.MaxHeaderBytes + roster.SignatureSize
	}
	if int64(part.Total) > int64(ceiling) || v.total != 0 && v.total != part.Total {
		r.failed(v, roster.ErrSize)
		return
	}
	if part.Offset < v.offset || uint64(part.Offset) >= uint64(v.offset)+wire.RosterWindow*wire.RosterChunkBytes {
		return
	}
	index := (part.Offset - v.offset) / wire.RosterChunkBytes
	mask := uint64(1) << index
	if v.received&mask != 0 {
		return
	}
	if !v.started {
		v.started = true
		// Reserve one second per 32 KiB, plus startup time, for RTT and retry
		// overhead. This absolute deadline is never renewed by fragments.
		v.expires = After(r.node.now, 30*Second+Time((uint64(part.Total)*uint64(Second)+32767)/32768))
	}
	v.total, v.received = part.Total, v.received|mask
	v.chunks[index] = bytes.Clone(part.Data)
}
