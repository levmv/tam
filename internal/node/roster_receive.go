package node

import (
	"errors"
	"io/fs"

	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/wire"
)

func (r *rosterEngine) anchor() roster.Revision {
	if r.records.Target.Version != 0 {
		return r.records.Target
	}
	return r.config.Anchor
}

func (v *rosterReceive) windowMask() uint64 {
	if v.total == 0 {
		return ^uint64(0)
	}
	count := min(wire.RosterWindow, (int(v.total-v.offset)+wire.RosterChunkBytes-1)/wire.RosterChunkBytes)
	return (uint64(1) << count) - 1
}

func (r *rosterEngine) driveReceive(v *rosterReceive, out *[]Action) {
	if v.busy {
		return
	}
	r.discardStaleEdit(v)
	n := r.node
	q := rostersync.Request{Handle: v.handle, Revision: v.revision}
	switch v.step {
	case discardDocument:
		q.Kind = rostersync.Discard
	case acceptDocument:
		q.Kind = rostersync.Accept
	case openDocument:
		q.Kind = rostersync.Open
		if v.archive != nil {
			q.Pin = v.archive.Next
		}
	case finishDocument:
		q.Kind = rostersync.Finish
	case checkHint:
		q.Kind, q.Anchor, q.Branches = rostersync.CheckHint, r.anchor(), r.records.Branches
		q.TrackBranches = true
	case checkHistory:
		q.Kind, q.Anchor = rostersync.Check, r.anchor()
		q.Branches, q.TrackBranches = r.records.Branches, r.records.Target.Version != 0
	case storeHeader:
		q.Kind, q.Revision, q.Data = rostersync.PutHeader, v.missing, v.header
	case localReady:
		v.retry, v.expires = Never, Never
		if r.transition != nil {
			return
		}
		if r.bootstrapSuperseded(v.revision) {
			r.discardReceive(v, ErrBaseChanged)
			r.deadline = n.now
			return
		}
		if v.checkedAnchor != r.anchor() || v.checkedBranches != r.records.Branches {
			v.step, v.retry, v.expires = checkHistory, n.now, After(n.now, 30*Second)
			r.deadline = n.now
			return
		}
		if r.records.Branches.Contains(v.revision) {
			r.discardReceive(v, r.editConflict())
			r.deadline = n.now
			return
		}
		if v.revision == r.records.Target && v.archive == nil {
			r.release(v.handle, discardDocument)
			r.deadline = n.now
			return
		}
		if v.branch != nil {
			r.transition = &policyTransition{branches: v.branch, handle: v.handle, step: saveGoal, fast: true, timeout: Never, retry: n.now}
		} else {
			r.startPolicy(v.local, v.handle)
		}
		r.deadline = n.now
		return
	case fetchDocument, fetchHeader:
		if v.step == fetchHeader && v.total != 0 && v.received == v.windowMask() {
			v.header = make([]byte, v.total)
			for i, data := range v.chunks {
				if data != nil {
					copy(v.header[i*wire.RosterChunkBytes:], data)
				}
			}
			clear(v.chunks[:])
			v.step, v.retry = storeHeader, n.now
			r.deadline = n.now
			return
		}
		if v.step == fetchDocument {
			for i, data := range v.chunks {
				if data == nil {
					continue
				}
				q.Kind, q.Data, q.Total, q.Offset = rostersync.WriteChunk, data, v.total, v.offset+uint32(i*wire.RosterChunkBytes)
				if r.startJob(q, v, nil, out) {
					v.chunks[i] = nil
				} else {
					v.retry = Never // Wait for a worker slot to free up.
				}
				return
			}
		}
		if n.now < v.retry {
			return
		}
		object, rev := wire.RosterDocument, v.revision
		if v.step == fetchHeader {
			object, rev = wire.RosterHeader, v.missing
		}
		if r.requestParts(v, object, rev, out) {
			delay := Second
			if link := r.link(v.peer); link != nil && link.current.rtt > 0 {
				delay = min(5*Second, max(Second/5, 2*link.current.rtt))
			}
			v.retry = After(n.now, delay)
		} else {
			v.retry = min(After(n.now, Second), r.deadline)
		}
		return
	}
	if !r.startJob(q, v, nil, out) {
		v.retry = Never
	}
}

func (r *rosterEngine) discardStaleEdit(v *rosterReceive) bool {
	if v.base.Version == 0 || v.step == discardDocument || v.step == acceptDocument {
		return false
	}
	var err error
	if v.archive != nil {
		err = r.archiveError(v.base, v.archive)
	} else {
		err = r.reservationError(v.base, v.resolve)
	}
	if err == nil {
		return false
	}
	// Another revision won while this edit was waiting for the worker or
	// for a policy transition. Keep the active policy and drop the edit.
	r.discardReceive(v, err)
	return true
}

func (r *rosterEngine) requestParts(v *rosterReceive, object uint8, rev roster.Revision, out *[]Action) bool {
	missing := v.windowMask() &^ v.received
	sent, requests := false, 0
	for i := 0; i < wire.RosterWindow && requests < 4; {
		if missing&(uint64(1)<<i) == 0 {
			i++
			continue
		}
		start := i
		for i < wire.RosterWindow && missing&(uint64(1)<<i) != 0 {
			i++
		}
		message := wire.Roster{Kind: wire.RosterRequest, Object: object, Count: uint8(i - start), Version: rev.Version, Hash: [32]byte(rev.Hash), Offset: v.offset + uint32(start*wire.RosterChunkBytes)}
		if !r.send(v.peer, message, out) {
			break
		}
		sent, requests = true, requests+1
	}
	return sent
}

func (r *rosterEngine) completed(ev Event, out *[]Action) {
	result := ev.Roster
	if result == nil {
		result = &rostersync.Result{}
	}
	for i, job := range r.jobs {
		if job.op != ev.Op {
			continue
		}
		r.jobs[i] = rosterJob{}
		if job.request.Kind == rostersync.LookupRevision {
			if e := r.node.sessions; e != nil && e.lsa != nil {
				e.lsa.revisionFound(ev.Op, job.request.Revision.Hash, result.Version, ev.Err)
			}
			return
		}
		if ev.Err == nil && (job.request.Kind == rostersync.Finish || job.request.Kind == rostersync.PutHeader) {
			if e := r.node.sessions; e != nil && e.lsa != nil {
				e.lsa.noteRevision(job.request.Revision)
			}
		}
		if s := job.serve; s != nil {
			s.busy = false
			if ev.Err != nil {
				if s.revision == r.serveBranch {
					r.serveBranch = roster.Revision{}
				}
				if !errors.Is(ev.Err, fs.ErrNotExist) {
					r.node.status.RosterErr = ev.Err
				}
				r.removeServe(s)
				return
			}
			if len(result.Data) == 0 {
				r.removeServe(s)
				return
			}
			s.part = &wire.Roster{Kind: wire.RosterPart, Object: s.object, Version: s.revision.Version, Hash: [32]byte(s.revision.Hash), Total: result.Total, Offset: job.request.Offset, Data: result.Data}
			return
		}
		v := job.receive
		v.busy = false
		if job.request.Kind == rostersync.Discard || job.request.Kind == rostersync.Accept {
			if ev.Err != nil {
				r.node.status.RosterErr = ev.Err
			}
			for i, entry := range r.receivers {
				if entry == v {
					r.receivers[i] = nil
					break
				}
			}
			// The caller can retry as soon as it receives the failure.
			r.replyImport(v, errors.Join(v.importErr, ev.Err), out)
			return
		}
		if v.step == discardDocument || v.step == acceptDocument || r.discardStaleEdit(v) {
			return
		}
		if ev.Err != nil {
			if v.peer != nil && job.request.Kind == rostersync.Check && errors.Is(ev.Err, roster.ErrBranchLimit) {
				v.peer.rosterOverLimit, v.peer.rosterLimit = v.revision, job.request.Branches
			}
			r.failed(v, ev.Err)
			return
		}
		switch job.request.Kind {
		case rostersync.Open, rostersync.Finish, rostersync.PutHeader:
			v.retry = r.node.now
			v.step = checkHistory
			v.header = nil
			if v.archive != nil {
				v.branch, v.checkedBranches, v.checkedAnchor = v.archive.Next, r.records.Branches, r.anchor()
				v.step, v.expires = localReady, Never
			}
		case rostersync.WriteChunk:
			index := (job.request.Offset - v.offset) / wire.RosterChunkBytes
			v.written |= uint64(1) << index
			if v.written == v.windowMask() {
				v.retry = r.node.now
				v.offset += uint32(min(wire.RosterWindow*wire.RosterChunkBytes, int(v.total-v.offset)))
				if v.offset == v.total {
					v.step = finishDocument
				} else {
					v.received, v.written = 0, 0
				}
			}
		case rostersync.Check:
			v.retry = r.node.now
			if result.Older {
				if v.peer != nil {
					v.peer.rosterChecked = v.revision
					v.peer.rosterFailures = 0
				}
				r.discardReceive(v, roster.ErrHistory)
			} else if result.Local != nil || result.Branches != nil {
				v.local, v.checkedAnchor, v.step = result.Local, job.request.Anchor, localReady
				v.branch, v.checkedBranches = result.Branches, job.request.Branches
				v.expires = Never
				r.node.status.RosterErr = nil
				if v.peer != nil {
					v.peer.rosterFailures = 0
				}
			} else if result.Missing.Version != 0 {
				if v.peer == nil {
					r.failed(v, roster.ErrHistory)
					return
				}
				v.missing, v.step = result.Missing, fetchHeader
				v.total, v.offset, v.received, v.written, v.started = 0, 0, 0, 0, false
				clear(v.chunks[:])
				v.expires = After(r.node.now, 30*Second)
			} else if !result.More {
				r.failed(v, roster.ErrHistory)
			}
		case rostersync.CheckHint:
			v.retry = r.node.now
			if result.Older {
				v.peer.rosterChecked = v.revision
				r.release(v.handle, discardDocument)
			} else if !result.More {
				v.step = fetchDocument
			}
		}
		return
	}
	r.node.status.Counters.IgnoredCompletion++
}

func (r *rosterEngine) removeServe(s *rosterServe) {
	for i, entry := range r.serves {
		if entry == s {
			r.serves[i] = nil
			return
		}
	}
}
