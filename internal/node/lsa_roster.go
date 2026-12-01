package node

import (
	"tam/internal/roster"
	"tam/internal/rostersync"
)

func (x *lsaExchange) knownRevision(hash roster.Key) uint64 {
	r := x.engine.node.roster
	if accepted := x.engine.node.acceptedRevision(); accepted.Hash == hash {
		return accepted.Version
	}
	if r.records.Target.Hash == hash {
		return r.records.Target.Version
	}
	if branches := r.records.Branches; branches != nil {
		if branches.Overflow.Hash == hash {
			return branches.Overflow.Version
		}
		for _, v := range branches.Tips {
			if v.Hash == hash {
				return v.Version
			}
		}
	}
	for _, v := range x.revisions {
		if v.Hash == hash {
			return v.Version
		}
	}
	return 0
}

func (x *lsaExchange) acceptOrLookup(c lsaCandidate) {
	n := x.engine.node
	r := c.record
	if known := x.knownRevision(r.RosterHash); known != 0 {
		x.accept(c, known)
		return
	}
	slot := x.slot(r.Origin)
	if old := slot.pending; old != nil {
		if !old.record.olderThan(r) {
			return
		}
	} else {
		x.lookingUp++
	}
	slot.pending = &c
	x.engine.scheduleMaintenance(n.now)
}

func (r lsaRecord) olderThan(other lsaRecord) bool {
	return r.BootEpoch < other.BootEpoch || r.BootEpoch == other.BootEpoch && r.Sequence < other.Sequence
}

func (x *lsaExchange) clearCandidate(id uint8) {
	if s := x.slots[id]; s != nil && s.pending != nil {
		s.pending = nil
		x.lookingUp--
	}
}

func (x *lsaExchange) accept(c lsaCandidate, version uint64) {
	e := x.engine
	n := e.node
	r := c.record
	if version != 0 && version != r.RosterVersion || !x.membersValid(r, e.policy.Revision) {
		n.status.Counters.InvalidPacket++
		return
	}
	if s := x.slots[r.Origin]; s != nil && s.pending != nil && !r.olderThan(s.pending.record) {
		x.clearCandidate(r.Origin)
	}
	r.expires = After(n.now, lsaLifetime)
	x.store(r, c.peer)
	if version == 0 {
		// Keep this hint separate from advertisements of the neighbor's own
		// roster. Its next probe may refer to a different revision.
		c.peer.lsaRosterHint = r.revision()
		c.peer.lsaHintUntil = r.expires
		n.roster.work = true
		n.roster.deadline = min(n.roster.deadline, After(n.now, 1))
	}
	e.scheduleMaintenance(n.now)
}

func (x *lsaExchange) driveLookup(out *[]Action) {
	n := x.engine.node
	if x.lookingUp == 0 || x.lookup != (OpID{}) {
		return
	}
	for offset := range 254 {
		id := uint8((int(x.lookupCursor)+offset)%254 + 1)
		s := x.slots[id]
		if s == nil {
			continue
		}
		c := s.pending
		if c == nil {
			continue
		}
		if c.record.expires <= n.now || !x.fromPeer(c.peer, id) || !s.newer(c.record.LSA) {
			x.clearCandidate(id)
			continue
		}
		if known := x.knownRevision(c.record.RosterHash); known != 0 {
			x.clearCandidate(id)
			x.accept(*c, known)
			continue
		}
		if x.lookupAfter > n.now {
			x.deadline = min(x.deadline, x.lookupAfter)
			return
		}
		q := rostersync.Request{Kind: rostersync.LookupRevision, Revision: c.record.revision()}
		if n.roster.startJob(q, nil, nil, out) {
			x.lookup = (*out)[len(*out)-1].Op
			x.lookupCursor = id % 254
			// Bound disk lookups independently of the cryptographic receive
			// budget. One lookup covers all waiting authors with this hash.
			x.lookupAfter = After(n.now, 50*Second/1000)
		} else {
			x.deadline = min(x.deadline, After(n.now, localRetry))
		}
		return
	}
}

func (x *lsaExchange) revisionFound(op OpID, hash roster.Key, version uint64, err error) {
	if x.lookup != op {
		return
	}
	x.lookup = OpID{}
	n := x.engine.node
	if err != nil {
		n.status.RosterErr = err
		x.lookupAfter = After(n.now, Second)
		return
	}
	if known := x.knownRevision(hash); known != 0 {
		version = known
	}
	x.noteRevision(roster.Revision{Version: version, Hash: hash})
	for id, slot := range x.slots {
		if slot == nil {
			continue
		}
		c := slot.pending
		if c == nil || c.record.RosterHash != hash {
			continue
		}
		if n.advertisedRevision().Version == 0 || !n.dataReady() {
			continue
		}
		x.clearCandidate(uint8(id))
		if c.record.expires > n.now && x.fromPeer(c.peer, uint8(id)) && slot.newer(c.record.LSA) {
			x.accept(*c, version)
		}
	}
}

func (x *lsaExchange) noteRevision(rev roster.Revision) {
	if rev.Version == 0 {
		return
	}
	if x.knownRevision(rev.Hash) == 0 {
		x.revisions[x.revisionCursor] = rev
		x.revisionCursor = (x.revisionCursor + 1) % len(x.revisions)
	}
	for active := x.live; active != (lsaSet{}); {
		id := active.first()
		active.remove(id)
		l := x.slots[id].record
		if l.RosterHash == rev.Hash && l.RosterVersion != rev.Version {
			x.removeBody(id)
		}
	}
}
