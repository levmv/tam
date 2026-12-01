package roster

import (
	"encoding/binary"
	"slices"

	"tam/internal/session/envelope"
)

// sourceRecord and viewRecord are the wire representations of Source and NodeView.
// They deduplicate port sets and Rights into per-section tables: references are
// one-based, with zero meaning empty or absent. Every table entry must be used.
// The incoming filter quota still counts intervals per grant, even when several
// grants share one table entry.
//
// A view combines all fields for a remote node into one peerRecord record, rather
// than repeating its identity in separate grant, admission and directory lists.
// Source selectors keep their DH key pins; view references use the peer catalog
// in the same section. nodeSet packs LSA author lists into 256-bit sets.

type rightRef struct {
	TCP   uint16 `json:"tcp"`
	UDP   uint16 `json:"udp"`
	Flags uint8  `json:"flags"` // Echo=1, Exit=2, Lan=4.
}
type ruleRecord struct {
	Source      Selector
	Destination Selector
	Rights      uint16
}
type sourceRecord struct {
	PayloadVersion uint16
	Nodes          []SourceNode
	Groups         []Group
	PortSets       [][]Interval
	Rights         []rightRef
	Rules          []ruleRecord
	DNSAliases     []DNSAlias
	MobileEntries  []MobileEntry
	MobileClients  []MobileClient
}

// nodeSet uses NodeID as a bit index: byte id/8, bit id%8 from the least
// significant bit. Bits 0 and 255 are reserved.
type nodeSet [32]byte

func makeNodeSet(ids []uint8) nodeSet {
	var s nodeSet
	for _, id := range ids {
		s[id/8] |= 1 << (id % 8)
	}
	return s
}
func (s nodeSet) valid() bool { return s[0]&1 == 0 && s[31]&128 == 0 }
func (s nodeSet) ids() []uint8 {
	var ids []uint8
	for id := 1; id < 255; id++ {
		if s[id/8]&(1<<(id%8)) != 0 {
			ids = append(ids, uint8(id))
		}
	}
	return ids
}

// peerRecord combines NodeView fields for one remote peer. Self's own name and
// endpoints are stored only in viewRecord.Self. Profiles is a bitmask with TCP=1,
// UDP=2 and WSS=4. LSAShare is present when Self is a relay and the peer is
// admitted; an empty author set is distinct from having no LSAGrant at all.
type peerRecord struct {
	Identity    Identity
	Relay       bool
	ExitIPv6    bool
	Name        string
	Dial        []DialEndpoint
	Inbound     uint16
	Outbound    uint16
	Admitted    bool
	Profiles    uint8
	Background  bool
	LSAShare    *nodeSet
	UDPEnvelope [2]envelope.KeySet
}
type viewRecord struct {
	PayloadVersion uint16
	Self           LocalNode
	PortSets       [][]Interval
	Rights         []rightRef
	Peers          []peerRecord
	LSAAuthors     nodeSet
	Modules        []Module
}

// portSpan identifies an immutable interval slice by backing storage and length.
type portSpan struct {
	first  *Interval
	length int
}

// dictionary assigns table indexes in deterministic rule/grant traversal order.
// spans reuses indexes for shared slices; portIndex deduplicates equal contents
// stored in different slices, using a four-byte binary key per interval.
type dictionary struct {
	spans      map[portSpan]uint16
	ports      [][]Interval
	rights     []rightRef
	portIndex  map[string]uint16
	rightIndex map[rightRef]uint16
}

func (d *dictionary) portID(ranges []Interval) uint16 {
	if len(ranges) == 0 {
		return 0
	}
	// Compiled grants commonly share immutable interval slices. Avoid
	// rebuilding a content key for every use of that same slice.
	span := portSpan{&ranges[0], len(ranges)}
	if id, ok := d.spans[span]; ok {
		return id
	}
	if d.spans == nil {
		d.spans = make(map[portSpan]uint16)
	}
	if d.portIndex == nil {
		d.portIndex = make(map[string]uint16)
	}
	b := make([]byte, len(ranges)*4)
	for i, r := range ranges {
		binary.LittleEndian.PutUint16(b[i*4:], r[0])
		binary.LittleEndian.PutUint16(b[i*4+2:], r[1])
	}
	if id, ok := d.portIndex[string(b)]; ok {
		d.spans[span] = id
		return id
	}
	d.ports = append(d.ports, ranges)
	id := uint16(len(d.ports))
	d.portIndex[string(b)] = id
	d.spans[span] = id
	return id
}
func (d *dictionary) rightID(r Rights) uint16 {
	flags := uint8(0)
	if r.Echo {
		flags |= 1
	}
	if r.Exit {
		flags |= 2
	}
	if r.Lan {
		flags |= 4
	}
	ref := rightRef{d.portID(r.TCP), d.portID(r.UDP), flags}
	if d.rightIndex == nil {
		d.rightIndex = make(map[rightRef]uint16)
	}
	if id, ok := d.rightIndex[ref]; ok {
		return id
	}
	d.rights = append(d.rights, ref)
	id := uint16(len(d.rights))
	d.rightIndex[ref] = id
	return id
}
func sourcePayload(s Source) sourceRecord {
	out := sourceRecord{PayloadVersion: s.PayloadVersion, Nodes: s.Nodes, Groups: s.Groups, MobileEntries: s.MobileEntries, MobileClients: s.MobileClients, DNSAliases: s.DNSAliases}
	var d dictionary
	for _, r := range s.Rules {
		out.Rules = append(out.Rules, ruleRecord{r.Source, r.Destination, d.rightID(r.Rights)})
	}
	out.PortSets, out.Rights = d.ports, d.rights
	return out
}
func viewPayload(v NodeView) viewRecord {
	out := viewRecord{PayloadVersion: v.PayloadVersion, Self: v.Self, LSAAuthors: makeNodeSet(v.LSAAuthors), Modules: v.Modules}
	var byID [256]int
	for _, p := range v.Peers {
		byID[p.Identity.NodeID] = len(out.Peers)
		out.Peers = append(out.Peers, peerRecord{Identity: p.Identity, Relay: p.Relay, ExitIPv6: p.ExitIPv6})
	}
	var d dictionary
	for _, g := range v.Inbound {
		out.Peers[byID[g.Node.NodeID]].Inbound = d.rightID(g.Rights)
	}
	for _, g := range v.Outbound {
		out.Peers[byID[g.Node.NodeID]].Outbound = d.rightID(g.Rights)
	}
	for _, a := range v.Admissions {
		p := &out.Peers[byID[a.Node.NodeID]]
		p.Admitted = true
		p.Profiles = profileMask(a.Profiles)
		p.UDPEnvelope = a.UDPEnvelope
	}
	for _, n := range v.Names {
		if n.NodeID != v.Self.Identity.NodeID {
			out.Peers[byID[n.NodeID]].Name = n.Name
		}
	}
	for _, dial := range v.Dial {
		out.Peers[byID[dial.Node.NodeID]].Dial = dial.Endpoints
	}
	for _, b := range v.Background {
		out.Peers[byID[b.NodeID]].Background = true
	}
	for _, g := range v.LSAGrants {
		s := makeNodeSet(g.Authors)
		out.Peers[byID[g.Recipient.NodeID]].LSAShare = &s
	}
	out.PortSets, out.Rights = d.ports, d.rights
	return out
}
func profileMask(profiles []Profile) uint8 {
	var mask uint8
	for _, p := range profiles {
		switch p {
		case TCP:
			mask |= 1
		case UDP:
			mask |= 2
		case WSS:
			mask |= 4
		}
	}
	return mask
}
func maskProfiles(mask uint8) []Profile {
	var result []Profile
	for i, p := range []Profile{TCP, UDP, WSS} {
		if mask&(1<<i) != 0 {
			result = append(result, p)
		}
	}
	return result
}

// payloadReader resolves table references and tracks which Rights were used.
// readDictionary checks sizes before expansion; finish rejects unused entries
// so data outside the expanded policy cannot survive an edit and re-signing.
type payloadReader struct {
	ports  [][]Interval
	rights []rightRef
	used   []bool
}

func readDictionary(ports [][]Interval, rights []rightRef, maxRights, maxIntervals int) (payloadReader, error) {
	d := payloadReader{ports: ports, rights: rights}
	if len(rights) > maxRights || len(ports) > 2*maxRights {
		return d, ErrSize
	}
	for _, p := range ports {
		if len(p) == 0 {
			return d, ErrValue
		}
		if err := ValidateRights(Rights{TCP: p}, maxIntervals); err != nil {
			return d, err
		}
	}
	for _, r := range rights {
		if int(r.TCP) > len(ports) || int(r.UDP) > len(ports) || r.Flags&^7 != 0 || r.TCP == 0 && r.UDP == 0 && r.Flags == 0 {
			return d, ErrValue
		}
	}
	d.used = make([]bool, len(rights))
	return d, nil
}
func (d *payloadReader) get(id uint16) (Rights, error) {
	if id == 0 || int(id) > len(d.rights) {
		return Rights{}, ErrValue
	}
	d.used[id-1] = true
	return expandRights(d.ports, d.rights[id-1]), nil
}

func expandRights(ports [][]Interval, r rightRef) Rights {
	v := Rights{Echo: r.Flags&1 != 0, Exit: r.Flags&2 != 0, Lan: r.Flags&4 != 0}
	if r.TCP != 0 {
		v.TCP = ports[r.TCP-1]
	}
	if r.UDP != 0 {
		v.UDP = ports[r.UDP-1]
	}
	return v
}
func (d *payloadReader) finish() error {
	ports := make([]bool, len(d.ports))
	for i, r := range d.rights {
		if !d.used[i] {
			return ErrValue
		}
		if r.TCP != 0 {
			ports[r.TCP-1] = true
		}
		if r.UDP != 0 {
			ports[r.UDP-1] = true
		}
	}
	for _, used := range ports {
		if !used {
			return ErrValue
		}
	}
	return nil
}
func (s sourceRecord) expand() (Source, error) {
	out := Source{PayloadVersion: s.PayloadVersion, Nodes: s.Nodes, Groups: s.Groups, MobileEntries: s.MobileEntries, MobileClients: s.MobileClients, DNSAliases: s.DNSAliases}
	d, err := readDictionary(s.PortSets, s.Rights, MaxRules, MaxRuleIntervals)
	if err != nil {
		return out, err
	}
	for _, r := range s.Rules {
		rights, err := d.get(r.Rights)
		if err != nil {
			return out, err
		}
		// Source is editable. Two rules must not alias merely because their wire
		// representation referred to the same immutable dictionary entry.
		rights.TCP = slices.Clone(rights.TCP)
		rights.UDP = slices.Clone(rights.UDP)
		out.Rules = append(out.Rules, Rule{r.Source, r.Destination, rights})
	}
	return out, d.finish()
}
func (v viewRecord) expand() (NodeView, error) {
	out := NodeView{PayloadVersion: v.PayloadVersion, Self: v.Self, Modules: v.Modules}
	if v.PayloadVersion != PayloadVersion {
		return out, ErrVersion
	}
	if !v.LSAAuthors.valid() {
		return out, ErrValue
	}
	out.LSAAuthors = v.LSAAuthors.ids()
	d, err := readDictionary(v.PortSets, v.Rights, 2*(MaxMembers-1), MaxInboundIntervals)
	if err != nil {
		return out, err
	}
	out.Names = []Name{{v.Self.Identity.NodeID, v.Self.Name}}
	for _, p := range v.Peers {
		if p.Profiles&^7 != 0 || !p.Admitted && (p.Profiles != 0 || p.UDPEnvelope != ([2]envelope.KeySet{})) {
			return out, ErrValue
		}
		ref := p.Identity.Ref()
		out.Peers = append(out.Peers, Peer{Identity: p.Identity, Relay: p.Relay, ExitIPv6: p.ExitIPv6})
		if p.Inbound != 0 {
			r, err := d.get(p.Inbound)
			if err != nil {
				return out, err
			}
			out.Inbound = append(out.Inbound, Grant{ref, r})
		}
		if p.Outbound != 0 {
			r, err := d.get(p.Outbound)
			if err != nil {
				return out, err
			}
			out.Outbound = append(out.Outbound, Grant{ref, r})
		}
		if p.Admitted {
			out.Admissions = append(out.Admissions, Admission{
				Node: ref, Profiles: maskProfiles(p.Profiles), UDPEnvelope: p.UDPEnvelope,
			})
		}
		if p.Background {
			out.Background = append(out.Background, ref)
		}
		if p.Name != "" {
			out.Names = append(out.Names, Name{p.Identity.NodeID, p.Name})
		}
		if len(p.Dial) > 0 {
			out.Dial = append(out.Dial, Dial{ref, p.Dial})
		}
		if p.LSAShare != nil {
			if !p.LSAShare.valid() {
				return out, ErrValue
			}
			out.LSAGrants = append(out.LSAGrants, LSAGrant{ref, p.LSAShare.ids()})
		}
	}
	slices.SortFunc(out.Names, func(a, b Name) int { return int(a.NodeID) - int(b.NodeID) })
	return out, d.finish()
}
