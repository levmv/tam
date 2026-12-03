package roster

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"tam/internal/session/envelope"
)

// All integers in the roster payloads are little-endian. A label has a u8
// length and up to 63 ASCII bytes. Only optional labels may be empty.
// Identity is NodeID:u8 || DHPublic[32] || SignPublic[32].
// NodeRef omits SignPublic. An address is Family:u8 (4 or 6) || IP[4 or 16] ||
// Port:u16. Profiles use TCP=1, UDP=2, WSS=4; functions use Relay=1, Exit=2, Lan=4.
// Reserved bits, trailing bytes and noncanonical logical values are rejected.
//
// Service: "tms\x00" || NetID[16] || NetPublic[32] || AdminPublic[32] || IPv4[4] ||
// IPv6[16] || MemberCount:u16 || Members{NodeID:u8, DHHash[32], SignHash[32]}.
// Prefix lengths are fixed at /24 and /48; host bits must be zero.
//
// Source: "tmas" || PayloadVersion:u16 || NodeCount:u16 || Nodes ||
// GroupCount:u16 || Groups || Dictionary || RuleCount:u16 || Rules ||
// MobileSettings || DNSAliases.
// Node is LocalNode || RelayMode:u8 (None=0, All=1, List=2) || [RelayRefs].
// Only List carries a u16 count followed by node references.
// LocalNode is Identity || Name:label || Functions:u8 || [ExitMaxMbps:u32] ||
// EndpointCount:u8 || Endpoints. Endpoint is Name:label || Profile:u8 ||
// Listen:address || AddressCount:u8 || Addresses || [Envelope].
// Profile bit 7 indicates Envelope. A WSS endpoint instead has Socket:text
// and URL:text after Profile. Each text field has a u16 byte length.
// Group is Name:label || MemberCount:u16 || NodeRefs. A rule is two Selectors ||
// RightsID:u16. Selector starts with u8 tag: 0=group followed by label,
// 1=members with no suffix, 2=node followed by NodeRef.
//
// Dictionary: PortSetCount:u16 || {IntervalCount:u16, {Lo:u16, Hi:u16}} ||
// RightsCount:u16 || {TCPSetID:u16, UDPSetID:u16, Flags:u8 (Echo=1, Exit=2, Lan=4)}.
// IDs are one-based; zero means no ports or no grant. All entries must be used.
// Writers intern equal contents; readers also accept separately stored equal
// sets, whose storage counts separately against resource budgets.
//
// NodeView: "tmnv" || PayloadVersion:u16 || LocalNode || Dictionary ||
// PeerCount:u16 || Peers || LSAAuthors[32] || ModuleCount:u8 || Modules.
// Peer is Identity || Flags:u8 (Relay=1, Admitted=2, Background=4, HasLSAShare=8,
// HasUDPEnvelope=16) ||
// Name:label || DialCount:u8 || DialEndpoints || InboundID:u16 || OutboundID:u16 ||
// Profiles:u8 || [LSAShare[32] if flagged] || [UDPEnvelope if flagged].
// DialEndpoint carries Name, Profile and Addresses, and Envelope for TCP.
// A WSS dial endpoint carries URL:text instead of Addresses.
// UDPEnvelope starts with a mask (IPv4=1, IPv6=2), followed by an Envelope
// for each set bit.
// Envelope is Current[32] || HasPrevious:u8 || [Previous[32], PreviousUntil:u64].
// A module is Type:u8 || PayloadVersion:u16. Author sets use NodeID as bit index,
// least-significant bit first; bits 0 and 255 are reserved.
//
// The domain markers distinguish payload kinds. The container, node view
// and administrative source can change versions independently.

const (
	sourcePayloadMagic = "tmas"
	viewPayloadMagic   = "tmnv"
)

// codecWriter counts first, then writes into one exactly sized allocation.
// Both passes use the same layout and check the byte budget before advancing.
type codecWriter struct {
	buf   []byte
	n     int
	limit int
	err   error
}

func (w *codecWriter) take(n int) []byte {
	if w.err != nil {
		return nil
	}
	if n < 0 || n > w.limit-w.n {
		w.err = ErrSize
		return nil
	}
	start := w.n
	w.n += n
	if w.buf == nil {
		return nil
	}
	return w.buf[start:w.n]
}
func (w *codecWriter) raw(b []byte) { copy(w.take(len(b)), b) }
func (w *codecWriter) u8(n uint8) {
	if b := w.take(1); b != nil {
		b[0] = n
	}
}
func (w *codecWriter) u16(n uint16) {
	if b := w.take(2); b != nil {
		binary.LittleEndian.PutUint16(b, n)
	}
}
func (w *codecWriter) u32(n uint32) {
	if b := w.take(4); b != nil {
		binary.LittleEndian.PutUint32(b, n)
	}
}
func (w *codecWriter) u64(n uint64) {
	if b := w.take(8); b != nil {
		binary.LittleEndian.PutUint64(b, n)
	}
}
func (w *codecWriter) count(n, max int, small bool) {
	if n > max {
		w.err = ErrSize
		return
	}
	if small {
		w.u8(uint8(n))
	} else {
		w.u16(uint16(n))
	}
}
func (w *codecWriter) label(s string) {
	w.count(len(s), 63, true)
	copy(w.take(len(s)), s)
}
func (w *codecWriter) text(s string, limit int) {
	w.count(len(s), limit, false)
	copy(w.take(len(s)), s)
}
func (w *codecWriter) identity(i Identity) {
	w.u8(i.NodeID)
	w.raw(i.DHPublic[:])
	w.raw(i.SignPublic[:])
}
func (w *codecWriter) refs(refs []NodeRef) {
	w.count(len(refs), MaxMembers, false)
	for _, r := range refs {
		w.ref(r)
	}
}
func (w *codecWriter) ref(r NodeRef) { w.u8(r.NodeID); w.raw(r.DHPublic[:]) }
func (w *codecWriter) address(a netip.AddrPort) {
	if !a.IsValid() || a.Addr().Zone() != "" || a.Addr().Is4In6() {
		w.err = ErrValue
		return
	}
	if a.Addr().Is4() {
		w.u8(4)
		ip := a.Addr().As4()
		w.raw(ip[:])
	} else {
		w.u8(6)
		ip := a.Addr().As16()
		w.raw(ip[:])
	}
	w.u16(a.Port())
}
func (w *codecWriter) addresses(addresses []netip.AddrPort) {
	w.count(len(addresses), 16, true)
	for _, a := range addresses {
		w.address(a)
	}
}

const endpointEnvelopeFlag = 1 << 7

func (w *codecWriter) endpoint(name string, profile Profile, protected bool) {
	w.label(name)
	mask := profileMask([]Profile{profile})
	if protected {
		mask |= endpointEnvelopeFlag
	}
	w.u8(mask)
}
func (w *codecWriter) envelope(k envelope.KeySet) {
	w.raw(k.Current[:])
	if k.Previous == (envelope.Secret{}) {
		w.u8(0)
		return
	}
	w.u8(1)
	w.raw(k.Previous[:])
	w.u64(uint64(k.PreviousUntil))
}

// The optional exit rate uses bit 3 and IPv6 VPN exit uses bit 4 of the flags
// byte. Nodes without them retain the same payload layout.
const (
	localExitRateFlag = 1 << 3
	localExitIPv6Flag = 1 << 4
	peerExitIPv6Flag  = 1 << 5
)

func (w *codecWriter) local(n LocalNode) {
	w.identity(n.Identity)
	w.label(n.Name)
	var flags uint8
	if n.Functions.Relay {
		flags |= 1
	}
	if n.Functions.Exit {
		flags |= 2
	}
	if n.Functions.Lan {
		flags |= 4
	}
	if n.ExitMaxMbps != 0 {
		flags |= localExitRateFlag
	}
	if n.Functions.ExitIPv6 {
		flags |= localExitIPv6Flag
	}
	w.u8(flags)
	if flags&localExitRateFlag != 0 {
		w.u32(n.ExitMaxMbps)
	}
	w.count(len(n.Endpoints), maxEndpoints, true)
	for _, e := range n.Endpoints {
		protected := e.Envelope != (envelope.KeySet{})
		w.endpoint(e.Name, e.Profile, protected)
		if e.Profile == WSS {
			w.text(e.WSSSocket, maxWSSSocket)
			w.text(e.WSSURL, MaxWSSURL)
			continue
		}
		w.address(e.Listen)
		w.addresses(e.Addresses)
		if protected {
			w.envelope(e.Envelope)
		}
	}
}
func (w *codecWriter) selector(s Selector) {
	switch s.Kind {
	case "group":
		w.u8(0)
		w.label(s.Group)
	case "members":
		w.u8(1)
	case "node":
		w.u8(2)
		if s.Node == nil {
			w.err = ErrValue
			return
		}
		w.ref(*s.Node)
	default:
		w.err = ErrValue
	}
}
func (w *codecWriter) dictionary(ports [][]Interval, rights []rightRef, maxRights, maxIntervals int) {
	w.count(len(ports), 2*maxRights, false)
	for _, p := range ports {
		w.count(len(p), maxIntervals, false)
		for _, r := range p {
			w.u16(r[0])
			w.u16(r[1])
		}
	}
	w.count(len(rights), maxRights, false)
	for _, r := range rights {
		w.u16(r.TCP)
		w.u16(r.UDP)
		w.u8(r.Flags)
	}
}
func encodeBinary(limit int, write func(*codecWriter)) ([]byte, error) {
	w := codecWriter{limit: limit}
	write(&w)
	if w.err != nil {
		return nil, w.err
	}
	out := make([]byte, w.n)
	w = codecWriter{buf: out, limit: len(out)}
	write(&w)
	return out, w.err
}

// codecReader has a sticky error. Counts are bounded both by schema and the
// minimum encoded size of their elements before any corresponding allocation.
// Input bytes are never retained by decoded values.
type codecReader struct {
	rest []byte
	err  error
}

func newCodecReader(src []byte, limit int) *codecReader {
	r := &codecReader{rest: src}
	if len(src) == 0 || len(src) > limit {
		r.err = ErrSize
	}
	return r
}
func (r *codecReader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > len(r.rest) {
		r.err = ErrSize
		return nil
	}
	b := r.rest[:n:n]
	r.rest = r.rest[n:]
	return b
}
func (r *codecReader) u8() uint8 {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}
func (r *codecReader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}
func (r *codecReader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}
func (r *codecReader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}
func (r *codecReader) reject(err error) {
	if r.err == nil {
		r.err = err
	}
}
func (r *codecReader) count(max, minBytes int, small bool) int {
	n := int(r.u16Count(small))
	if n > max || n > len(r.rest)/minBytes {
		r.reject(ErrSize)
	}
	if r.err != nil {
		return 0
	}
	return n
}
func (r *codecReader) u16Count(small bool) uint16 {
	if small {
		return uint16(r.u8())
	}
	return r.u16()
}
func (r *codecReader) label() string {
	n := r.count(63, 1, true)
	return string(r.take(n))
}
func (r *codecReader) text(limit int) string {
	return string(r.take(r.count(limit, 1, false)))
}
func (r *codecReader) magic(want string) {
	if string(r.take(len(want))) != want {
		r.reject(ErrValue)
	}
}
func (r *codecReader) version() uint16 {
	v := r.u16()
	if v != PayloadVersion {
		r.reject(ErrVersion)
	}
	return v
}
func (r *codecReader) key() (k Key)       { copy(k[:], r.take(32)); return k }
func (r *codecReader) identity() Identity { return Identity{r.u8(), r.key(), r.key()} }
func (r *codecReader) ref() NodeRef       { return NodeRef{r.u8(), r.key()} }
func (r *codecReader) refs() []NodeRef {
	refs := make([]NodeRef, r.count(MaxMembers, 33, false))
	for i := range refs {
		refs[i] = r.ref()
	}
	return refs
}
func (r *codecReader) address() netip.AddrPort {
	var ip netip.Addr
	switch r.u8() {
	case 4:
		var b [4]byte
		copy(b[:], r.take(4))
		ip = netip.AddrFrom4(b)
	case 6:
		var b [16]byte
		copy(b[:], r.take(16))
		ip = netip.AddrFrom16(b)
	default:
		r.reject(ErrValue)
	}
	return netip.AddrPortFrom(ip, r.u16())
}
func (r *codecReader) addresses() []netip.AddrPort {
	n := r.count(16, 7, true)
	if n == 0 {
		return nil
	}
	addresses := make([]netip.AddrPort, n)
	for i := range addresses {
		addresses[i] = r.address()
	}
	return addresses
}
func (r *codecReader) mask() uint8 {
	m := r.u8()
	if m&^7 != 0 {
		r.reject(ErrValue)
	}
	return m
}
func (r *codecReader) endpoint() (string, Profile, bool) {
	name := r.label()
	mask := r.u8()
	protected := mask&endpointEnvelopeFlag != 0
	switch mask &^ endpointEnvelopeFlag {
	case 1:
		return name, TCP, protected
	case 2:
		return name, UDP, protected
	case 4:
		return name, WSS, protected
	default:
		r.reject(ErrValue)
		return name, "", false
	}
}
func (r *codecReader) envelope() envelope.KeySet {
	k := envelope.KeySet{Current: envelope.Secret(r.key())}
	switch r.u8() {
	case 0:
	case 1:
		k.Previous = envelope.Secret(r.key())
		k.PreviousUntil = int64(r.u64())
		if k.Previous == (envelope.Secret{}) {
			r.reject(ErrValue)
		}
	default:
		r.reject(ErrValue)
	}
	if k.Current == (envelope.Secret{}) || !k.Valid() {
		r.reject(ErrValue)
	}
	return k
}
func (r *codecReader) local() LocalNode {
	n := LocalNode{Identity: r.identity(), Name: r.label()}
	flags := r.u8()
	if flags&^(7|localExitRateFlag|localExitIPv6Flag) != 0 {
		r.reject(ErrValue)
	}
	n.Functions = Functions{Relay: flags&1 != 0, Exit: flags&2 != 0, Lan: flags&4 != 0, ExitIPv6: flags&localExitIPv6Flag != 0}
	if flags&localExitRateFlag != 0 {
		n.ExitMaxMbps = r.u32()
		if n.ExitMaxMbps == 0 {
			r.reject(ErrValue)
		}
	}
	n.Endpoints = make([]Endpoint, r.count(maxEndpoints, 6, true))
	for i := range n.Endpoints {
		e := &n.Endpoints[i]
		var protected bool
		e.Name, e.Profile, protected = r.endpoint()
		if e.Profile == WSS {
			if protected {
				r.reject(ErrValue)
			}
			e.WSSSocket, e.WSSURL = r.text(maxWSSSocket), r.text(MaxWSSURL)
			continue
		}
		e.Listen, e.Addresses = r.address(), r.addresses()
		if protected {
			e.Envelope = r.envelope()
		}
	}
	return n
}
func (r *codecReader) selector() Selector {
	switch r.u8() {
	case 0:
		return Selector{Kind: "group", Group: r.label()}
	case 1:
		return Selector{Kind: "members"}
	case 2:
		n := r.ref()
		return Selector{Kind: "node", Node: &n}
	default:
		r.reject(ErrValue)
		return Selector{}
	}
}
func (r *codecReader) dictionary(maxRights, maxIntervals, remainingIntervals int) ([][]Interval, []rightRef) {
	ports := make([][]Interval, r.count(2*maxRights, 6, false))
	for i := range ports {
		n := r.count(maxIntervals, 4, false)
		if n > remainingIntervals {
			r.reject(ErrSize)
			n = 0
		}
		remainingIntervals -= n
		p := make([]Interval, n)
		for j := range p {
			p[j] = Interval{r.u16(), r.u16()}
		}
		ports[i] = p
	}
	rights := make([]rightRef, r.count(maxRights, 5, false))
	for i := range rights {
		rights[i] = rightRef{r.u16(), r.u16(), r.u8()}
	}
	return ports, rights
}
func (r *codecReader) finish() error {
	if r.err != nil {
		return r.err
	}
	if len(r.rest) != 0 {
		return ErrSize
	}
	return nil
}

func encodeService(s Service) ([]byte, error) {
	if err := ValidateService(s); err != nil {
		return nil, err
	}
	return encodeBinary(MaxServiceBytes, func(w *codecWriter) {
		w.raw([]byte("tms\x00"))
		w.raw(s.NetID[:])
		w.raw(s.NetPublic[:])
		w.raw(s.AdminPublic[:])
		v4, v6 := s.IPv4.Addr().As4(), s.IPv6.Addr().As16()
		w.raw(v4[:])
		w.raw(v6[:])
		w.count(len(s.Members), MaxMembers, false)
		for _, m := range s.Members {
			w.u8(m.NodeID)
			w.raw(m.DHHash[:])
			w.raw(m.SignHash[:])
		}
	})
}
func decodeService(src []byte) (Service, error) {
	r := newCodecReader(src, MaxServiceBytes)
	r.magic("tms\x00")
	var s Service
	copy(s.NetID[:], r.take(16))
	s.NetPublic, s.AdminPublic = r.key(), r.key()
	var v4 [4]byte
	var v6 [16]byte
	copy(v4[:], r.take(4))
	copy(v6[:], r.take(16))
	s.IPv4, s.IPv6 = netip.PrefixFrom(netip.AddrFrom4(v4), 24), netip.PrefixFrom(netip.AddrFrom16(v6), 48)
	s.Members = make([]Member, r.count(MaxMembers, 65, false))
	for i := range s.Members {
		s.Members[i] = Member{r.u8(), r.key(), r.key()}
	}
	if err := r.finish(); err != nil {
		return Service{}, err
	}
	return s, ValidateService(s)
}
func encodeSourceRecord(s sourceRecord, limit int) ([]byte, error) {
	return encodeBinary(limit, func(w *codecWriter) {
		w.raw([]byte(sourcePayloadMagic))
		w.u16(s.PayloadVersion)
		w.count(len(s.Nodes), MaxMembers, false)
		for _, n := range s.Nodes {
			w.local(LocalNode{Identity: n.Identity, Name: n.Name, Functions: n.Functions, ExitMaxMbps: n.ExitMaxMbps, Endpoints: n.Endpoints})
			w.u8(uint8(n.ConnectRelays.Mode))
			if n.ConnectRelays.Mode == RelayList {
				w.refs(n.ConnectRelays.Nodes)
			}
		}
		w.count(len(s.Groups), MaxGroups, false)
		for _, g := range s.Groups {
			w.label(g.Name)
			w.refs(g.Members)
		}
		w.dictionary(s.PortSets, s.Rights, MaxRules, MaxRuleIntervals)
		w.count(len(s.Rules), MaxRules, false)
		for _, rule := range s.Rules {
			w.selector(rule.Source)
			w.selector(rule.Destination)
			w.u16(rule.Rights)
		}
		w.mobileSource(s.MobileEntries, s.MobileClients)
		w.dnsAliases(s.DNSAliases)
	})
}
func decodeSourceRecord(src []byte, expectedVersion uint16, limit int) (sourceRecord, error) {
	r := newCodecReader(src, limit)
	r.magic(sourcePayloadMagic)
	s := sourceRecord{PayloadVersion: r.u16()}
	if !supportedSourceVersion(s.PayloadVersion) || expectedVersion != 0 && s.PayloadVersion != expectedVersion {
		r.reject(ErrVersion)
	}
	s.Nodes = make([]SourceNode, r.count(MaxMembers, 69, false))
	for i := range s.Nodes {
		n := r.local()
		relays := RelaySelection{Mode: RelayMode(r.u8())}
		switch relays.Mode {
		case RelayNone, RelayAll:
		case RelayList:
			relays.Nodes = r.refs()
		default:
			r.reject(ErrValue)
		}
		s.Nodes[i] = SourceNode{Identity: n.Identity, Name: n.Name, Functions: n.Functions, ExitMaxMbps: n.ExitMaxMbps,
			Endpoints: n.Endpoints, ConnectRelays: relays}
	}
	s.Groups = make([]Group, r.count(MaxGroups, 3, false))
	for i := range s.Groups {
		s.Groups[i] = Group{r.label(), r.refs()}
	}
	s.PortSets, s.Rights = r.dictionary(MaxRules, MaxRuleIntervals, 2*MaxRules*MaxRuleIntervals)
	s.Rules = make([]ruleRecord, r.count(MaxRules, 4, false))
	for i := range s.Rules {
		s.Rules[i] = ruleRecord{r.selector(), r.selector(), r.u16()}
	}
	if s.PayloadVersion == LegacySourceVersion {
		s.MobileEntries, s.MobileClients = r.mobileSourceV3(s.Nodes)
		s.PayloadVersion = SourceVersion
	} else {
		s.MobileEntries, s.MobileClients = r.mobileSource()
	}
	s.DNSAliases = r.dnsAliases()
	return s, r.finish()
}
func encodeViewRecord(v viewRecord, limit int) ([]byte, error) {
	return encodeBinary(limit, func(w *codecWriter) {
		w.raw([]byte(viewPayloadMagic))
		w.u16(v.PayloadVersion)
		w.local(v.Self)
		w.dictionary(v.PortSets, v.Rights, 2*(MaxMembers-1), MaxInboundIntervals)
		w.count(len(v.Peers), MaxMembers-1, false)
		for _, p := range v.Peers {
			w.identity(p.Identity)
			var flags uint8
			if p.Relay {
				flags |= 1
			}
			if p.Admitted {
				flags |= 2
			}
			if p.Background {
				flags |= 4
			}
			if p.LSAShare != nil {
				flags |= 8
			}
			var envelopeFamilies uint8
			for family, k := range p.UDPEnvelope {
				if k != (envelope.KeySet{}) {
					envelopeFamilies |= 1 << family
				}
			}
			if envelopeFamilies != 0 {
				flags |= 16
			}
			if p.ExitIPv6 {
				flags |= peerExitIPv6Flag
			}
			w.u8(flags)
			w.label(p.Name)
			w.count(len(p.Dial), maxEndpoints, true)
			for _, d := range p.Dial {
				protected := d.Envelope != (envelope.KeySet{})
				w.endpoint(d.Name, d.Profile, protected)
				if d.Profile == WSS {
					w.text(d.WSSURL, MaxWSSURL)
					continue
				}
				w.addresses(d.Addresses)
				if protected {
					w.envelope(d.Envelope)
				}
			}
			w.u16(p.Inbound)
			w.u16(p.Outbound)
			w.u8(p.Profiles)
			if p.LSAShare != nil {
				w.raw(p.LSAShare[:])
			}
			if envelopeFamilies != 0 {
				w.u8(envelopeFamilies)
				for family, k := range p.UDPEnvelope {
					if envelopeFamilies&(1<<family) != 0 {
						w.envelope(k)
					}
				}
			}
		}
		w.raw(v.LSAAuthors[:])
		w.count(len(v.Modules), 1, true)
		for _, m := range v.Modules {
			w.u8(m.Type)
			w.u16(m.PayloadVersion)
		}
	})
}
func decodeViewRecord(src []byte, limit, maxStoredIntervals int) (viewRecord, error) {
	r := newCodecReader(src, limit)
	r.magic(viewPayloadMagic)
	v := viewRecord{PayloadVersion: r.version(), Self: r.local()}
	v.PortSets, v.Rights = r.dictionary(2*(MaxMembers-1), MaxInboundIntervals, maxStoredIntervals)
	v.Peers = make([]peerRecord, r.count(MaxMembers-1, 73, false))
	for i := range v.Peers {
		p := &v.Peers[i]
		p.Identity = r.identity()
		flags := r.u8()
		if flags&^(31|peerExitIPv6Flag) != 0 {
			r.reject(ErrValue)
		}
		p.Relay, p.Admitted, p.Background, p.ExitIPv6 = flags&1 != 0, flags&2 != 0, flags&4 != 0, flags&peerExitIPv6Flag != 0
		p.Name = r.label()
		p.Dial = make([]DialEndpoint, r.count(maxEndpoints, 3, true))
		for j := range p.Dial {
			d := &p.Dial[j]
			var protected bool
			d.Name, d.Profile, protected = r.endpoint()
			if protected && d.Profile != TCP {
				r.reject(ErrValue)
			}
			if d.Profile == WSS {
				d.WSSURL = r.text(MaxWSSURL)
				continue
			}
			d.Addresses = r.addresses()
			if protected {
				d.Envelope = r.envelope()
			}
		}
		p.Inbound, p.Outbound, p.Profiles = r.u16(), r.u16(), r.mask()
		if flags&8 != 0 {
			p.LSAShare = new(nodeSet)
			copy(p.LSAShare[:], r.take(32))
		}
		if flags&16 != 0 {
			families := r.u8()
			if families == 0 || families&^3 != 0 {
				r.reject(ErrValue)
			}
			for family := range p.UDPEnvelope {
				if families&(1<<family) != 0 {
					p.UDPEnvelope[family] = r.envelope()
				}
			}
		}
	}
	copy(v.LSAAuthors[:], r.take(32))
	v.Modules = make([]Module, r.count(1, 3, true))
	for i := range v.Modules {
		v.Modules[i] = Module{r.u8(), r.u16()}
	}
	return v, r.finish()
}

func DecodeSource(src []byte, service Service, limits Limits) (*Source, error) {
	return decodeSource(src, 0, service, limits)
}

func decodeSource(src []byte, expectedVersion uint16, service Service, limits Limits) (*Source, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	payload, err := decodeSourceRecord(src, expectedVersion, limits.Source)
	if err != nil {
		return nil, err
	}
	out, err := payload.expand()
	if err != nil {
		return nil, err
	}
	if err := ValidateSource(out, service); err != nil {
		return nil, err
	}
	return &out, nil
}
func EncodeSource(src Source, service Service, limits Limits) ([]byte, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateSource(src, service); err != nil {
		return nil, err
	}
	b, err := encodeSourceRecord(sourcePayload(src), limits.Source)
	if err == ErrSize {
		return nil, fmt.Errorf("roster: source bytes exceed %d: %w", limits.Source, err)
	}
	return b, err
}
func DecodeView(src []byte, service Service, limits Limits) (*NodeView, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	payload, err := decodeViewRecord(src, limits.View, limits.ViewIntervals)
	if err != nil {
		return nil, err
	}
	out, err := payload.expand()
	if err != nil {
		return nil, err
	}
	if err := ValidateView(out, service); err != nil {
		return nil, err
	}
	return &out, nil
}
func EncodeView(src NodeView, service Service, limits Limits) ([]byte, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateView(src, service); err != nil {
		return nil, err
	}
	payload := viewPayload(src)
	remaining := limits.ViewIntervals
	for _, p := range payload.PortSets {
		if len(p) > remaining {
			return nil, fmt.Errorf("roster: stored view intervals exceed %d: %w", limits.ViewIntervals, ErrSize)
		}
		remaining -= len(p)
	}
	b, err := encodeViewRecord(payload, limits.View)
	if err == ErrSize {
		return nil, fmt.Errorf("roster: view bytes exceed %d: %w", limits.View, err)
	}
	return b, err
}
