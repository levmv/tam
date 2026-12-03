package daemon

import (
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/roster"
	"tam/internal/rostersync"
)

const catalogTTL = 30

var zoneName = dnsmessage.MustNewName("tam.")
var zoneMailbox = dnsmessage.MustNewName("hostmaster.tam.")

// The immutable catalog contains addresses and reverse PTR records only for
// the names issued to this node. A zero IPv4 record also marks an ID missing
// from the catalog.
type dnsCatalog struct {
	serial   uint32
	names    map[string]uint8
	aliases  map[string]uint8  // Fully qualified names with the root dot.
	ptr      map[string]string // Fully qualified IPv4/IPv6 reverse names -> node label.
	rev4     string            // Fully qualified IPv4 reverse zone with the root dot.
	rev6     string            // Fully qualified IPv6 reverse zone with the root dot.
	rev4Name dnsmessage.Name
	rev6Name dnsmessage.Name
	v4       [256][4]byte
	v6       [256][16]byte
}

func newDNSCatalog(p *rostersync.Policy) *dnsCatalog {
	return buildDNSCatalog(p, nil)
}

func newMobileDNSCatalog(p *rostersync.Policy) *dnsCatalog {
	var visible [256]bool
	for _, grant := range p.View.Outbound {
		visible[grant.Node.NodeID] = len(grant.Rights.TCP) != 0
	}
	return buildDNSCatalog(p, &visible)
}

// newEmptyDNSCatalog retains only the authoritative .tam and mesh reverse zone
// boundaries so profiles without --mesh get local NXDOMAIN without leaking
// queries externally or exposing any peer names or aliases.
func newEmptyDNSCatalog(p *rostersync.Policy) *dnsCatalog {
	var none [256]bool
	return buildDNSCatalog(p, &none)
}

func buildDNSCatalog(p *rostersync.Policy, visible *[256]bool) *dnsCatalog {
	if p == nil {
		return nil
	}
	c := &dnsCatalog{
		serial: uint32(p.Revision.Version),
		names:  make(map[string]uint8, len(p.View.Names)),
		ptr:    make(map[string]string, 2*len(p.View.Names)),
	}
	reverse := meshReverseZones(p.Service)
	if reverse[0] != "" {
		c.rev4 = reverse[0] + "."
		c.rev4Name, _ = dnsmessage.NewName(c.rev4)
	}
	if reverse[1] != "" {
		c.rev6 = reverse[1] + "."
		c.rev6Name, _ = dnsmessage.NewName(c.rev6)
	}
	addressing := p.Service
	addressing.Members = nil // The view already validates visibility and membership.
	storeAddresses := func(id uint8) (netip.Addr, netip.Addr) {
		v4, _ := addressing.Address(id, false, false)
		v6, _ := addressing.Address(id, true, false)
		c.v4[id], c.v6[id] = v4.As4(), v6.As16()
		return v4, v6
	}
	for _, n := range p.View.Names {
		if visible != nil && !visible[n.NodeID] {
			continue
		}
		c.names[n.Name] = n.NodeID
		v4, v6 := storeAddresses(n.NodeID)
		c.ptr[reverseDNSName(v4)] = n.Name
		c.ptr[reverseDNSName(v6)] = n.Name
	}
	if aliases := p.DNSAliases(); len(aliases) != 0 {
		c.aliases = make(map[string]uint8, len(aliases))
		for _, alias := range aliases {
			id := alias.Node.NodeID
			if visible != nil && !visible[id] {
				continue
			}
			c.aliases[alias.Name+"."] = id
			if c.v4[id] == ([4]byte{}) {
				storeAddresses(id)
			}
		}
	}
	return c
}

// reverseDNSName returns the canonical fully qualified reverse DNS name
// (with trailing dot) for an IPv4 or IPv6 address.
func reverseDNSName(addr netip.Addr) string {
	if addr.Is4() {
		a := addr.As4()
		return strconv.Itoa(int(a[3])) + "." + strconv.Itoa(int(a[2])) + "." + strconv.Itoa(int(a[1])) + "." + strconv.Itoa(int(a[0])) + ".in-addr.arpa."
	}
	a := addr.As16()
	return reverseIPv6Labels(a[:], "ip6.arpa.")
}

// meshReverseZones returns the DNS reverse zones (without the root dot) for
// the network's /24 IPv4 and /48 IPv6 overlay prefixes.
func meshReverseZones(s roster.Service) [2]string {
	var zones [2]string
	if s.IPv4.IsValid() && s.IPv4.Addr().Is4() && s.IPv4.Bits() == 24 {
		a := s.IPv4.Addr().As4()
		zones[0] = strconv.Itoa(int(a[2])) + "." + strconv.Itoa(int(a[1])) + "." + strconv.Itoa(int(a[0])) + ".in-addr.arpa"
	}
	if s.IPv6.IsValid() && s.IPv6.Addr().Is6() && s.IPv6.Bits() == 48 {
		a := s.IPv6.Addr().As16()
		zones[1] = reverseIPv6Labels(a[:6], "ip6.arpa")
	}
	return zones
}

func reverseIPv6Labels(raw []byte, suffix string) string {
	const hex = "0123456789abcdef"
	buf := make([]byte, len(raw)*4+len(suffix))
	pos := 0
	for i := len(raw) - 1; i >= 0; i-- {
		buf[pos] = hex[raw[i]&0x0f]
		buf[pos+1] = '.'
		buf[pos+2] = hex[raw[i]>>4]
		buf[pos+3] = '.'
		pos += 4
	}
	copy(buf[pos:], suffix)
	return string(buf)
}

func (c *dnsCatalog) nodeID(name string) uint8 {
	name = strings.TrimSuffix(name, ".tam.")
	label := name[strings.LastIndexByte(name, '.')+1:]
	if id := c.names[label]; id != 0 {
		return id
	}
	if number, ok := strings.CutPrefix(label, "node-"); ok {
		if id, err := strconv.ParseUint(number, 10, 8); err == nil && c.v4[id] != ([4]byte{}) {
			return uint8(id)
		}
	}
	return 0
}

func (c *dnsCatalog) soa() dnsmessage.Resource { return c.soaFor(zoneName) }

func (c *dnsCatalog) soaFor(owner dnsmessage.Name) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, TTL: catalogTTL},
		Body: &dnsmessage.SOAResource{NS: zoneName, MBox: zoneMailbox, Serial: c.serial,
			Refresh: catalogTTL, Retry: catalogTTL, Expire: 3600, MinTTL: catalogTTL}}
}

func (c *dnsCatalog) response(raw []byte, local bool) *dnsmessage.Message {
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil || h.Response {
		return nil
	}
	out := &dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired}}
	if h.OpCode != 0 {
		out.RCode = dnsmessage.RCodeNotImplemented
		return out
	}
	q, err := p.Question()
	if err != nil || !singleDNSQuestion(&p) {
		out.RCode = dnsmessage.RCodeFormatError
		return out
	}
	out.Questions = []dnsmessage.Question{q}
	name := q.Name.String()
	for _, b := range []byte(name) {
		if b < 33 || b >= 127 {
			out.RCode = dnsmessage.RCodeFormatError
			return out
		}
	}
	name = strings.ToLower(name)
	if q.Class != dnsmessage.ClassINET || !local {
		out.RCode = dnsmessage.RCodeRefused
	} else if meshDNSName(name) {
		c.answer(out, q)
	} else if c != nil && c.inReverseZone(name) {
		c.answerReverse(out, q, name)
	} else if c != nil && c.aliases[name] != 0 {
		// Only the exact name is local, even when the OS sends this DNS
		// server its descendants too (for example _acme-challenge).
		out.Authoritative = true
		c.answerAddress(out, q, c.aliases[name])
	} else {
		out.RCode = dnsmessage.RCodeRefused
	}
	return out
}

func (c *dnsCatalog) answer(out *dnsmessage.Message, q dnsmessage.Question) {
	if c == nil {
		out.RCode = dnsmessage.RCodeServerFailure
		return
	}
	name := dnsName(q.Name)
	out.Authoritative = true
	if name == "tam." {
		if q.Type == dnsmessage.TypeSOA {
			out.Answers = []dnsmessage.Resource{c.soa()}
		}
	} else if id := c.nodeID(name); id == 0 {
		out.RCode = dnsmessage.RCodeNameError
	} else {
		c.answerAddress(out, q, id)
	}
	if len(out.Answers) == 0 {
		out.Authorities = []dnsmessage.Resource{c.soa()}
	}
}

func (c *dnsCatalog) answerZone(out *dnsmessage.Message, q dnsmessage.Question, name string) {
	if meshDNSName(name) {
		c.answer(out, q)
	} else {
		c.answerReverse(out, q, name)
	}
}

func (c *dnsCatalog) answerReverse(out *dnsmessage.Message, q dnsmessage.Question, name string) {
	zone, owner, ok := c.reverseZone(name)
	if !ok {
		out.RCode = dnsmessage.RCodeServerFailure
		return
	}
	out.Authoritative = true
	aliasID := c.aliases[name]
	label := c.ptr[name]
	// Preserve RFC 8020 empty non-terminals (e.g. intermediate IPv6 reverse
	// labels above a visible PTR) and any explicit DNS alias inside the zone.
	exists := name == zone || label != "" || aliasID != 0 || c.hasReverseDescendant(name)
	switch q.Type {
	case dnsmessage.TypeSOA:
		if name == zone {
			out.Answers = []dnsmessage.Resource{c.soaFor(owner)}
		}
	case dnsmessage.TypePTR:
		if label != "" {
			if target, err := dnsmessage.NewName(label + ".tam."); err == nil {
				out.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{
					Name: q.Name, Class: dnsmessage.ClassINET, TTL: catalogTTL,
				}, Body: &dnsmessage.PTRResource{PTR: target}}}
			}
		}
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		if aliasID != 0 {
			c.answerAddress(out, q, aliasID)
		}
	}
	if !exists {
		out.RCode = dnsmessage.RCodeNameError
	}
	if len(out.Answers) == 0 {
		out.Authorities = []dnsmessage.Resource{c.soaFor(owner)}
	}
}

func (c *dnsCatalog) hasReverseDescendant(name string) bool {
	hasDescendant := func(candidate string) bool {
		return len(candidate) > len(name) && candidate[len(candidate)-len(name)-1] == '.' && strings.HasSuffix(candidate, name)
	}
	for candidate := range c.ptr {
		if hasDescendant(candidate) {
			return true
		}
	}
	for candidate := range c.aliases {
		if hasDescendant(candidate) {
			return true
		}
	}
	return false
}

func (c *dnsCatalog) answerAddress(out *dnsmessage.Message, q dnsmessage.Question, id uint8) {
	var body dnsmessage.ResourceBody
	switch q.Type {
	case dnsmessage.TypeA:
		body = &dnsmessage.AResource{A: c.v4[id]}
	case dnsmessage.TypeAAAA:
		body = &dnsmessage.AAAAResource{AAAA: c.v6[id]}
	default:
		return
	}
	out.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{
		Name: q.Name, Class: dnsmessage.ClassINET, TTL: catalogTTL,
	}, Body: body}}
}

func (c *dnsCatalog) reverseZoneNames() [2]string {
	if c == nil {
		return [2]string{}
	}
	return [2]string{c.rev4, c.rev6}
}

func (c *dnsCatalog) ownsZone(name string) bool {
	return ownedDNSZone(name, c.reverseZoneNames())
}

func ownedDNSZone(name string, reverse [2]string) bool {
	return meshDNSName(name) || inDNSZone(name, reverse[0]) || inDNSZone(name, reverse[1])
}

func (c *dnsCatalog) inReverseZone(name string) bool {
	_, _, ok := c.reverseZone(name)
	return ok
}

func (c *dnsCatalog) reverseZone(name string) (zone string, owner dnsmessage.Name, ok bool) {
	if c == nil {
		return "", dnsmessage.Name{}, false
	}
	if inDNSZone(name, c.rev4) {
		return c.rev4, c.rev4Name, true
	}
	if inDNSZone(name, c.rev6) {
		return c.rev6, c.rev6Name, true
	}
	return "", dnsmessage.Name{}, false
}

func inDNSZone(name, zone string) bool {
	return zone != "" && (name == zone || strings.HasSuffix(name, "."+zone))
}

func meshDNSName(name string) bool {
	return name == "tam." || strings.HasSuffix(name, ".tam.")
}

func singleDNSQuestion(p *dnsmessage.Parser) bool {
	if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
		return false
	}
	if _, err := p.AnswerHeader(); err != dnsmessage.ErrSectionDone {
		return false
	}
	if _, err := p.AuthorityHeader(); err != dnsmessage.ErrSectionDone {
		return false
	}
	return p.SkipAllAdditionals() == nil
}
