// Package acl compiles administrative rules into recipient-specific policy.
// Group names have no built-in privileges; only source rules grant access.
package acl

import (
	"cmp"
	"fmt"
	"math/bits"
	"slices"

	"tam/internal/roster"
)

// Policy owns validated, canonical plaintexts. Accessors return independent
// copies, so editing a view cannot change a subsequently signed document.
// Compile and Sign use no implicit randomness, I/O or clock.
type Policy struct {
	service  roster.Service
	source   []byte
	views    [256][]byte
	services map[uint8][]byte
	keys     [256]roster.Key
	limits   roster.Limits
}

func (p *Policy) Service() roster.Service {
	s := p.service
	s.Members = slices.Clone(s.Members)
	return s
}

func (p *Policy) Source() *roster.Source {
	s, err := roster.DecodeSource(p.source, p.service, p.limits)
	if err != nil {
		panic(err) // Only compiler-owned, already validated bytes are stored.
	}
	return s
}

func (p *Policy) View(id uint8) (*roster.NodeView, bool) {
	if p.views[id] == nil {
		return nil, false
	}
	v, err := roster.DecodeView(p.views[id], p.service, p.limits)
	if err != nil {
		panic(err)
	}
	return v, true
}

// Compile validates service and source, expands node/group selectors into
// ordered node pairs, and unions the rights of matching rules. It builds one
// canonical NodeView per member, checks consistency between views and enforces
// collection and byte limits before returning the policy for signing.
//
// Self-directed rules remain in Source but produce no mesh grants. Exit and Lan
// grants take effect only when the destination has that service enabled.
//
// Admitted pairs can use any configured transport and can establish E2E
// sessions over direct or relayed paths.
// Names and dial addresses are disclosed only for outgoing destinations and
// selected background relays.
func Compile(service roster.Service, source roster.Source, limits roster.Limits) (*Policy, error) {
	plain, err := roster.EncodeSource(source, service, limits)
	if err != nil {
		return nil, fmt.Errorf("acl: source: %w", err)
	}
	p := &Policy{service: service, source: plain, limits: limits}
	p.service.Members = slices.Clone(service.Members)
	nodes := source.Nodes
	groups := make(map[string][]roster.NodeRef, len(source.Groups)+1)
	var relays [256]bool
	var allRelays []roster.NodeRef
	for _, n := range nodes {
		ref := n.Identity.Ref()
		groups["members"] = append(groups["members"], ref)
		p.keys[n.Identity.NodeID] = n.Identity.DHPublic
		if n.Functions.Relay {
			relays[n.Identity.NodeID] = true
			allRelays = append(allRelays, ref)
		}
	}
	for _, g := range source.Groups {
		groups[g.Name] = g.Members
	}
	resolve := func(s roster.Selector) []roster.NodeRef {
		switch s.Kind {
		case "node":
			return []roster.NodeRef{*s.Node}
		case "group":
			return groups[s.Group]
		default:
			return groups["members"]
		}
	}
	type expanded struct{ from, to [256]bool }
	rules := make([]expanded, len(source.Rules))
	for i, r := range source.Rules {
		for _, ref := range resolve(r.Source) {
			rules[i].from[ref.NodeID] = true
		}
		for _, ref := range resolve(r.Destination) {
			rules[i].to[ref.NodeID] = true
		}
	}
	views := make([]roster.NodeView, len(nodes))
	var byID [256]*roster.NodeView
	for i, n := range nodes {
		views[i] = roster.NodeView{PayloadVersion: roster.PayloadVersion, Self: roster.LocalNode{
			Identity: n.Identity, Name: n.Name, Functions: n.Functions, ExitMaxMbps: n.ExitMaxMbps, Endpoints: n.Endpoints,
		}}
		byID[n.Identity.NodeID] = &views[i]
	}
	// Broad rules often give many pairs exactly the same rule set. Interning
	// these unions avoids copying or re-sorting their intervals for every pair.
	// The fixed bitset also bounds cache-key storage independently of port count.
	type ruleSet [roster.MaxRules / 64]uint64
	cache := make(map[ruleSet]roster.Rights)
	counts := make([]int, len(nodes))
	for i, a := range nodes {
		var sets [256]ruleSet
		for k, rule := range rules {
			if rule.from[a.Identity.NodeID] {
				for _, b := range nodes {
					if rule.to[b.Identity.NodeID] {
						sets[b.Identity.NodeID][k/64] |= 1 << (k % 64)
					}
				}
			}
		}
		for j, b := range nodes {
			if i == j {
				continue
			}
			set := sets[b.Identity.NodeID]
			rights, ok := cache[set]
			if !ok {
				for word, value := range set {
					for value != 0 {
						k := word*64 + bits.TrailingZeros64(value)
						r := source.Rules[k].Rights
						rights.TCP = append(rights.TCP, r.TCP...)
						rights.UDP = append(rights.UDP, r.UDP...)
						rights.Echo = rights.Echo || r.Echo
						rights.Exit = rights.Exit || r.Exit
						rights.Lan = rights.Lan || r.Lan
						value &= value - 1
					}
				}
				rights.TCP, rights.UDP = UnionIntervals(rights.TCP), UnionIntervals(rights.UDP)
				cache[set] = rights
			}
			rights.Exit = rights.Exit && b.Functions.Exit
			rights.Lan = rights.Lan && b.Functions.Lan
			counts[j] += len(rights.TCP) + len(rights.UDP)
			if counts[j] > roster.MaxInboundIntervals {
				return nil, fmt.Errorf("acl: node %d inbound intervals: %w", b.Identity.NodeID, roster.ErrSize)
			}
			if !rights.Empty() {
				views[i].Outbound = append(views[i].Outbound, roster.Grant{Node: b.Identity.Ref(), Rights: rights})
				views[j].Inbound = append(views[j].Inbound, roster.Grant{Node: a.Identity.Ref(), Rights: rights})
			}
		}
	}
	background := make([][256]bool, len(nodes))
	for i, a := range nodes {
		selected := a.ConnectRelays.Nodes
		if a.ConnectRelays.Mode == roster.RelayAll {
			selected = allRelays
		}
		for _, ref := range selected {
			id := ref.NodeID
			background[i][id] = id != a.Identity.NodeID && relays[id]
		}
	}
	profiles := []roster.Profile{roster.TCP, roster.UDP, roster.WSS}
	for j, b := range nodes {
		id := b.Identity.NodeID
		admission := roster.Admission{Node: b.Identity.Ref(), Profiles: profiles}
		dial := roster.Dial{Node: admission.Node}
		for _, ep := range b.Endpoints {
			if ep.Profile == roster.UDP {
				family := 0
				if ep.Listen.Addr().Is6() {
					family = 1
				}
				admission.UDPEnvelope[family] = ep.Envelope
			}
			if len(ep.Addresses) != 0 || ep.WSSURL != "" {
				target := roster.DialEndpoint{Name: ep.Name, Profile: ep.Profile, Addresses: ep.Addresses, WSSURL: ep.WSSURL}
				if ep.Profile == roster.TCP {
					target.Envelope = ep.Envelope
				}
				dial.Endpoints = append(dial.Endpoints, target)
			}
		}
		for i, a := range nodes {
			v := &views[i]
			if i == j {
				v.Names = append(v.Names, roster.Name{NodeID: id, Name: b.Name})
				v.LSAAuthors = append(v.LSAAuthors, id)
				continue
			}
			out, in := hasGrant(v.Outbound, id), hasGrant(v.Inbound, id)
			admitted := out || in || background[i][id] || background[j][a.Identity.NodeID]
			if admitted {
				v.Admissions = append(v.Admissions, admission)
			}
			if admitted || a.Functions.Relay || b.Functions.Relay {
				v.Peers = append(v.Peers, roster.Peer{
					Identity: b.Identity,
					Relay:    b.Functions.Relay,
					ExitIPv6: b.Functions.ExitIPv6 && hasExitGrant(v.Outbound, id),
				})
				v.LSAAuthors = append(v.LSAAuthors, id)
			}
			if background[i][id] {
				v.Background = append(v.Background, b.Identity.Ref())
			}
			if out || background[i][id] {
				v.Names = append(v.Names, roster.Name{NodeID: id, Name: b.Name})
				if len(dial.Endpoints) != 0 {
					v.Dial = append(v.Dial, dial)
				}
			}
		}
	}
	for i := range views {
		v := &views[i]
		if v.Self.Functions.Relay {
			for _, admission := range v.Admissions {
				v.LSAGrants = append(v.LSAGrants, roster.LSAGrant{Recipient: admission.Node, Authors: byID[admission.Node.NodeID].LSAAuthors})
			}
		}
	}
	if err := checkSymmetry(views, &byID); err != nil {
		return nil, err
	}
	// Plaintext totals are a cheap lower bound during serialization. The
	// container codec checks exact metadata and section overhead below.
	encodedBytes := len(plain)
	if encodedBytes > limits.Body {
		return nil, fmt.Errorf("acl: body payloads: %w", roster.ErrSize)
	}
	mobile := mobileViews(source)
	for _, v := range views {
		id := v.Self.Identity.NodeID
		settings := roster.NodeServices{Mobile: mobile[id]}
		for _, alias := range source.DNSAliases {
			if v.CanResolve(alias.Node) {
				settings.DNSAliases = append(settings.DNSAliases, alias)
			}
		}
		if settings.Mobile != nil || len(settings.DNSAliases) != 0 {
			encoded, err := roster.EncodeNodeServices(settings, v, service, limits)
			if err != nil {
				return nil, fmt.Errorf("acl: services on node %d: %w", id, err)
			}
			if p.services == nil {
				p.services = make(map[uint8][]byte)
			}
			p.services[id] = encoded
			encodedBytes += len(encoded)
			v.Modules = []roster.Module{{Type: roster.NodeServicesSection, PayloadVersion: roster.NodeServicesVersion}}
		}
		encoded, err := roster.EncodeView(v, service, limits)
		if err != nil {
			return nil, fmt.Errorf("acl: node %d: %w", id, err)
		}
		p.views[id] = encoded
		encodedBytes += len(encoded)
		if encodedBytes > limits.Body {
			return nil, fmt.Errorf("acl: body payload bytes exceed %d: %w", limits.Body, roster.ErrSize)
		}
	}
	if _, err := roster.PlainBodySize(p.service, p.payloads(), limits); err != nil {
		return nil, fmt.Errorf("acl: body: %w", err)
	}
	return p, nil
}

func hasGrant(grants []roster.Grant, id uint8) bool {
	_, ok := slices.BinarySearchFunc(grants, id, func(g roster.Grant, id uint8) int { return cmp.Compare(g.Node.NodeID, id) })
	return ok
}

func hasExitGrant(grants []roster.Grant, id uint8) bool {
	i, ok := slices.BinarySearchFunc(grants, id, func(g roster.Grant, id uint8) int { return cmp.Compare(g.Node.NodeID, id) })
	return ok && grants[i].Rights.Exit
}

// UnionIntervals sorts and merges intervals in place.
func UnionIntervals(intervals []roster.Interval) []roster.Interval {
	slices.SortFunc(intervals, func(a, b roster.Interval) int {
		if c := cmp.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return cmp.Compare(a[1], b[1])
	})
	used := 0
	for _, interval := range intervals {
		if used != 0 && uint32(intervals[used-1][1])+1 >= uint32(interval[0]) {
			intervals[used-1][1] = max(intervals[used-1][1], interval[1])
		} else {
			intervals[used] = interval
			used++
		}
	}
	// Copy the merged prefix so a small result does not retain the much larger
	// temporary array built from overlapping rules.
	return slices.Clone(intervals[:used])
}

func checkSymmetry(views []roster.NodeView, byID *[256]*roster.NodeView) error {
	for _, v := range views {
		for _, g := range v.Outbound {
			peer := byID[g.Node.NodeID]
			k, ok := slices.BinarySearchFunc(peer.Inbound, v.Self.Identity.NodeID, func(g roster.Grant, id uint8) int { return cmp.Compare(g.Node.NodeID, id) })
			if !ok || !equalRights(g.Rights, peer.Inbound[k].Rights) || peer.Inbound[k].Node != v.Self.Identity.Ref() {
				return fmt.Errorf("acl: inconsistent grants: %w", roster.ErrValue)
			}
		}
		for _, a := range v.Admissions {
			peer := byID[a.Node.NodeID]
			k, ok := slices.BinarySearchFunc(peer.Admissions, v.Self.Identity.NodeID, func(a roster.Admission, id uint8) int { return cmp.Compare(a.Node.NodeID, id) })
			if !ok || !slices.Equal(a.Profiles, peer.Admissions[k].Profiles) || peer.Admissions[k].Node != v.Self.Identity.Ref() {
				return fmt.Errorf("acl: inconsistent admissions: %w", roster.ErrValue)
			}
		}
	}
	return nil
}

func equalRights(a, b roster.Rights) bool {
	return a.Echo == b.Echo && a.Exit == b.Exit && a.Lan == b.Lan && slices.Equal(a.TCP, b.TCP) && slices.Equal(a.UDP, b.UDP)
}
