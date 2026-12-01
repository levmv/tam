package daemon

import (
	"encoding/json/v2"
	"errors"
	"io/fs"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

const ipv4RoutesFile = "ipv4-routes"

// Keep the previous bindings until the old routes and conntrack entries are
// gone. The filter blocks Changing while applying or replaying the edit.
type ipv4RouteState struct {
	Routes   []node.IPv4Route `json:"routes"`
	Previous []node.IPv4Route `json:"previous,omitempty"`
	Changing netip.Prefix     `json:"changing,omitzero"`
}

func loadIPv4Routes(files storage.FS, service roster.Service) (ipv4RouteState, error) {
	var state ipv4RouteState
	raw, err := storage.ReadFile(files, ipv4RoutesFile, 64<<10)
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(raw, &state, json.RejectUnknownMembers(true)); err != nil || state.Routes == nil {
		return state, storage.ErrCorrupt
	}
	valid := func(prefix netip.Prefix) bool { return service.IPv4.IsValid() && !prefix.Overlaps(service.IPv4) }
	for _, routes := range []*[]node.IPv4Route{&state.Routes, &state.Previous} {
		prepared, err := node.PrepareIPv4Routes(*routes)
		if err != nil || slices.ContainsFunc(prepared, func(r node.IPv4Route) bool { return !valid(r.Prefix) }) {
			return state, storage.ErrCorrupt
		}
		*routes = prepared
	}
	if state.Changing.IsValid() {
		unchanged := func(routes []node.IPv4Route) []node.IPv4Route {
			return slices.DeleteFunc(slices.Clone(routes), func(r node.IPv4Route) bool { return r.Prefix == state.Changing })
		}
		if slices.Equal(state.Routes, state.Previous) || !slices.Equal(unchanged(state.Routes), unchanged(state.Previous)) {
			return state, storage.ErrCorrupt
		}
	} else if len(state.Previous) != 0 {
		return state, storage.ErrCorrupt
	}
	return state, nil
}

func (d *Daemon) saveIPv4Routes(state ipv4RouteState) error {
	if state.Routes == nil {
		state.Routes = []node.IPv4Route{}
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return storage.ReplaceFile(d.files, ipv4RoutesFile, raw)
}

func (s ipv4RouteState) network(c netpolicy.Config) (netpolicy.Config, netpolicy.Config) {
	c.IPv4Routes = make([]netip.Prefix, len(s.Routes))
	for i, r := range s.Routes {
		c.IPv4Routes[i] = r.Prefix
	}
	staged := c
	staged.ChangingIPv4Route = s.Changing
	staged.HeldIPv4 = (node.IPv4RouteChange{Before: s.Previous, After: s.Routes, Prefix: s.Changing}).Scope()
	return c, staged
}

func coveredTransportIPv4(p *rostersync.Policy, current []netip.Addr, routes []node.IPv4Route) []netip.Addr {
	if p == nil || len(routes) == 0 {
		return nil
	}
	var addresses []netip.Addr
	add := func(addr netip.Addr) {
		if addr.Is4() && slices.ContainsFunc(routes, func(r node.IPv4Route) bool { return r.Prefix.Contains(addr) }) {
			addresses = append(addresses, addr)
		}
	}
	for _, addr := range current {
		add(addr)
	}
	for _, dial := range p.View.Dial {
		for _, ep := range dial.Endpoints {
			for _, remote := range ep.Addresses {
				add(remote.Addr().Unmap())
			}
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses)
}

// keepConnections compares the effective bindings, including a shorter
// prefix that takes over after removal. Unrelated conntrack stays intact.
func (s ipv4RouteState) keepConnections(change rostersync.PolicyChange, oldExit, newExit connectionExits) func(netip.Addr, uint8) bool {
	before, after := s.Routes, s.Routes
	if s.Changing.IsValid() {
		before = s.Previous
	} else if oldExit == newExit && change.Before == change.After {
		return nil
	}
	if change.Before == nil && (s.Changing.IsValid() || oldExit != newExit) {
		change.Before = change.After
	}
	if len(before) == 0 && len(after) == 0 && oldExit == (connectionExits{}) || change.Before == nil {
		return nil
	}
	type exitGrant struct {
		identity roster.Identity
		ipv6     bool
	}
	grants := func(p *rostersync.Policy) (allowed [256]exitGrant) {
		if p != nil {
			var exits [256]bool
			for _, g := range p.View.Outbound {
				exits[g.Node.NodeID] = g.Rights.Exit
			}
			for _, peer := range p.View.Peers {
				if exits[peer.Identity.NodeID] {
					allowed[peer.Identity.NodeID] = exitGrant{identity: peer.Identity, ipv6: peer.ExitIPv6}
				}
			}
		}
		return allowed
	}
	oldGrants, newGrants := grants(change.Before), grants(change.After)
	lookup := func(routes []node.IPv4Route, allowed *[256]exitGrant, exit roster.NodeRef, addr netip.Addr) roster.Identity {
		if addr.Is4() {
			for _, r := range routes {
				if r.Prefix.Contains(addr) {
					exit = r.Via
					break
				}
			}
		}
		grant := allowed[exit.NodeID]
		if grant.identity.Ref() != exit || addr.Is6() && !grant.ipv6 {
			return roster.Identity{}
		}
		return grant.identity
	}
	return func(addr netip.Addr, protocol uint8) bool {
		oldDefault, newDefault := oldExit.defaultExit, newExit.defaultExit
		if protocol == unix.IPPROTO_TCP {
			oldDefault, newDefault = oldExit.tcp, newExit.tcp
		}
		old := lookup(before, &oldGrants, oldDefault, addr)
		return old.NodeID != 0 && old == lookup(after, &newGrants, newDefault, addr)
	}
}
