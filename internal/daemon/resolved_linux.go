package daemon

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"tam/internal/node"
	"tam/internal/proxy"
	"tam/internal/roster"
)

const (
	resolvedName     = "org.freedesktop.resolve1"
	resolvedPath     = "/org/freedesktop/resolve1"
	resolvedManager  = resolvedName + ".Manager."
	resolvedInterval = 10 * time.Second
	resolvedDeadline = 2 * time.Second
	resolvedStub     = "127.0.0.53"
)

type resolverState uint8

const (
	resolverStarting resolverState = iota
	resolverManual
	resolverDisabled
	resolverUnavailable
	resolverConflict
	resolverSetupFailed
	resolverProbeFailed
	resolverReady
)

var resolverStates = [...]string{"pending", "manual", "disabled", "resolved_unavailable", "domain_conflict", "setup_failed", "probe_failed", "ready"}
var errResolvedConflict = errors.New("another resolver configuration conflicts with the mesh DNS link")

type resolvedTarget struct {
	server  netip.Addr
	alias   string
	self4   netip.Addr
	reverse [2]string // Mesh IPv4 /24 and IPv6 /48 reverse zones without the root dot.
	// Borrowed from the immutable policy for DNS scopes and cache invalidation.
	names   []roster.Name
	aliases []roster.DNSAlias
	vpn     bool
	remote  netip.AddrPort // A changed DNS exit requires flushing the stub's cache.
}

type resolvedResult struct {
	target *resolvedTarget
	state  resolverState
}

type resolvedVerification struct {
	target  *resolvedTarget
	owner   string // A new resolved process owns a different bus name.
	flushed bool
	probed  bool
	managed resolvedManaged
}

// Track writes on this link across reconciliations, including partial
// configuration failures. Only anchors added by tam can be removed by it.
type resolvedManaged struct {
	domains []resolvedDomain
	anchors []string
}

// Only the worker talks to D-Bus. Link changes and DNS probes never wait in
// the daemon's packet loop. The TUN link owns the settings until it closes.
// When disabled (--no-system-dns), index is still retained for local DNS
// sockets while systemd-resolved management stays inactive.
type resolvedRuntime struct {
	name     string
	index    int
	disabled bool
	changed  chan struct{}
	checked  chan struct{}
	target   atomic.Pointer[resolvedTarget]
	result   atomic.Pointer[resolvedResult]
}

func (r *resolvedRuntime) status() string {
	if r.disabled {
		return resolverStates[resolverDisabled]
	}
	if result := r.result.Load(); result != nil && result.target == r.target.Load() {
		return resolverStates[result.state]
	}
	return resolverStates[resolverStarting]
}

func (r *resolvedRuntime) update(policy *node.Policy, server netip.Addr, vpn bool, remote netip.AddrPort) {
	if r.disabled {
		return
	}
	reverse := meshReverseZones(policy.Service)
	if old := r.target.Load(); old != nil {
		if old.vpn == vpn && old.remote == remote && old.reverse == reverse && slices.Equal(old.names, policy.View.Names) &&
			slices.Equal(old.aliases, policy.DNSAliases()) {
			return
		}
		// The first working listener stays bound for the life of this link.
		server = old.server
	}
	self := policy.View.Self
	v4, _ := policy.Service.Address(self.Identity.NodeID, false, false)
	alias := "node-" + strconv.Itoa(int(self.Identity.NodeID)) + ".tam."
	r.target.Store(&resolvedTarget{server: server, alias: alias, self4: v4, reverse: reverse, names: policy.View.Names, aliases: policy.DNSAliases(), vpn: vpn, remote: remote})
	r.wake()
}

func (r *resolvedRuntime) refresh() {
	if r.disabled {
		return
	}
	for current := r.target.Load(); current != nil; current = r.target.Load() {
		next := *current
		if r.target.CompareAndSwap(current, &next) {
			r.wake()
			return
		}
	}
}

func (r *resolvedRuntime) wake() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *resolvedRuntime) run(ctx context.Context) {
	timer := time.NewTimer(resolvedInterval)
	timer.Stop()
	defer timer.Stop()
	var verified resolvedVerification
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.changed:
		case <-timer.C:
		}
		target := r.target.Load()
		query, cancel := context.WithTimeout(ctx, resolvedDeadline)
		state := r.reconcile(query, target, &verified)
		cancel()
		r.result.Store(&resolvedResult{target: target, state: state})
		select {
		case r.checked <- struct{}{}:
		default:
		}
		if state != resolverReady && state != resolverProbeFailed && state != resolverConflict {
			verified.target = nil
		}
		timer.Reset(resolvedInterval)
	}
}

func (r *resolvedRuntime) reconcile(ctx context.Context, target *resolvedTarget, verified *resolvedVerification) resolverState {
	if !usesResolvedStub() {
		return resolverManual
	}
	if !r.ownsAddress(target.server) {
		return resolverSetupFailed
	}
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return resolverUnavailable
	}
	defer bus.Close()
	var owner string
	if bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, resolvedName).Store(&owner) != nil {
		return resolverUnavailable
	}
	if verified.owner != owner {
		*verified = resolvedVerification{owner: owner}
	}
	manager := bus.Object(owner, resolvedPath)
	changed, err := configureResolvedLink(ctx, bus, manager, owner, int32(r.index), target, &verified.managed)
	conflict := errors.Is(err, errResolvedConflict)
	if err != nil && !conflict {
		return resolverSetupFailed
	}
	if changed && !r.ownsAddress(target.server) {
		return resolverSetupFailed
	}
	if changed || verified.target != target {
		verified.target, verified.flushed, verified.probed = target, false, false
	}
	if !verified.flushed {
		if manager.CallWithContext(ctx, resolvedManager+"FlushCaches", dbus.FlagNoAutoStart).Err != nil {
			return resolverSetupFailed
		}
		verified.flushed = true
	}
	if conflict {
		verified.probed = false
		return resolverConflict
	}
	if !verified.probed {
		// A fresh name exercises the stub and the live catalog. Pin the
		// socket to the stub even if resolv.conf changes during the probe.
		resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, resolvedStub+":53")
		}}
		ips, err := resolver.LookupNetIP(ctx, "ip4", "probe-"+rand.Text()+"."+target.alias)
		if err != nil || len(ips) != 1 || ips[0] != target.self4 {
			return resolverProbeFailed
		}
		verified.probed = true
	}
	return resolverReady
}

func usesResolvedStub() bool {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	found := false
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if fields[1] != resolvedStub {
			return false
		}
		found = true
	}
	return found && scanner.Err() == nil
}

func (r *resolvedRuntime) ownsAddress(want netip.Addr) bool {
	iface, err := net.InterfaceByName(r.name)
	if err != nil || iface.Index != r.index || iface.Flags&net.FlagUp == 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err == nil && p.Addr() == want {
			return true
		}
	}
	return false
}

type resolvedDomain struct {
	Name      string
	RouteOnly bool
}

type resolvedLinkDomain struct {
	Index     int32
	Name      string
	RouteOnly bool
}

type resolvedServer struct {
	Family  int32
	Address []byte
}

type resolvedExtendedServer struct {
	Family     int32
	Address    []byte
	Port       uint16
	ServerName string
}

type resolvedLink struct {
	Domains      []resolvedDomain
	Servers      []resolvedExtendedServer
	DefaultRoute bool
	Anchors      []string
	TLS          string
}

func readResolvedLink(ctx context.Context, link dbus.BusObject) (resolvedLink, error) {
	var state resolvedLink
	var props map[string]dbus.Variant
	if err := link.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart, resolvedName+".Link").Store(&props); err != nil {
		return state, err
	}
	for _, property := range []struct {
		name string
		dst  any
	}{{"Domains", &state.Domains}, {"DNSEx", &state.Servers}, {"DefaultRoute", &state.DefaultRoute},
		{"DNSSECNegativeTrustAnchors", &state.Anchors}, {"DNSOverTLS", &state.TLS}} {
		value, ok := props[property.name]
		if !ok {
			return state, errors.New("systemd-resolved link property is missing: " + property.name)
		}
		if err := dbus.Store([]any{value.Value()}, property.dst); err != nil {
			return state, err
		}
	}
	return state, nil
}

func resolvedDomainConflicts(domains []resolvedLinkDomain, index int32, target *resolvedTarget) (meshOrVPN, shadowed bool, contested []string) {
	addContested := func(name string) {
		if !slices.Contains(contested, name) {
			contested = append(contested, name)
		}
	}
	for _, domain := range domains {
		if domain.Index == index {
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(domain.Name), ".")
		// Split DNS domains claim only matching names. A second root domain
		// competes with tam for every ordinary VPN lookup.
		if proxy.InDNSZone(domain.Name, "tam") || target.vpn && name == "" {
			meshOrVPN = true
			continue
		}
		for _, zone := range target.reverse {
			if zone == "" {
				continue
			}
			if name == zone {
				addContested(zone)
			} else if proxy.InDNSZone(domain.Name, zone) {
				// Another link's narrower route shadows only that subtree under
				// systemd-resolved's longest-match routing; report the conflict
				// while keeping the parent reverse zone for all other mesh IPs.
				shadowed = true
			}
		}
		if slices.ContainsFunc(target.aliases, func(alias roster.DNSAlias) bool { return name == alias.Name }) {
			addContested(name)
		}
	}
	return meshOrVPN, shadowed, contested
}

func resolvedMeshDomains(target *resolvedTarget) []resolvedDomain {
	domains := make([]resolvedDomain, 0, 1+len(target.reverse)+len(target.aliases))
	add := func(name string) {
		d := resolvedDomain{Name: name, RouteOnly: true}
		if name != "" && !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	add("tam")
	for _, zone := range target.reverse {
		add(zone)
	}
	for _, alias := range target.aliases {
		add(alias.Name)
	}
	return domains
}

func configureResolvedLink(ctx context.Context, bus *dbus.Conn, manager dbus.BusObject, owner string, index int32,
	target *resolvedTarget, managed *resolvedManaged) (bool, error) {
	var domains []resolvedLinkDomain
	if err := manager.CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart,
		resolvedName+".Manager", "Domains").Store(&domains); err != nil {
		return false, err
	}
	meshOrVPNConflict, shadowedReverse, contestedDomains := resolvedDomainConflicts(domains, index, target)
	var path dbus.ObjectPath
	if err := manager.CallWithContext(ctx, resolvedManager+"GetLink", dbus.FlagNoAutoStart, index).Store(&path); err != nil {
		return false, err
	}
	link := bus.Object(owner, path)
	state, err := readResolvedLink(ctx, link)
	if err != nil {
		return false, err
	}

	meshDomains := resolvedMeshDomains(target)
	vpnDomains := append(meshDomains[:len(meshDomains):len(meshDomains)], resolvedDomain{Name: ".", RouteOnly: true})
	wantedDomains := meshDomains
	if target.vpn {
		wantedDomains = vpnDomains
	}
	addr := target.server
	family := int32(unix.AF_INET)
	if addr.Is6() {
		family = unix.AF_INET6
	}
	wantedServer := func(servers []resolvedExtendedServer) bool {
		return len(servers) == 1 && servers[0].Family == family &&
			(servers[0].Port == 0 || servers[0].Port == 53) && servers[0].ServerName == "" && slices.Equal(servers[0].Address, addr.AsSlice())
	}
	for _, domain := range state.Domains {
		if !slices.Contains(vpnDomains, domain) && !slices.Contains(managed.domains, domain) {
			return false, errResolvedConflict
		}
	}
	if len(state.Servers) != 0 && !wantedServer(state.Servers) {
		return false, errResolvedConflict
	}
	set := func(method string, value any) error {
		return manager.CallWithContext(ctx, resolvedManager+method, dbus.FlagNoAutoStart, index, value).Err
	}
	var result error
	if len(contestedDomains) != 0 {
		// Keep serving independently routed names when an alias or reverse zone is contested.
		wantedDomains = slices.DeleteFunc(slices.Clone(wantedDomains), func(domain resolvedDomain) bool {
			return slices.Contains(contestedDomains, domain.Name)
		})
		result = errResolvedConflict
	}
	if shadowedReverse {
		result = errResolvedConflict
	}
	if meshOrVPNConflict {
		// Removing a scope is safe during a conflict. In particular, turning
		// the VPN off must relinquish the default DNS route.
		requested := wantedDomains
		wantedDomains = slices.DeleteFunc(slices.Clone(state.Domains), func(domain resolvedDomain) bool {
			return !slices.Contains(requested, domain)
		})
	}
	managed.anchors = slices.DeleteFunc(managed.anchors, func(name string) bool { return !slices.Contains(state.Anchors, name) })
	wantedAnchors, ownedAnchors := resolvedAnchors(state.Anchors, managed.anchors, wantedDomains)
	changed := false
	// A domain update can change resolved's implicit default-route decision.
	if !meshOrVPNConflict && (state.DefaultRoute || !slices.Equal(state.Domains, wantedDomains)) {
		if err := set("SetLinkDefaultRoute", false); err != nil {
			return false, err
		}
		changed = true
	}
	// Publish the explicitly routed domains before attaching their DNS server.
	if !slices.Equal(state.Domains, wantedDomains) {
		if err := set("SetLinkDomains", wantedDomains); err != nil {
			// The resolver may have applied the write before a timeout.
			managed.domains = append(slices.Clone(state.Domains), wantedDomains...)
			return false, err
		}
		changed = true
	}
	managed.domains = wantedDomains
	if !slices.Equal(state.Anchors, wantedAnchors) {
		if err := set("SetLinkDNSSECNegativeTrustAnchors", wantedAnchors); err != nil {
			// Retain ownership of old and attempted anchors until readback.
			for _, name := range ownedAnchors {
				if !slices.Contains(managed.anchors, name) {
					managed.anchors = append(managed.anchors, name)
				}
			}
			return false, err
		}
		changed = true
	}
	managed.anchors = ownedAnchors
	if meshOrVPNConflict {
		return changed, errResolvedConflict
	}
	if state.TLS != "no" {
		if err := set("SetLinkDNSOverTLS", "no"); err != nil {
			return false, err
		}
		changed = true
	}
	if !wantedServer(state.Servers) {
		if err := set("SetLinkDNS", []resolvedServer{{family, addr.AsSlice()}}); err != nil {
			return false, err
		}
		changed = true
	}
	if !changed {
		return false, result
	}
	state, err = readResolvedLink(ctx, link)
	if err != nil {
		return false, err
	}
	if !slices.Equal(state.Domains, wantedDomains) || !wantedServer(state.Servers) || state.DefaultRoute ||
		state.TLS != "no" || len(state.Anchors) != len(wantedAnchors) {
		return false, errors.New("systemd-resolved did not retain the mesh DNS settings")
	}
	for _, anchor := range wantedAnchors {
		if !slices.Contains(state.Anchors, anchor) {
			return false, errors.New("systemd-resolved did not retain the DNSSEC trust anchors")
		}
	}
	return true, result
}

func resolvedAnchors(current, previouslyOwned []string, domains []resolvedDomain) (wanted, owned []string) {
	wanted = slices.DeleteFunc(slices.Clone(current), func(name string) bool {
		return slices.Contains(previouslyOwned, name) && !slices.Contains(domains, resolvedDomain{Name: name, RouteOnly: true})
	})
	for _, domain := range domains {
		if domain.Name == "." {
			continue
		}
		if !slices.Contains(wanted, domain.Name) {
			wanted = append(wanted, domain.Name)
			owned = append(owned, domain.Name)
		} else if slices.Contains(previouslyOwned, domain.Name) {
			owned = append(owned, domain.Name)
		}
	}
	return wanted, owned
}
