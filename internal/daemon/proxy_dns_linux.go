package daemon

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"tam/internal/netpolicy"
	"tam/internal/rostersync"
)

const (
	maxProxyDNS        = 3
	resolvConf         = "/etc/resolv.conf"
	resolvedUplinkFile = "/run/systemd/resolve/resolv.conf"
)

type proxyDNSServers struct {
	addresses []netip.AddrPort
	ctx       context.Context
	cancel    context.CancelFunc
}

type proxyDNSChoice struct {
	addresses  []netip.AddrPort
	warning    string
	restricted bool // A verified DNS scope prevents using the flattened list.
	fallback   bool
}

type proxyDNSPolicy struct {
	config      netpolicy.Config
	policy      *rostersync.Policy
	fingerprint [32]byte
}

func (p *proxyDNSPolicy) enabled() bool {
	return p.policy != nil && needsLocalUpstream(p.config)
}

func needsLocalUpstream(c netpolicy.Config) bool {
	return c.DNS && !c.VPN || c.ProxyExit || c.ProxyLAN
}

type proxyDNSRuntime struct {
	// The policy lock protects the desired choice and the last verified
	// configuration. Only publish addresses once the filter allows them.
	choice    proxyDNSChoice
	installed proxyDNSPolicy
	active    atomic.Pointer[proxyDNSServers]
	warning   atomic.Pointer[string]
	changed   chan struct{}
}

func (r *proxyDNSRuntime) wake() {
	select {
	case r.changed <- struct{}{}:
	default:
	}
}

func (r *proxyDNSRuntime) publish(ctx context.Context, addresses []netip.AddrPort) {
	old := r.active.Load()
	if old == nil && len(addresses) == 0 || old != nil && slices.Equal(old.addresses, addresses) {
		return
	}
	if old != nil {
		old.cancel()
	}
	if len(addresses) == 0 {
		r.active.Store(nil)
		return
	}
	query, cancel := context.WithCancel(ctx)
	r.active.Store(&proxyDNSServers{addresses: addresses, ctx: query, cancel: cancel})
}

func (r *proxyDNSRuntime) report(warning string) {
	if old := r.warning.Load(); old != nil && *old == warning || old == nil && warning == "" {
		return
	}
	r.warning.Store(&warning)
	if warning != "" {
		slog.Warn("DNS upstream", "warning", warning)
	}
}

func (d *Daemon) watchProxyDNS(ctx context.Context) {
	ticker := time.NewTicker(resolvedInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-d.proxyDNS.changed:
		}
		d.policyMu.Lock()
		enabled := d.proxyDNS.installed.enabled()
		d.policyMu.Unlock()
		if enabled {
			query, cancel := context.WithTimeout(ctx, resolvedDeadline)
			choice := systemProxyDNS(query, d.tunIndex)
			cancel()
			d.refreshProxyDNS(ctx, choice)
		}
	}
}

func (d *Daemon) refreshProxyDNS(ctx context.Context, choice proxyDNSChoice) {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	r := &d.proxyDNS
	warning := choice.warning
	if choice.fallback && r.choice.restricted {
		// A temporary bus failure cannot make previously excluded servers
		// eligible. Reuse the last scoped choice until resolved recovers.
		choice = r.choice
		warning = strings.TrimSpace("Unable to verify systemd-resolved settings; keeping the last verified DNS selection. " + choice.warning)
	}
	r.choice = choice
	current := &r.installed
	if ctx.Err() != nil || !current.enabled() {
		return
	}
	next := proxyDNSOutsideMesh(choice.addresses, current.config.Service.IPv4)
	unchanged := slices.Equal(next, current.config.ProxyDNS)
	if unchanged && (len(next) == 0 || r.active.Load() != nil) {
		r.report(warning)
		return
	}
	if !current.config.ProxyExit && !current.config.ProxyLAN {
		// Direct local DNS uses ordinary sockets. Only marked proxy/exit
		// sockets need the upstream list installed in nftables.
		current.config.ProxyDNS = next
		r.publish(ctx, next)
		r.report(warning)
		return
	}
	// An interrupted route edit or a lost filter takes precedence. Its next
	// policy application will include the newly selected DNS servers.
	r.publish(ctx, nil)
	query, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	actual, err := netpolicy.Fingerprint(query, 0)
	if err == nil && (actual != current.fingerprint || d.filterFingerprint != current.fingerprint || d.exitBudgetDirty) {
		err = netpolicy.ErrChanged
	}
	if err == nil && !unchanged {
		err = d.applyProxyDNS(query, next)
	}
	if err != nil {
		r.report("Unable to publish new DNS servers: " + err.Error())
		return
	}
	r.publish(ctx, next)
	r.report(warning)
}

func (d *Daemon) applyProxyDNS(ctx context.Context, addresses []netip.AddrPort) error {
	current := &d.proxyDNS.installed
	config := current.config
	config.ProxyDNS = addresses
	generation, err := netpolicy.Apply(ctx, config, current.policy)
	if err != nil {
		return err
	}
	fingerprint, err := netpolicy.Fingerprint(ctx, generation)
	if err != nil {
		return err
	}
	d.filterFingerprint = fingerprint
	current.config, current.fingerprint = config, fingerprint
	return nil
}

func proxyDNSOutsideMesh(upstreams []netip.AddrPort, mesh netip.Prefix) []netip.AddrPort {
	return slices.DeleteFunc(slices.Clone(upstreams), func(upstream netip.AddrPort) bool {
		return mesh.Contains(upstream.Addr())
	})
}

func systemProxyDNS(ctx context.Context, meshIndex int) proxyDNSChoice {
	direct, stub := readProxyDNS(resolvConf)
	if len(direct) != 0 && !stub && !usesResolvedUplinks(resolvConf, resolvedUplinkFile) {
		return proxyDNSChoice{addresses: direct}
	}
	if choice, err := resolvedProxyDNS(ctx, int32(meshIndex)); err == nil {
		return choice
	}
	if len(direct) == 0 {
		direct, _ = readProxyDNS(resolvedUplinkFile)
	}
	if len(direct) != 0 {
		return proxyDNSChoice{addresses: direct, fallback: true,
			warning: "Using DNS addresses from resolv.conf; unable to verify systemd-resolved routing or TLS settings."}
	}
	return proxyDNSChoice{fallback: true}
}

// resolved's uplink file lists addresses but loses routing and TLS settings.
// It can appear at resolv.conf through a symlink or a bind mount.
func usesResolvedUplinks(system, generated string) bool {
	actual, err := os.Stat(system)
	if err != nil {
		return false
	}
	uplink, err := os.Stat(generated)
	return err == nil && os.SameFile(actual, uplink)
}

func readProxyDNS(path string) (servers []netip.AddrPort, resolved bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		resolved = resolved || fields[1] == resolvedStub || fields[1] == "127.0.0.54"
		if usableProxyDNS(addr) {
			servers = appendProxyDNS(servers, netip.AddrPortFrom(addr, 53))
		}
	}
	return servers, resolved
}

func usableProxyDNS(addr netip.Addr) bool {
	return addr.Is4() && !addr.IsLoopback() && !addr.IsUnspecified() && !addr.IsMulticast() &&
		addr != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func appendProxyDNS(servers []netip.AddrPort, addr netip.AddrPort) []netip.AddrPort {
	if len(servers) < maxProxyDNS && !slices.Contains(servers, addr) {
		return append(servers, addr)
	}
	return servers
}

type resolvedDNSServer struct {
	Index      int32
	Family     int32
	Address    []byte
	Port       uint16
	ServerName string
}

type resolvedDNSScope struct {
	index        int32
	tls          string
	defaultRoute bool
	routeOnly    bool
	root         bool
	servers      []netip.AddrPort
}

func resolvedProxyDNS(ctx context.Context, meshIndex int32) (proxyDNSChoice, error) {
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return proxyDNSChoice{}, err
	}
	defer bus.Close()
	var owner string
	if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, resolvedName).Store(&owner); err != nil {
		return proxyDNSChoice{}, err
	}
	manager := bus.Object(owner, resolvedPath)
	var properties map[string]dbus.Variant
	getAll := "org.freedesktop.DBus.Properties.GetAll"
	if err := manager.CallWithContext(ctx, getAll, dbus.FlagNoAutoStart, resolvedName+".Manager").Store(&properties); err != nil {
		return proxyDNSChoice{}, err
	}
	var tls string
	var dns []resolvedDNSServer
	var domains []resolvedLinkDomain
	decode := func(props map[string]dbus.Variant, name string, dst any) error {
		v, ok := props[name]
		if !ok {
			return fmt.Errorf("systemd-resolved property %s is missing", name)
		}
		return dbus.Store([]any{v.Value()}, dst)
	}
	incomplete := decode(properties, "DNSOverTLS", &tls) != nil
	if err := decode(properties, "DNSEx", &dns); err != nil {
		if tls == "yes" {
			return proxyDNSChoice{restricted: true, warning: "System DNS requires DNS-over-TLS. Set --proxy-dns to use a separate plain DNS server."}, nil
		}
		return proxyDNSChoice{}, err
	}
	if decode(properties, "Domains", &domains) != nil {
		incomplete = true
	}

	var scopes []resolvedDNSScope
	scopeByIndex := make(map[int32]int)
	for _, server := range dns {
		if server.Index == meshIndex {
			continue
		}
		i, ok := scopeByIndex[server.Index]
		if !ok {
			i = len(scopes)
			scopeByIndex[server.Index] = i
			scopes = append(scopes, resolvedDNSScope{index: server.Index, tls: tls, defaultRoute: server.Index == 0})
		}
		addr, ok := netip.AddrFromSlice(server.Address)
		if ok && server.Family == unix.AF_INET && usableProxyDNS(addr) {
			port := server.Port
			if port == 0 {
				port = 53
			}
			scope := &scopes[i]
			scope.servers = append(scope.servers, netip.AddrPortFrom(addr, port))
		}
	}
	var split bool
	for _, domain := range domains {
		if i, ok := scopeByIndex[domain.Index]; ok {
			if domain.Name == "." {
				scopes[i].root = true
			} else {
				split = true
				scopes[i].routeOnly = scopes[i].routeOnly || domain.RouteOnly
			}
		}
	}
	for i := range scopes {
		s := &scopes[i]
		if s.index == 0 {
			continue
		}
		var path dbus.ObjectPath
		var linkProps map[string]dbus.Variant
		var linkTLS string
		if manager.CallWithContext(ctx, resolvedManager+"GetLink", dbus.FlagNoAutoStart, s.index).Store(&path) == nil {
			_ = bus.Object(owner, path).CallWithContext(ctx, getAll, dbus.FlagNoAutoStart, resolvedName+".Link").Store(&linkProps)
		}
		if decode(linkProps, "DefaultRoute", &s.defaultRoute) != nil {
			s.defaultRoute = !s.routeOnly
			incomplete = true
		}
		if decode(linkProps, "DNSOverTLS", &linkTLS) != nil {
			incomplete = true
			continue
		}
		if linkTLS != "" {
			s.tls = linkTLS
		}
	}
	choice := chooseResolvedProxyDNS(scopes, split, incomplete)
	return choice, nil
}

func chooseResolvedProxyDNS(scopes []resolvedDNSScope, split, incomplete bool) proxyDNSChoice {
	root := slices.ContainsFunc(scopes, func(s resolvedDNSScope) bool { return s.root })
	strict := make(map[netip.AddrPort]bool)
	for _, s := range scopes {
		if s.tls == "yes" {
			for _, server := range s.servers {
				strict[server] = true
			}
		}
	}
	var choice proxyDNSChoice
	var tlsSkipped, opportunistic bool
	for _, s := range scopes {
		if root && !s.root || !root && !s.defaultRoute {
			continue
		}
		if s.tls == "yes" {
			tlsSkipped = true
			continue
		}
		opportunistic = opportunistic || s.tls == "opportunistic"
		for _, server := range s.servers {
			// Outgoing sockets use the system route to the address. A duplicate
			// in a plain scope cannot guarantee which link will carry it.
			if strict[server] {
				tlsSkipped = true
				continue
			}
			choice.addresses = appendProxyDNS(choice.addresses, server)
		}
	}
	var warnings []string
	if tlsSkipped {
		warnings = append(warnings, "Skipped system DNS servers that require DNS-over-TLS.")
	}
	if opportunistic {
		warnings = append(warnings, "Tam sends plain DNS to servers configured for opportunistic DNS-over-TLS.")
	}
	if split && len(choice.addresses) == 0 {
		warnings = append(warnings, "System DNS has separate routes for some domains.")
	}
	if incomplete {
		warnings = append(warnings, "Unable to verify all systemd-resolved settings.")
	}
	if len(choice.addresses) == 0 && len(warnings) != 0 {
		warnings = append(warnings, "Set --proxy-dns to use a separate plain DNS server.")
	}
	choice.warning = strings.Join(warnings, " ")
	choice.restricted = split || root || tlsSkipped
	return choice
}
