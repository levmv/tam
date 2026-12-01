package netpolicy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	nl "github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"tam/internal/linuxio"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

func nftConnection(ctx context.Context) (*nft.Conn, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var socket *nl.Conn
	c, err := nft.New(nft.AsLasting(), nft.WithSockOptions(func(s *nl.Conn) error {
		socket = s
		if err := s.SetDeadline(time.Now().Add(requestTimeout(ctx))); err != nil {
			return err
		}
		// Raise private buffer ceilings without changing host sysctls. Nested
		// user namespaces may only request the ordinary, kernel-capped sizes.
		raw, err := s.SyscallConn()
		if err != nil {
			return err
		}
		var optionErr error
		err = raw.Control(func(fd uintptr) {
			optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 32<<20)
			if errors.Is(optionErr, unix.EPERM) {
				optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 32<<20)
			}
			if optionErr == nil {
				optionErr = setSocketReceiveBuffer(int(fd), 4<<20)
			}
		})
		if err != nil {
			return err
		}
		return optionErr
	}))
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	return c, func() { stop(); _ = c.CloseLasting() }, nil
}

func ownerSet(c Config) string { return fmt.Sprintf("owner_%x_%s", c.Service.NetID[:], c.Interface) }
func ownTable(c *nft.Conn) (*nft.Table, error) {
	table, err := c.ListTableOfFamily(Table, nft.TableFamilyINet)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	return table, err
}

// FilterGeneration is the generation expected after our batch commits. A
// zero value lets Fingerprint read the current state without a generation check.
type FilterGeneration uint32

// Apply replaces the access policy atomically. Its generation is checked by
// Fingerprint before the daemon accepts the readback as its baseline.
func Apply(ctx context.Context, c Config, p *rostersync.Policy) (FilterGeneration, error) {
	return applyPolicy(ctx, c, p, false)
}

// InstallBootGuard protects the saved destinations without a TUN or active
// access policy. A retry preserves a table left by a previous daemon.
func InstallBootGuard(ctx context.Context, c Config) error {
	if err := Validate(c, nil); err != nil {
		return err
	}
	connection, closeConn, err := nftConnection(ctx)
	if err != nil {
		return err
	}
	defer closeConn()
	old, err := ownTable(connection)
	if err != nil {
		return err
	}
	if old != nil {
		return checkOwner(connection, old, c)
	}
	table := connection.CreateTable(&nft.Table{Family: nft.TableFamilyINet, Name: Table})
	if err := program(connection, table, c, nil, exitBudgetState{}); err != nil {
		return err
	}
	return connection.Flush()
}

// RebuildExitBudget discards admission state after an external budget edit.
func RebuildExitBudget(ctx context.Context, c Config, p *rostersync.Policy) (FilterGeneration, error) {
	return applyPolicy(ctx, c, p, true)
}

var (
	errExitBudgetReset = errors.New("exit budget state needs to be rebuilt")
	errFilterOwner     = kernelConflict("nftables table inet %s does not match this tam network and interface", Table)
)

func applyPolicy(ctx context.Context, c Config, p *rostersync.Policy, resetBudget bool) (FilterGeneration, error) {
	if err := Validate(c, p); err != nil {
		return 0, err
	}
	if p == nil || !c.IPv4Exit && !c.IPv6Exit && !c.ProxyExit {
		c.ExitBudget = ExitBudget{}
	}
	if !resetBudget || c.ExitBudget == (ExitBudget{}) {
		generation, err := applyFilters(ctx, c, p, false)
		if err != errExitBudgetReset {
			return generation, err
		}
	}
	// When counters are lost, an admitted flow could otherwise bypass the
	// fresh connection limits. Close exit before removing stale admissions.
	// A failed cleanup leaves exit closed, so retries start in the same state.
	blocked := c
	blocked.IPv4Exit, blocked.IPv6Exit, blocked.ProxyExit, blocked.ExitBudget = false, false, false, ExitBudget{}
	if _, err := applyFilters(ctx, blocked, p, false); err != nil {
		return 0, err
	}
	if err := cleanupExitAdmissions(ctx, c); err != nil {
		return 0, err
	}
	return applyFilters(ctx, c, p, true)
}

func applyFilters(ctx context.Context, c Config, p *rostersync.Policy, createBudget bool) (FilterGeneration, error) {
	connection, closeConn, err := nftConnection(ctx)
	if err != nil {
		return 0, err
	}
	defer closeConn()
	gen, err := connection.GetGen()
	if err != nil {
		return 0, err
	}
	table, budget, err := replacePolicy(connection, c)
	if err != nil {
		return 0, err
	}
	if c.ExitBudget != (ExitBudget{}) && !budget.keepAdmissions && !createBudget {
		return 0, errExitBudgetReset
	}
	if err := program(connection, table, c, p, budget); err != nil {
		return 0, err
	}
	if err := connection.Flush(); err != nil {
		if errors.Is(err, unix.EMSGSIZE) {
			return 0, fmt.Errorf("nftables transaction exceeds the netlink send limit: %w", err)
		}
		return 0, err
	}
	// Linux increments the generation once per commit and skips zero on wrap.
	return max(1, FilterGeneration(gen.ID)+1), nil
}

// replacePolicy removes the old access rules, reusing the owned table when it
// has the expected structure. The caller adds the new rules to the same batch.
func replacePolicy(connection *nft.Conn, c Config) (*nft.Table, exitBudgetState, error) {
	table := &nft.Table{Family: nft.TableFamilyINet, Name: Table}
	var budget exitBudgetState
	old, err := ownTable(connection)
	if err != nil {
		return nil, budget, err
	}
	if old == nil {
		return connection.AddTable(table), budget, nil
	}
	sets, err := connection.GetSets(old)
	if err != nil {
		return nil, budget, err
	}
	if !hasOwner(sets, c) {
		return nil, budget, errFilterOwner
	}
	chains, err := connection.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return nil, budget, err
	}
	chains = slices.DeleteFunc(chains, func(chain *nft.Chain) bool { return chain.Table.Name != Table })
	uses := len(chains) + len(sets)
	var objects []nft.Obj
	if c.ExitBudget != (ExitBudget{}) {
		if int(old.Use) > uses {
			objects, err = connection.GetNamedObjects(old)
		}
		if err == nil {
			uses += len(objects)
			budget = c.ExitBudget.existingBudget(table, sets, objects)
		}
	}
	// A table with unknown objects cannot be updated safely in place.
	if old.Flags != 0 || int(old.Use) != uses ||
		slices.ContainsFunc(sets, func(s *nft.Set) bool { return s.Anonymous }) {
		connection.DelTable(old)
		return connection.AddTable(table), exitBudgetState{}, nil
	}
	// Rules can reference sets and verdict maps can reference chains.
	for _, chain := range chains {
		connection.FlushChain(chain)
	}
	for _, set := range sets {
		if !slices.Contains(budget.sets, set.Name) {
			connection.DelSet(set)
		}
	}
	for _, chain := range chains {
		connection.DelChain(chain)
	}
	for _, object := range objects {
		named, ok := object.(*nft.NamedObj)
		if !ok || named.Type != nft.ObjTypeLimit || !slices.Contains(budget.objects, named.Name) {
			connection.DeleteObject(object)
		}
	}
	return table, budget, nil
}

func checkOwner(connection *nft.Conn, table *nft.Table, c Config) error {
	sets, err := connection.GetSets(table)
	if err != nil {
		return err
	}
	if !hasOwner(sets, c) {
		return errFilterOwner
	}
	return nil
}

func hasOwner(sets []*nft.Set, c Config) bool {
	owner := ownerSet(c)
	return slices.ContainsFunc(sets, func(s *nft.Set) bool { return s.Name == owner && s.Constant })
}

func addSet(c *nft.Conn, s *nft.Set, elements []nft.SetElement) error {
	if err := c.AddSet(s, nil); err != nil {
		return err
	}
	// Nested netlink attributes have 16-bit lengths. Chunk elements while
	// keeping all messages in the same atomic transaction.
	for len(elements) != 0 {
		count := min(len(elements), 512)
		if err := c.SetAddElements(s, elements[:count]); err != nil {
			return err
		}
		elements = elements[count:]
	}
	return nil
}

func program(connection *nft.Conn, table *nft.Table, c Config, p *rostersync.Policy, budget exitBudgetState) error {
	if err := addSet(connection, &nft.Set{Table: table, Name: ownerSet(c), KeyType: nft.TypeInteger, Constant: true}, nil); err != nil {
		return err
	}
	sets := collectSets(p)
	ports := make([]*nft.Set, len(sets.ports))
	for i, intervals := range sets.ports {
		s := &nft.Set{Table: table, Name: fmt.Sprintf("ports%d", i), KeyType: nft.TypeInetService, Interval: true, Constant: true}
		var values []nft.SetElement
		// Interval sets use half-open [start, end+1) bounds. Ports are validated
		// as 1..65535, so when v[1] == 65535 the uint16 wrap to 0 sorts the
		// IntervalEnd marker to key 0 at the front of the set, leaving the upper
		// interval open through 65535 as Linux nftables expects.
		for _, v := range intervals {
			values = append(values, nft.SetElement{Key: be16(v[0])}, nft.SetElement{Key: be16(v[1] + 1), IntervalEnd: true})
		}
		sort.Slice(values, func(i, j int) bool { return bytes.Compare(values[i].Key, values[j].Key) < 0 })
		if err := addSet(connection, s, values); err != nil {
			return err
		}
		ports[i] = s
	}
	var peers [2][]*nft.Set
	var echo [2][2]*nft.Set
	var dnsPeers [2][2]*nft.Set
	var dnsNodes [2][]uint8
	if p != nil && c.usesExitDNS() {
		for direction, grants := range [2][]roster.Grant{p.View.Inbound, p.View.Outbound} {
			if direction == 0 && !c.ProxyExit {
				continue
			}
			for _, g := range grants {
				if g.Rights.Exit {
					dnsNodes[direction] = append(dnsNodes[direction], g.Node.NodeID)
				}
			}
		}
	}
	b := ruleBuilder{connection: connection, table: table}
	exitPermit := verdict(expr.VerdictAccept)
	if c.ExitBudget != (ExitBudget{}) {
		limits, err := b.programExitBudget(c.ExitBudget, budget)
		if err != nil {
			return err
		}
		exitPermit = jump(limits.Name)
	}
	var exitClients, exitClients6 *nft.Set
	if (c.IPv4Exit || c.IPv6Exit) && p != nil && p.View.Self.Functions.Exit {
		var clients []uint8
		for _, grant := range p.View.Inbound {
			if grant.Rights.Exit {
				clients = append(clients, grant.Node.NodeID)
			}
		}
		if len(clients) != 0 {
			var err error
			if c.IPv4Exit {
				exitClients, err = b.exitSources(c.Service, false, clients)
				if err != nil {
					return err
				}
			}
			if c.IPv6Exit && p.View.Self.Functions.ExitIPv6 {
				exitClients6, err = b.exitSources(c.Service, true, clients)
				if err != nil {
					return err
				}
			}
		}
	}
	for family := range 2 {
		ipv6 := family == 1
		typ := nft.TypeIPAddr
		if ipv6 {
			typ = nft.TypeIP6Addr
		}
		// The view orders grants by node ID, so each list is a canonical key.
		// Rules with the same peers can reference the same immutable set.
		byNodes := make(map[string]*nft.Set)
		addressSet := func(nodes []uint8) (*nft.Set, error) {
			if len(nodes) == 0 {
				return nil, nil
			}
			key := string(nodes)
			if s := byNodes[key]; s != nil {
				return s, nil
			}
			s := &nft.Set{Table: table, Name: fmt.Sprintf("peers%d_%d", len(byNodes), family), KeyType: typ, Constant: true}
			values := make([]nft.SetElement, len(nodes))
			for i, id := range nodes {
				a, _ := c.Service.Address(id, ipv6, false)
				values[i] = nft.SetElement{Key: a.AsSlice()}
			}
			if err := addSet(connection, s, values); err != nil {
				return nil, err
			}
			byNodes[key] = s
			return s, nil
		}
		peers[family] = make([]*nft.Set, len(sets.groups))
		for i, g := range sets.groups {
			s, err := addressSet(g.nodes)
			if err != nil {
				return err
			}
			peers[family][i] = s
		}
		for direction, nodes := range sets.echo {
			s, err := addressSet(nodes)
			if err != nil {
				return err
			}
			echo[direction][family] = s
		}
		for direction, nodes := range dnsNodes {
			s, err := addressSet(nodes)
			if err != nil {
				return err
			}
			dnsPeers[direction][family] = s
		}
	}
	dnsInput, dnsOutput := dnsPeers[0][0] != nil, dnsPeers[1][0] != nil
	useBridges := p != nil && len(c.BridgePaths) != 0
	for direction, name := range []string{"in", "out"} {
		chain := b.chain(name+"_check", nil, 0)
		if p == nil {
			b.rule(chain, verdict(expr.VerdictDrop))
			continue
		}
		b.rule(chain, join(state(expr.CtStateBitINVALID), verdict(expr.VerdictDrop)))
		for _, protocol := range []byte{6, 17, 1, 58} {
			b.rule(chain, join(conntrackMark(AuthorizationMark), state(expr.CtStateBitESTABLISHED), metaByte(expr.MetaKeyL4PROTO, protocol), verdict(expr.VerdictAccept)))
		}
		for _, protocol := range []byte{1, 58} {
			b.rule(chain, join(conntrackMark(AuthorizationMark), state(expr.CtStateBitRELATED), metaByte(expr.MetaKeyL4PROTO, protocol), verdict(expr.VerdictAccept)))
		}
		if dnsInput || dnsOutput {
			b.rule(chain, join(conntrackMark(dnsAuthorizationMark), state(expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED),
				withoutDestinationNAT(), verdict(expr.VerdictAccept)))
		}
		for family := range 2 {
			ipv6 := family == 1
			self, _ := c.Service.Address(c.SelfID, ipv6, false)
			localAddress := address(ipv6, direction == 1, self)
			if direction == 1 && useBridges {
				// With bridges, the caller checks the source before entering
				// out_check. Forwarded packets have not been SNATed yet.
				localAddress = nil
			}
			for i, g := range sets.groups {
				if g.direction != name {
					continue
				}
				protocol := byte(6)
				if g.protocol == "udp" {
					protocol = 17
				}
				rule := join(
					ipFamily(ipv6), localAddress,
					loadAddress(ipv6, direction == 0), lookup(peers[family][i]),
					metaByte(expr.MetaKeyL4PROTO, protocol),
					payload(expr.PayloadBaseTransportHeader, 2, 2), lookup(ports[g.portSet]),
					state(expr.CtStateBitNEW),
				)
				if protocol == 6 {
					rule = join(rule, tcpOpening())
				}
				b.rule(chain, join(rule, authorize(AuthorizationMark)))
			}
			echoPeers := echo[direction][family]
			if echoPeers == nil {
				continue
			}
			protocol, typ := byte(1), byte(8)
			if ipv6 {
				protocol, typ = 58, 128
			}
			b.rule(chain, join(
				ipFamily(ipv6), localAddress,
				loadAddress(ipv6, direction == 0), lookup(echoPeers),
				metaByte(expr.MetaKeyL4PROTO, protocol),
				payload(expr.PayloadBaseTransportHeader, 0, 1), compare(expr.CmpOpEq, []byte{typ}),
				state(expr.CtStateBitNEW), authorize(AuthorizationMark),
			))
		}
		// Prefer explicit grants so a port grant keeps its connections when
		// the DNS access implied by an exit grant is revoked.
		for family, set := range dnsPeers[direction] {
			if set != nil {
				ipv6 := family == 1
				self, _ := c.Service.Address(c.SelfID, ipv6, false)
				b.dnsOpening(chain, ipv6, direction == 0, self, set)
			}
		}
		b.rule(chain, verdict(expr.VerdictDrop))
	}
	// Check original addresses and ports after defragmentation/conntrack,
	// before DNAT can redirect an allowed service to a different destination.
	ingress := b.chain("ingress", nft.ChainHookPrerouting, -150)
	output := b.chain("output", nft.ChainHookOutput, 0)
	forward := b.chain("forward", nft.ChainHookForward, 0)
	input := b.chain("input", nft.ChainHookInput, 0)
	var public, public6 *nft.Set
	if exitClients != nil || c.ProxyExit || c.VPN && p != nil {
		var err error
		public, err = b.publicDestinations(c.Service.IPv4)
		if err != nil {
			return err
		}
	}
	if p != nil && (exitClients6 != nil || c.ProxyExit || c.VPN && c.VPNIPv6) {
		var err error
		public6, err = b.publicDestinations6(c.Service.IPv6)
		if err != nil {
			return err
		}
	}
	if useBridges || exitClients != nil || exitClients6 != nil {
		b.clampForwardedMSS(c, forward)
	}
	if exitClients != nil || exitClients6 != nil {
		priority := nft.ChainPriority(90)
		nat := b.connection.AddChain(&nft.Chain{Table: b.table, Name: "exit_snat", Hooknum: nft.ChainHookPostrouting, Priority: &priority, Type: nft.ChainTypeNAT})
		if exitClients != nil {
			if err := b.programExit(c, false, exitClients, public, nat, ingress, output, forward, exitPermit); err != nil {
				return err
			}
		}
		if exitClients6 != nil {
			if err := b.programExit(c, true, exitClients6, public6, nat, ingress, output, forward, exitPermit); err != nil {
				return err
			}
		}
	}
	b.rule(output, join([]expr.Any{&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}}, compare(expr.CmpOpEq, native32(linuxio.TransportMark)), verdict(expr.VerdictReturn)))
	if c.SOCKS {
		if err := b.programSOCKS(c, p, ingress, input, output, public, public6, exitPermit); err != nil {
			return err
		}
	}
	if scope := c.HeldIPv4; scope.Prefix.IsValid() {
		holdVerdict := verdict(expr.VerdictDrop)
		if len(scope.Except) != 0 {
			hold := b.chain("route_hold", nil, 0)
			for _, prefix := range scope.Except {
				b.rule(hold, join(prefixAddress(prefix), verdict(expr.VerdictReturn)))
			}
			b.rule(hold, verdict(expr.VerdictDrop))
			holdVerdict = jump(hold.Name)
		}
		b.rule(output, join(prefixAddress(scope.Prefix), holdVerdict))
		if len(c.Bridges) != 0 {
			b.rule(forward, join(iface(expr.MetaKeyIIFNAME, c.Interface, true), prefixAddress(scope.Prefix), holdVerdict))
		}
	}
	self4, _ := c.Service.Address(c.SelfID, false, false)
	self6, _ := c.Service.Address(c.SelfID, true, false)
	if useBridges && c.DNS {
		b.programBridgeDNS(c, input, output)
	}
	// Sockets can retain the old mesh source after an explicit route or VPN is
	// removed. Their packets must not start using the physical network.
	for _, ipv6 := range []bool{false, true} {
		self := self4
		if ipv6 {
			self = self6
		}
		b.rule(output, join(iface(expr.MetaKeyOIFNAME, c.Interface, true), iface(expr.MetaKeyOIFNAME, "lo", true),
			ipFamily(ipv6), address(ipv6, true, self), verdict(expr.VerdictDrop)))
	}
	protect := func(prefix netip.Prefix) {
		rule := join(prefixAddress(prefix), iface(expr.MetaKeyOIFNAME, c.Interface, true), verdict(expr.VerdictDrop))
		b.rule(output, rule)
		b.rule(forward, rule)
	}
	for family, prefix := range []netip.Prefix{c.Service.IPv4, c.Service.IPv6} {
		ipv6 := family == 1
		self, _ := c.Service.Address(c.SelfID, ipv6, false)
		b.rule(input, join(iface(expr.MetaKeyIIFNAME, c.Interface, true), iface(expr.MetaKeyIIFNAME, "lo", true), prefixAddress(prefix), verdict(expr.VerdictDrop)))
		b.rule(output, join(iface(expr.MetaKeyOIFNAME, "lo", false), ipFamily(ipv6), address(ipv6, false, self), verdict(expr.VerdictReturn)))
		protect(prefix)
	}
	for _, prefix := range c.ProtectedPrefixes {
		protect(prefix)
	}
	for _, prefix := range c.IPv4Routes {
		if !slices.Contains(c.ProtectedPrefixes, prefix) {
			protect(prefix)
		}
	}
	if prefix := c.ChangingIPv4Route; prefix.IsValid() && !slices.Contains(c.IPv4Routes, prefix) && !slices.Contains(c.ProtectedPrefixes, prefix) {
		protect(prefix)
	}
	var clientRoutes, clientRoutes6 *nft.Chain
	if p != nil && (len(c.IPv4Routes) != 0 || c.VPN) {
		clientRoutes = b.programExitClient(c, false, self4, ingress, input, output, public)
	}
	if p != nil && c.VPN && c.VPNIPv6 {
		clientRoutes6 = b.programExitClient(c, true, self6, ingress, input, output, public6)
	}
	b.protectMeshDNAT(c, forward)
	b.rule(ingress, join(iface(expr.MetaKeyIIFNAME, c.Interface, false), jump("in_check")))
	unmatchedMesh := join(iface(expr.MetaKeyIIFNAME, c.Interface, false), []expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeyMARK}},
		compare(expr.CmpOpNeq, native32(AuthorizationMark)))
	denyMesh := verdict(expr.VerdictDrop)
	if dnsInput || dnsOutput {
		// Inspect the DNS mark only after the existing mesh admission check.
		chain := b.chain("dns_input", nil, 0)
		b.dnsDelivery(chain, dnsInput, dnsOutput)
		b.rule(chain, denyMesh)
		denyMesh = jump(chain.Name)
	}
	b.rule(input, join(unmatchedMesh, denyMesh))
	toTUN := iface(expr.MetaKeyOIFNAME, c.Interface, false)
	if useBridges {
		b.programBridgeForward(c, forward, clientRoutes, clientRoutes6)
		for _, ipv6 := range []bool{false, true} {
			self, _ := c.Service.Address(c.SelfID, ipv6, false)
			b.rule(output, join(toTUN, ipFamily(ipv6), address(ipv6, true, self), jump("out_check")))
		}
		b.rule(output, join(toTUN, verdict(expr.VerdictDrop)))
	} else {
		b.rule(output, join(toTUN, jump("out_check")))
	}
	b.rule(forward, join(iface(expr.MetaKeyIIFNAME, c.Interface, false), verdict(expr.VerdictDrop)))
	b.rule(forward, join(iface(expr.MetaKeyOIFNAME, c.Interface, false), verdict(expr.VerdictDrop)))
	b.protectDirectBridgeTCP(c, forward)
	if c.VPN {
		b.blockVPNBypass(c, output, forward)
	}
	if c.ProxyExit && c.ExitBudget.limitsTraffic() {
		// Locally generated rejects can also match an outgoing proxy tuple.
		b.rule(input, join(maskedConntrackMark(linuxio.ProxyMark|exitAdmitted, ProxyEgressMask|exitAdmitted), ctDirection(1), exitPermit))
	}
	return nil
}

type ruleBuilder struct {
	connection *nft.Conn
	table      *nft.Table
}

func (b ruleBuilder) chain(name string, hook *nft.ChainHook, priority int32) *nft.Chain {
	c := &nft.Chain{Name: name, Table: b.table}
	if hook != nil {
		p := nft.ChainPriority(priority)
		policy := nft.ChainPolicyAccept
		c.Hooknum = hook
		c.Priority = &p
		c.Policy = &policy
		c.Type = nft.ChainTypeFilter
	}
	return b.connection.AddChain(c)
}
func (b ruleBuilder) rule(chain *nft.Chain, expressions []expr.Any) {
	b.connection.AddRule(&nft.Rule{Table: b.table, Chain: chain, Exprs: expressions})
}
func join(groups ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}
func verdict(v expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: v}} }
func jump(chain string) []expr.Any {
	return []expr.Any{&expr.Verdict{Kind: expr.VerdictJump, Chain: chain}}
}
func be16(v uint16) []byte { var raw [2]byte; binary.BigEndian.PutUint16(raw[:], v); return raw[:] }
func native32(v uint32) []byte {
	var raw [4]byte
	binary.NativeEndian.PutUint32(raw[:], v)
	return raw[:]
}
func compare(op expr.CmpOp, data []byte) []expr.Any {
	return []expr.Any{&expr.Cmp{Op: op, Register: 1, Data: data}}
}
func metaByte(key expr.MetaKey, value byte) []expr.Any {
	return join([]expr.Any{&expr.Meta{Key: key, Register: 1}}, compare(expr.CmpOpEq, []byte{value}))
}
func ipFamily(ipv6 bool) []expr.Any {
	family := byte(unix.NFPROTO_IPV4)
	if ipv6 {
		family = unix.NFPROTO_IPV6
	}
	return metaByte(expr.MetaKeyNFPROTO, family)
}
func iface(key expr.MetaKey, name string, invert bool) []expr.Any {
	raw := make([]byte, 16)
	copy(raw, name)
	op := expr.CmpOpEq
	if invert {
		op = expr.CmpOpNeq
	}
	return join([]expr.Any{&expr.Meta{Key: key, Register: 1}}, compare(op, raw))
}
func payload(base expr.PayloadBase, offset, length uint32) []expr.Any {
	return []expr.Any{&expr.Payload{DestRegister: 1, Base: base, Offset: offset, Len: length}}
}
func loadAddress(ipv6, source bool) []expr.Any {
	offset, length := uint32(16), uint32(4)
	if source {
		offset = 12
	}
	if ipv6 {
		offset, length = 24, 16
		if source {
			offset = 8
		}
	}
	return payload(expr.PayloadBaseNetworkHeader, offset, length)
}
func address(ipv6, source bool, a netip.Addr) []expr.Any {
	return join(loadAddress(ipv6, source), compare(expr.CmpOpEq, a.AsSlice()))
}
func prefixAddress(p netip.Prefix) []expr.Any {
	return matchPrefix(p, false)
}

func matchPrefix(p netip.Prefix, source bool) []expr.Any {
	return join(ipFamily(p.Addr().Is6()), loadAddress(p.Addr().Is6(), source), maskPrefix(p))
}

func maskPrefix(p netip.Prefix) []expr.Any {
	mask := make([]byte, p.Addr().BitLen()/8)
	for bit := range p.Bits() {
		mask[bit/8] |= 1 << uint(7-bit%8)
	}
	return join([]expr.Any{&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: uint32(len(mask)), Mask: mask, Xor: make([]byte, len(mask))}}, compare(expr.CmpOpEq, p.Addr().AsSlice()))
}
func lookup(set *nft.Set) []expr.Any {
	return []expr.Any{&expr.Lookup{SourceRegister: 1, SetID: set.ID, SetName: set.Name}}
}
func state(bits uint32) []expr.Any {
	return join([]expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeySTATE}, &expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(bits), Xor: native32(0)}}, compare(expr.CmpOpNeq, native32(0)))
}

// Require SYN with FIN, RST and ACK unset. Allow ECN flags.
func tcpOpening() []expr.Any {
	return join(tcpOpenFlags(), compare(expr.CmpOpEq, []byte{2}))
}

func tcpOpenFlags() []expr.Any {
	return join(payload(expr.PayloadBaseTransportHeader, 13, 1),
		[]expr.Any{&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{0x17}, Xor: []byte{0}}})
}
func conntrackMark(value uint32) []expr.Any {
	return join([]expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeyMARK}}, compare(expr.CmpOpEq, native32(value)))
}
func maskedConntrackMark(value, mask uint32) []expr.Any {
	return join([]expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeyMARK},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(mask), Xor: native32(0)}},
		compare(expr.CmpOpEq, native32(value)))
}
func authorize(value uint32) []expr.Any {
	return []expr.Any{&expr.Immediate{Register: 1, Data: native32(value)}, &expr.Ct{Register: 1, SourceRegister: true, Key: expr.CtKeyMARK}, &expr.Verdict{Kind: expr.VerdictAccept}}
}

// Fingerprint hashes one set at a time. On initial readback it also checks
// that no other transaction committed since Apply sampled the generation.
func Fingerprint(ctx context.Context, expected FilterGeneration) ([32]byte, error) {
	c, closeConn, err := nftConnection(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	defer closeConn()
	table, err := ownTable(c)
	if err != nil {
		return [32]byte{}, err
	}
	if table == nil {
		return [32]byte{}, fs.ErrNotExist
	}
	h := sha256.New()
	// Netlink structs contain durations without JSON format tags. Hash their
	// integer values and stream the readback rather than copying whole sets.
	durations := json.WithMarshalers(json.MarshalFunc(func(d time.Duration) ([]byte, error) {
		return strconv.AppendInt(nil, int64(d), 10), nil
	}))
	hash := func(value any) error {
		return json.MarshalWrite(h, value, durations, json.Deterministic(true))
	}
	if err := hash(table); err != nil {
		return [32]byte{}, err
	}
	chains, err := c.ListChainsOfTableFamily(nft.TableFamilyINet)
	if err != nil {
		return [32]byte{}, err
	}
	sort.Slice(chains, func(i, j int) bool { return chains[i].Name < chains[j].Name })
	ownedChains := 0
	for _, chain := range chains {
		if chain.Table.Name != Table {
			continue
		}
		ownedChains++
		if err := hash(chain); err != nil {
			return [32]byte{}, err
		}
		rules, err := c.GetRules(table, chain)
		if err != nil {
			return [32]byte{}, err
		}
		for _, rule := range rules {
			for j, expression := range rule.Exprs {
				if _, ok := expression.(*expr.Counter); ok {
					rule.Exprs[j] = &expr.Counter{}
				}
			}
		}
		if err = hash(rules); err != nil {
			return [32]byte{}, err
		}
	}
	sets, err := c.GetSets(table)
	if err != nil {
		return [32]byte{}, err
	}
	sort.Slice(sets, func(i, j int) bool { return sets[i].Name < sets[j].Name })
	for _, set := range sets {
		if err := hash(set); err != nil {
			return [32]byte{}, err
		}
		// Packet processing creates quota entries and updates rejection counts.
		// The watcher reports explicit edits to admission state separately.
		if set.Dynamic && (exitPeerSet(set.Name) || set.Name == exitRejectionSet) {
			continue
		}
		elements, err := c.GetSetElements(set)
		if err != nil {
			return [32]byte{}, err
		}
		sort.Slice(elements, func(i, j int) bool { return bytes.Compare(elements[i].Key, elements[j].Key) < 0 })
		if err = hash(elements); err != nil {
			return [32]byte{}, err
		}
	}
	if int(table.Use) != ownedChains+len(sets) {
		objects, err := c.GetNamedObjects(table)
		if err != nil {
			return [32]byte{}, err
		}
		if int(table.Use) != ownedChains+len(sets)+len(objects) {
			return [32]byte{}, ErrChanged
		}
		named := make([]*nft.NamedObj, len(objects))
		for i, object := range objects {
			var ok bool
			named[i], ok = object.(*nft.NamedObj)
			if !ok {
				return [32]byte{}, ErrChanged
			}
		}
		slices.SortFunc(named, func(a, b *nft.NamedObj) int { return cmp.Compare(a.Name, b.Name) })
		if err := hash(named); err != nil {
			return [32]byte{}, err
		}
	}
	if expected != 0 {
		gen, err := c.GetGen()
		if err != nil {
			return [32]byte{}, err
		}
		if FilterGeneration(gen.ID) != expected {
			return [32]byte{}, ErrChanged
		}
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum, nil
}
