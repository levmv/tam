package netpolicy

import (
	"context"
	"net/netip"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"tam/internal/roster"
	"tam/internal/wire"
)

const (
	ctSourceNAT    = 1 << 4 // IPS_SRC_NAT in nf_conntrack_common.h
	bridgeDNSMark  = 0x74610007
	bridgeNATGuard = "bridge_post_check"
)

func bridgeInterface(path BridgePath, input bool) []expr.Any {
	// A replacement bridge must be checked before reusing the configured name.
	name, index := expr.MetaKeyOIFNAME, expr.MetaKeyOIF
	if input {
		name, index = expr.MetaKeyIIFNAME, expr.MetaKeyIIF
	}
	return join(iface(name, path.Interface, false), []expr.Any{&expr.Meta{Key: index, Register: 1}}, compare(expr.CmpOpEq, native32(uint32(path.Index))))
}

func ctAddress(key expr.CtKey, direction uint32) []expr.Any {
	return []expr.Any{&expr.Ct{Register: 1, Key: key, Direction: direction}}
}

func (b ruleBuilder) protectMeshDNAT(c Config, forward *nft.Chain) {
	// A runtime can publish a port on all local addresses, including the
	// mesh address. After DNAT the forward hook sees a container address.
	// Check the original destination in both directions so a publication
	// remains mesh-only even after translation.
	guard := b.chain("mesh_dnat_guard", nil, 0)
	b.rule(forward, join(conntrackStatus(ctDestinationNAT, true), jump(guard.Name)))
	for direction, key := range []expr.MetaKey{expr.MetaKeyIIFNAME, expr.MetaKeyOIFNAME} {
		b.rule(guard, join(ctDirection(byte(direction)), iface(key, c.Interface, false), verdict(expr.VerdictReturn)))
	}
	for _, prefix := range []netip.Prefix{c.Service.IPv4, c.Service.IPv6} {
		b.rule(guard, join(ipFamily(prefix.Addr().Is6()), ctAddress(expr.CtKeyDST, 0), maskPrefix(prefix), verdict(expr.VerdictDrop)))
	}
}

func (b ruleBuilder) programBridgeForward(c Config, forward, clientRoutes, clientRoutes6 *nft.Chain) {
	fromTUN := iface(expr.MetaKeyIIFNAME, c.Interface, false)
	toTUN := iface(expr.MetaKeyOIFNAME, c.Interface, false)
	inbound := b.chain("bridge_in", nil, 0)
	outbound := b.chain("bridge_out", nil, 0)
	b.rule(forward, join(fromTUN, jump(inbound.Name)))
	b.rule(forward, join(toTUN, jump(outbound.Name)))
	toMesh := b.chain("bridge_route", nil, 0)
	if clientRoutes != nil {
		b.rule(toMesh, join(ipFamily(false), jump(clientRoutes.Name)))
	}
	if clientRoutes6 != nil {
		b.rule(toMesh, join(ipFamily(true), jump(clientRoutes6.Name)))
	}
	b.rule(toMesh, jump("out_check"))
	// Docker and Podman normally install source NAT at 100. Verify the
	// translated source after NAT too, as old bindings and earlier rules win.
	priority := nft.ChainPriority(90)
	nat := b.connection.AddChain(&nft.Chain{Table: b.table, Name: "bridge_snat", Hooknum: nft.ChainHookPostrouting,
		Priority: &priority, Type: nft.ChainTypeNAT})
	snat := b.chain("bridge_snat_check", nil, 0)
	b.rule(nat, join(toTUN, jump(snat.Name)))
	post := b.chain("bridge_post", nft.ChainHookPostrouting, 110)
	verify := b.chain(bridgeNATGuard, nil, 0)
	b.rule(post, join(toTUN, jump(verify.Name)))
	for _, path := range c.BridgePaths {
		ipv6 := path.Prefix.Addr().Is6()
		self, _ := c.Service.Address(c.SelfID, ipv6, false)
		family := uint32(unix.NFPROTO_IPV4)
		if ipv6 {
			family = unix.NFPROTO_IPV6
		}
		fromBridge := join(bridgeInterface(path, true), matchPrefix(path.Prefix, true))
		toBridge := join(bridgeInterface(path, false), matchPrefix(path.Prefix, false))
		ordinary := conntrackMark(AuthorizationMark)
		// Service grants match the original mesh port in prerouting. Here
		// require port-based traffic that DNAT delivered to this bridge.
		published := join(ordinary, conntrackStatus(ctDestinationNAT, true), ctAddress(expr.CtKeyDST, 0), compare(expr.CmpOpEq, self.AsSlice()),
			[]expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeyPROTOCOL}},
			compare(expr.CmpOpNeq, []byte{unix.IPPROTO_ICMP}), compare(expr.CmpOpNeq, []byte{unix.IPPROTO_ICMPV6}))
		b.rule(inbound, join(toBridge, ctDirection(0), published, verdict(expr.VerdictAccept)))
		b.rule(outbound, join(fromBridge, ctDirection(1), published, verdict(expr.VerdictAccept)))

		// Prerouting has already restored the container address. Conntrack's
		// reply tuple still names the mesh address used for SNAT.
		translated := join(toBridge, ctDirection(1), conntrackStatus(ctSourceNAT, true),
			ctAddress(expr.CtKeyDST, 1), compare(expr.CmpOpEq, self.AsSlice()))
		b.rule(inbound, join(translated, ordinary, verdict(expr.VerdictAccept)))
		if !ipv6 && clientRoutes != nil || ipv6 && clientRoutes6 != nil {
			// The client ingress check has already required the reply state and
			// validated related ICMP before the reverse translation.
			b.rule(inbound, join(translated, conntrackMark(ClientAuthorizationMark), verdict(expr.VerdictAccept)))
		}
		b.rule(outbound, join(fromBridge, ctDirection(0), withoutDestinationNAT(), jump(toMesh.Name)))
		outgoing := join(ipFamily(ipv6), ctDirection(0), ctAddress(expr.CtKeySRC, 0), maskPrefix(path.Prefix))
		b.rule(snat, join(outgoing, []expr.Any{&expr.Immediate{Register: 1, Data: self.AsSlice()},
			&expr.NAT{Type: expr.NATTypeSourceNAT, Family: family, RegAddrMin: 1}}))
		b.rule(verify, join(outgoing, loadAddress(ipv6, true), compare(expr.CmpOpNeq, self.AsSlice()),
			[]expr.Any{&expr.Counter{}}, verdict(expr.VerdictDrop)))
	}
}

// The caller has already handled traffic entering or leaving through TUN.
func (b ruleBuilder) protectDirectBridgeTCP(c Config, forward *nft.Chain) {
	if len(c.Bridges) == 0 || c.VPN && len(c.VPNLAN) == 0 {
		return
	}
	// Until cleanup, the conntrack entry still carries the mesh SNAT binding.
	b.rule(forward, join(conntrackMark(ClientAuthorizationMark), verdict(expr.VerdictDrop)))
	for _, bridge := range c.Bridges {
		// After cleanup, loose tracking can pick up a retransmission before
		// the socket gives up. Require a new SYN before it can take this path.
		b.rule(forward, join(iface(expr.MetaKeyIIFNAME, bridge.Interface, false), matchPrefix(bridge.Prefix, true),
			metaByte(expr.MetaKeyL4PROTO, unix.IPPROTO_TCP), state(expr.CtStateBitNEW|expr.CtStateBitINVALID|expr.CtStateBitUNTRACKED),
			tcpOpenFlags(), compare(expr.CmpOpNeq, []byte{2}), verdict(expr.VerdictDrop)))
	}
}

// Clamp forwarded SYN and SYN-ACK on either side of TUN so both directions
// use segment sizes that fit the mesh MTU. Local TCP sees that MTU directly.
func (b ruleBuilder) clampForwardedMSS(c Config, forward *nft.Chain) {
	chain := b.chain("tun_mss", nil, 0)
	for _, ifaceKey := range []expr.MetaKey{expr.MetaKeyIIFNAME, expr.MetaKeyOIFNAME} {
		b.rule(forward, join(iface(ifaceKey, c.Interface, false), jump(chain.Name)))
	}
	for _, ipv6 := range []bool{false, true} {
		mss := wire.MaxPacket - 40 // IPv4 and TCP headers without options.
		if ipv6 {
			mss -= 20
		}
		// Linux only lowers the MSS advertised in an existing option.
		b.rule(chain, join(ipFamily(ipv6), metaByte(expr.MetaKeyL4PROTO, unix.IPPROTO_TCP), payload(expr.PayloadBaseTransportHeader, 13, 1),
			[]expr.Any{&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 1, Mask: []byte{2}, Xor: []byte{0}}},
			compare(expr.CmpOpEq, []byte{2}), []expr.Any{&expr.Immediate{Register: 1, Data: be16(uint16(mss))},
				&expr.Exthdr{SourceRegister: 1, Type: 2, Offset: 2, Len: 2, Op: expr.ExthdrOpTcpopt}}))
	}
}

func (b ruleBuilder) programBridgeDNS(c Config, input, output *nft.Chain) {
	inbound := b.chain("bridge_dns_in", nil, 0)
	outbound := b.chain("bridge_dns_out", nil, 0)
	check := b.chain("bridge_dns", nil, 0)
	b.rule(output, join(conntrackMark(bridgeDNSMark), ctDirection(1), jump(outbound.Name)))
	var familySet [2]bool
	for _, path := range c.BridgePaths {
		ipv6 := path.Prefix.Addr().Is6()
		self, _ := c.Service.Address(c.SelfID, ipv6, false)
		family := 0
		if ipv6 {
			family = 1
		}
		if !familySet[family] {
			b.rule(input, join(ipFamily(ipv6), address(ipv6, false, self), withoutDestinationNAT(), jump(inbound.Name)))
			familySet[family] = true
		}
		b.rule(inbound, join(bridgeInterface(path, true), matchPrefix(path.Prefix, true), jump(check.Name)))
		b.rule(outbound, join(bridgeInterface(path, false), prefixAddress(path.Prefix), address(ipv6, true, self), verdict(expr.VerdictAccept)))
	}
	b.rule(check, join(conntrackMark(bridgeDNSMark), state(expr.CtStateBitESTABLISHED), verdict(expr.VerdictAccept)))
	for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		opening := join(metaByte(expr.MetaKeyL4PROTO, protocol), payload(expr.PayloadBaseTransportHeader, 2, 2),
			compare(expr.CmpOpEq, be16(roster.DNSPort)), state(expr.CtStateBitNEW))
		if protocol == unix.IPPROTO_TCP {
			opening = join(opening, tcpOpening())
		}
		b.rule(check, join(opening, dnsListenerMark(), authorize(bridgeDNSMark)))
	}
}

// BridgeNATDrops counts packets whose translated source did not match our
// address, as can happen with an earlier NAT or a stale conntrack binding.
func BridgeNATDrops(ctx context.Context) (uint64, error) {
	c, closeConn, err := nftConnection(ctx)
	if err != nil {
		return 0, err
	}
	defer closeConn()
	table := &nft.Table{Family: nft.TableFamilyINet, Name: Table}
	rules, err := c.GetRules(table, &nft.Chain{Table: table, Name: bridgeNATGuard})
	if err != nil {
		return 0, err
	}
	var count uint64
	for _, rule := range rules {
		for _, e := range rule.Exprs {
			if counter, ok := e.(*expr.Counter); ok {
				count += counter.Packets
			}
		}
	}
	return count, nil
}
