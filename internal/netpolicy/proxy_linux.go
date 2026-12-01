package netpolicy

import (
	nft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

// ProxyAuthorizationMark tracks mesh TCP connections to the service listener.
const ProxyAuthorizationMark = 0x74610004

// ProxyEgressMask ignores the caller and the admission bit on external flows.
const ProxyEgressMask = linuxio.ProxyMarkMask &^ exitAdmitted

func (b ruleBuilder) proxyAddresses(c Config, name string, grants []roster.Grant, service bool) (*nft.Set, error) {
	var values []nft.SetElement
	for _, grant := range grants {
		if grant.Rights.Proxy() {
			addr, _ := c.Service.Address(grant.Node.NodeID, true, service)
			values = append(values, nft.SetElement{Key: addr.AsSlice()})
		}
	}
	if len(values) == 0 {
		return nil, nil
	}
	set := &nft.Set{Table: b.table, Name: name, KeyType: nft.TypeIP6Addr, Constant: true}
	return set, addSet(b.connection, set, values)
}

func tcpDestination(port uint16) []expr.Any {
	return join(metaByte(expr.MetaKeyL4PROTO, 6), payload(expr.PayloadBaseTransportHeader, 2, 2), compare(expr.CmpOpEq, be16(port)))
}

func (b ruleBuilder) programSOCKS(c Config, p *rostersync.Policy, ingress, input, output *nft.Chain, public, public6 *nft.Set, exitPermit []expr.Any) error {
	ordinary, _ := c.Service.Address(c.SelfID, true, false)
	service, _ := c.Service.Address(c.SelfID, true, true)
	fromTUN := iface(expr.MetaKeyIIFNAME, c.Interface, false)
	toTUN := iface(expr.MetaKeyOIFNAME, c.Interface, false)
	fromLoopback := iface(expr.MetaKeyIIFNAME, "lo", false)
	toLoopback := iface(expr.MetaKeyOIFNAME, "lo", false)
	mark := join(ipFamily(true), conntrackMark(ProxyAuthorizationMark), withoutDestinationNAT())
	open := join(tcpDestination(roster.ProxyPort), tcpOpening(), state(expr.CtStateBitNEW), authorize(ProxyAuthorizationMark))
	if p != nil {
		out, err := b.proxyAddresses(c, "proxy_servers", p.View.Outbound, true)
		if err != nil {
			return err
		}
		if out != nil {
			b.rule(output, join(ipFamily(true), toTUN, address(true, true, ordinary), loadAddress(true, false), lookup(out), withoutDestinationNAT(), open))
		}
		if c.servesProxy() {
			in, err := b.proxyAddresses(c, "proxy_clients", p.View.Inbound, false)
			if err != nil {
				return err
			}
			if in != nil {
				b.rule(ingress, join(ipFamily(true), fromTUN, address(true, false, service), loadAddress(true, true), lookup(in), open))
			}
			b.rule(output, join(ipFamily(true), toLoopback, address(true, true, ordinary), address(true, false, service), withoutDestinationNAT(), open))
			b.rule(input, join(fromLoopback, mark, address(true, false, service), state(expr.CtStateBitNEW), tcpDestination(roster.ProxyPort), verdict(expr.VerdictAccept)))
			b.rule(input, join(fromTUN, mark, address(true, false, service), state(expr.CtStateBitNEW), tcpDestination(roster.ProxyPort), verdict(expr.VerdictAccept)))
			b.proxyEstablished(input, join(fromLoopback, mark))
			b.proxyEstablished(output, join(toLoopback, mark))
		}
		if out != nil || c.servesProxy() {
			b.proxyEstablished(ingress, join(fromTUN, mark))
			b.proxyEstablished(input, join(fromTUN, mark))
			b.proxyEstablished(output, join(toTUN, mark))
		}
	}
	if err := b.proxySockets(c, p, output, public, public6, exitPermit); err != nil {
		return err
	}
	b.rule(input, join(ipFamily(true), address(true, false, service), verdict(expr.VerdictDrop)))
	b.rule(output, join(ipFamily(true), address(true, true, service), verdict(expr.VerdictDrop)))
	return nil
}

func (b ruleBuilder) proxyEstablished(chain *nft.Chain, match []expr.Any) {
	b.rule(chain, join(match, state(expr.CtStateBitESTABLISHED), metaByte(expr.MetaKeyL4PROTO, 6), verdict(expr.VerdictAccept)))
	b.rule(chain, join(match, state(expr.CtStateBitRELATED), metaByte(expr.MetaKeyL4PROTO, 58), verdict(expr.VerdictAccept)))
}

func (b ruleBuilder) proxySockets(c Config, p *rostersync.Policy, output *nft.Chain, public, public6 *nft.Set, exitPermit []expr.Any) error {
	mark := join([]expr.Any{&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(linuxio.ProxyMarkMask), Xor: native32(0)}},
		compare(expr.CmpOpEq, native32(linuxio.ProxyMark)))
	drop := verdict(expr.VerdictDrop)
	if p == nil || !c.servesProxy() {
		b.rule(output, join(mark, drop))
		return nil
	}
	chain := b.chain("proxy_egress", nil, 0)
	// Include ProxyMark in the FIB lookup so an active VPN's unreachable
	// ::/0 rule does not override the proxy socket's main-table route.
	unicast := join(iface(expr.MetaKeyOIFNAME, c.Interface, true), withoutDestinationNAT(),
		[]expr.Any{&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true, FlagMARK: true}}, compare(expr.CmpOpEq, native32(unix.RTN_UNICAST)))
	b.rule(output, join(mark, unicast, jump(chain.Name)))
	b.rule(output, join(mark, drop))
	accept := verdict(expr.VerdictAccept)
	external := accept
	if c.ProxyExit {
		track, err := b.trackExternalProxy(c, p, exitPermit)
		if err != nil {
			return err
		}
		external = jump(track.Name)
	}
	for _, upstream := range c.ProxyDNS {
		dst := join(ipFamily(false), address(false, false, upstream.Addr()))
		b.rule(chain, join(dst, tcpDestination(upstream.Port()), external))
		b.rule(chain, join(dst, metaByte(expr.MetaKeyL4PROTO, 17), payload(expr.PayloadBaseTransportHeader, 2, 2),
			compare(expr.CmpOpEq, be16(upstream.Port())), external))
	}
	tcp := metaByte(expr.MetaKeyL4PROTO, 6)
	if c.ProxyExit {
		b.rule(chain, join(ipFamily(false), tcp, loadAddress(false, false), lookup(public), external))
		b.rule(chain, join(ipFamily(true), tcp, loadAddress(true, false), lookup(public6), external))
	}
	if c.ProxyLAN {
		lan := b.chain("proxy_lan", nil, 0)
		b.rule(chain, join(tcp, jump(lan.Name)))
		b.rule(lan, join(prefixAddress(c.Service.IPv4), drop))
		b.rule(lan, join(prefixAddress(c.Service.IPv6), drop))
		for _, prefix := range ipcheck.LANPrefixes() {
			b.rule(lan, join(prefixAddress(prefix), accept))
		}
	}
	b.rule(chain, drop)
	return nil
}

func (b ruleBuilder) trackExternalProxy(c Config, p *rostersync.Policy, exitPermit []expr.Any) (*nft.Chain, error) {
	chain := b.chain("proxy_track", nil, 0)
	owners := &nft.Set{Table: b.table, Name: "proxy_owners", Constant: true, KeyByteOrder: binaryutil.NativeEndian,
		Concatenation: true, KeyType: nft.MustConcatSetType(nft.TypeMark, nft.TypeMark)}
	ownerPair := func(id uint8) nft.SetElement {
		mark := linuxio.ProxyMark | uint32(id)
		return nft.SetElement{Key: append(native32(mark), native32(mark)...)}
	}
	pairs := []nft.SetElement{ownerPair(c.SelfID)}
	for _, grant := range p.View.Inbound {
		if grant.Node.NodeID != c.SelfID && (grant.Rights.Exit || c.ProxyLAN && grant.Rights.Lan) {
			pairs = append(pairs, ownerPair(grant.Node.NodeID))
		}
	}
	if err := addSet(b.connection, owners, pairs); err != nil {
		return nil, err
	}
	b.rule(chain, join(state(expr.CtStateBitNEW|expr.CtStateBitESTABLISHED), conntrackMark(0),
		[]expr.Any{&expr.Meta{Key: expr.MetaKeyMARK, Register: 1}, &expr.Ct{Key: expr.CtKeyMARK, Register: 1, SourceRegister: true}}))
	// UDP ephemeral ports can be reused before conntrack expires the old
	// flow. Require the owning socket and conntrack entry to agree.
	b.rule(chain, join([]expr.Any{&expr.Meta{Key: expr.MetaKeyMARK, Register: unix.NFT_REG32_00},
		&expr.Ct{Key: expr.CtKeyMARK, Register: unix.NFT_REG32_01},
		&expr.Bitwise{SourceRegister: unix.NFT_REG32_01, DestRegister: unix.NFT_REG32_01, Len: 4,
			Mask: native32(^uint32(exitAdmitted)), Xor: native32(0)},
		&expr.Lookup{SourceRegister: unix.NFT_REG32_00, SetID: owners.ID, SetName: owners.Name}}, exitPermit))
	b.rule(chain, []expr.Any{&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}})
	return chain, nil
}
