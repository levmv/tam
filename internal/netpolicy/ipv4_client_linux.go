package netpolicy

import (
	"net/netip"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// ClientAuthorizationMark identifies host and bridge flows through an exit.
const ClientAuthorizationMark = 0x74610003

func (b ruleBuilder) programExitClient(c Config, ipv6 bool, self netip.Addr, ingress, input, output *nft.Chain, public *nft.Set) *nft.Chain {
	mark := conntrackMark(ClientAuthorizationMark)
	fromTUN := iface(expr.MetaKeyIIFNAME, c.Interface, false)
	toTUN := iface(expr.MetaKeyOIFNAME, c.Interface, false)
	icmpProto, routeName, reqName := byte(1), "client_route", "client_request"
	if ipv6 {
		icmpProto, routeName, reqName = 58, "client_route6", "client_request6"
	}
	reply := join(ipFamily(ipv6), fromTUN, address(ipv6, false, self), mark, ctDirection(1))
	for _, chain := range []*nft.Chain{ingress, input} {
		b.rule(chain, join(reply, state(expr.CtStateBitESTABLISHED), verdict(expr.VerdictAccept)))
		b.rule(chain, join(reply, state(expr.CtStateBitRELATED), metaByte(expr.MetaKeyL4PROTO, icmpProto), verdict(expr.VerdictAccept)))
	}

	selectRoute := b.chain(routeName, nil, 0)
	requests := b.chain(reqName, nil, 0)
	b.rule(output, join(ipFamily(ipv6), toTUN, address(ipv6, true, self), ctDirection(0), jump(selectRoute.Name)))
	if !ipv6 {
		for _, prefix := range c.IPv4Routes {
			b.rule(selectRoute, join(prefixAddress(prefix), jump(requests.Name)))
		}
		if c.VPN && !c.HoldVPN {
			b.rule(selectRoute, join(loadAddress(false, false), lookup(public), jump(requests.Name)))
		}
	} else if c.VPN && c.VPNIPv6 && !c.HoldVPN {
		b.rule(selectRoute, join(loadAddress(true, false), lookup(public), jump(requests.Name)))
	}
	b.rule(requests, join(state(expr.CtStateBitESTABLISHED), mark, verdict(expr.VerdictAccept)))
	b.newExitFlows(requests, ipv6, authorize(ClientAuthorizationMark))
	// A TCP flow restored by loose tracking never acquires the mark.
	b.rule(requests, verdict(expr.VerdictDrop))
	return selectRoute
}
