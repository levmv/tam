package netpolicy

import (
	"net/netip"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"

	"tam/internal/linuxio"
	"tam/internal/roster"
)

const dnsAuthorizationMark = 0x74610006

func (c Config) usesExitDNS() bool { return c.DNS && (c.SOCKS || c.VPN) }

func dnsListenerMark() []expr.Any {
	return join([]expr.Any{&expr.Socket{Key: expr.SocketKeyMark, Register: 1}}, compare(expr.CmpOpEq, native32(linuxio.DNSListenerMark)))
}

func (b ruleBuilder) dnsOpening(chain *nft.Chain, ipv6, incoming bool, self netip.Addr, peers *nft.Set) {
	for _, protocol := range []byte{6, 17} {
		rule := join(ipFamily(ipv6), metaByte(expr.MetaKeyL4PROTO, protocol), payload(expr.PayloadBaseTransportHeader, 2, 2),
			compare(expr.CmpOpEq, be16(roster.DNSPort)), state(expr.CtStateBitNEW), address(ipv6, !incoming, self),
			loadAddress(ipv6, incoming), lookup(peers), withoutDestinationNAT())
		if protocol == 6 {
			rule = join(rule, tcpOpening())
		}
		if incoming {
			// A port conflict must not turn an exit grant into access to
			// another DNS server on this host.
			rule = join(rule, dnsListenerMark())
		}
		b.rule(chain, join(rule, authorize(dnsAuthorizationMark)))
	}
}

func (b ruleBuilder) dnsDelivery(input *nft.Chain, incoming, outgoing bool) {
	// The initial packet checked the listener before DNAT. TCP may have
	// only a request socket until it receives the final ACK.
	match := join(conntrackMark(dnsAuthorizationMark), withoutDestinationNAT())
	if !incoming {
		match = join(match, ctDirection(1))
	} else if !outgoing {
		match = join(match, ctDirection(0))
	}
	b.rule(input, join(match, verdict(expr.VerdictAccept)))
}
