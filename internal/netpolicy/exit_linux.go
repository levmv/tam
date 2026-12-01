package netpolicy

import (
	"cmp"
	"encoding/binary"
	"math/bits"
	"net/netip"
	"os"
	"slices"
	"strings"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"tam/internal/ipcheck"
	"tam/internal/roster"
)

// The low byte of a forwarded exit's conntrack mark holds the verified NodeID.
const (
	ExitAuthorizationMark = 0x74610200
	ExitAuthorizationMask = 0xffffff00 &^ exitAdmitted
)

const ctDestinationNAT = 1 << 5 // IPS_DST_NAT in nf_conntrack_common.h

func (b ruleBuilder) publicDestinations(mesh netip.Prefix) (*nft.Set, error) {
	excluded := append(ipcheck.NonPublicIPv4Prefixes(), mesh)
	slices.SortFunc(excluded, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	var values []nft.SetElement
	var next uint64
	for _, prefix := range excluded {
		a := prefix.Addr().As4()
		start := uint64(binary.BigEndian.Uint32(a[:]))
		if start > next {
			values = append(values, nft.SetElement{Key: binary.BigEndian.AppendUint32(nil, uint32(next))},
				nft.SetElement{Key: binary.BigEndian.AppendUint32(nil, uint32(start)), IntervalEnd: true})
		}
		next = max(next, start+(1<<uint(32-prefix.Bits())))
	}
	// The last excluded range reaches the end of IPv4 address space.
	set := &nft.Set{Table: b.table, Name: "exit_public", KeyType: nft.TypeIPAddr, Constant: true, Interval: true}
	return set, addSet(b.connection, set, values)
}

type addr128 struct {
	hi, lo uint64
}

func addr128From(a netip.Addr) addr128 {
	raw := a.As16()
	return addr128{
		hi: binary.BigEndian.Uint64(raw[:8]),
		lo: binary.BigEndian.Uint64(raw[8:]),
	}
}

func (a addr128) bytes() []byte {
	var raw [16]byte
	binary.BigEndian.PutUint64(raw[:8], a.hi)
	binary.BigEndian.PutUint64(raw[8:], a.lo)
	return raw[:]
}

func (a addr128) compare(b addr128) int {
	if c := cmp.Compare(a.hi, b.hi); c != 0 {
		return c
	}
	return cmp.Compare(a.lo, b.lo)
}

func prefixEnd128(prefix netip.Prefix) (addr128, bool) {
	prefix = prefix.Masked()
	start := addr128From(prefix.Addr())
	hostBits := 128 - prefix.Bits()
	if hostBits == 128 {
		return addr128{}, true
	}
	if hostBits >= 64 {
		hi, carry := bits.Add64(start.hi, uint64(1)<<uint(hostBits-64), 0)
		return addr128{hi: hi}, carry != 0
	}
	lo, carry := bits.Add64(start.lo, uint64(1)<<uint(hostBits), 0)
	hi, carry := bits.Add64(start.hi, 0, carry)
	return addr128{hi: hi, lo: lo}, carry != 0
}

func publicDestination6Elements(mesh netip.Prefix) []nft.SetElement {
	excluded := ipcheck.NonPublicIPv6Prefixes()
	if mesh.IsValid() && mesh.Addr().Is6() {
		excluded = append(excluded, mesh.Masked())
	}
	slices.SortFunc(excluded, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	var values []nft.SetElement
	var next addr128
	for _, prefix := range excluded {
		start := addr128From(prefix.Addr())
		if start.compare(next) > 0 {
			values = append(values,
				nft.SetElement{Key: next.bytes()},
				nft.SetElement{Key: start.bytes(), IntervalEnd: true},
			)
		}
		end, wraps := prefixEnd128(prefix)
		if wraps {
			break
		}
		if end.compare(next) > 0 {
			next = end
		}
	}
	return values
}

func (b ruleBuilder) publicDestinations6(mesh netip.Prefix) (*nft.Set, error) {
	// The last excluded range reaches the end of IPv6 address space.
	set := &nft.Set{Table: b.table, Name: "exit_public6", KeyType: nft.TypeIP6Addr, Constant: true, Interval: true}
	return set, addSet(b.connection, set, publicDestination6Elements(mesh))
}

func (b ruleBuilder) exitSources(service roster.Service, ipv6 bool, clients []uint8) (*nft.Set, error) {
	name, keyType := "exit_sources", nft.TypeIPAddr
	if ipv6 {
		name, keyType = "exit_sources6", nft.TypeIP6Addr
	}
	set := &nft.Set{Table: b.table, Name: name, KeyType: keyType, DataType: nft.TypeMark, IsMap: true, Constant: true}
	values := make([]nft.SetElement, 0, len(clients))
	for _, id := range clients {
		address, _ := service.Address(id, ipv6, false)
		values = append(values, nft.SetElement{Key: address.AsSlice(), Val: native32(ExitAuthorizationMark | uint32(id))})
	}
	return set, addSet(b.connection, set, values)
}

var readForwarding = os.ReadFile

func (b ruleBuilder) programExit(c Config, ipv6 bool, clients, public *nft.Set, nat, ingress, output, forward *nft.Chain, exitPermit []expr.Any) error {
	forwardSysctl, conflictMsg := "/proc/sys/net/ipv4/ip_forward", "IPv4 forwarding is disabled"
	reqName, icmpProto := "exit_request", byte(1)
	if ipv6 {
		forwardSysctl, conflictMsg = "/proc/sys/net/ipv6/conf/all/forwarding", "IPv6 forwarding is disabled"
		reqName, icmpProto = "exit_request6", 58
	}
	enabled, err := readForwarding(forwardSysctl)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(enabled)) != "1" {
		return kernelConflict("%s", conflictMsg)
	}
	fromTUN := iface(expr.MetaKeyIIFNAME, c.Interface, false)
	toTUN := iface(expr.MetaKeyOIFNAME, c.Interface, false)
	original, reply := ctDirection(0), ctDirection(1)
	exitMark := maskedConntrackMark(ExitAuthorizationMark, ExitAuthorizationMask)
	clientMark := []expr.Any{&expr.Lookup{SourceRegister: 1, DestRegister: 1, IsDestRegSet: true, SetName: clients.Name, SetID: clients.ID}}
	replyClient := join(ipFamily(ipv6), toTUN, loadAddress(ipv6, false), clientMark, exitMark, reply)
	requests := b.chain(reqName, nil, 0)
	// Check the original destination before any system DNAT. Address type
	// is evaluated across interfaces, so local addresses and broadcasts fail.
	b.rule(ingress, join(ipFamily(ipv6), fromTUN, loadAddress(ipv6, true), clientMark, loadAddress(ipv6, false), lookup(public),
		[]expr.Any{&expr.Fib{Register: 1, ResultADDRTYPE: true, FlagDADDR: true}}, compare(expr.CmpOpEq, native32(unix.RTN_UNICAST)), original, jump(requests.Name)))
	b.rule(requests, join(state(expr.CtStateBitESTABLISHED), exitMark, verdict(expr.VerdictAccept)))
	if c.ExitBudget != (ExitBudget{}) {
		// Retransmitted SYNs and unreplied UDP packets can still be NEW.
		b.rule(requests, join(state(expr.CtStateBitNEW), maskedConntrackMark(ExitAuthorizationMark|exitAdmitted, ExitAuthorizationMask|exitAdmitted),
			verdict(expr.VerdictAccept)))
	}
	b.newExitFlows(requests, ipv6, join(loadAddress(ipv6, true), clientMark,
		[]expr.Any{&expr.Ct{Register: 1, SourceRegister: true, Key: expr.CtKeyMARK}, &expr.Verdict{Kind: expr.VerdictAccept}}))
	// A later DNAT may have redirected an originally public request. Never
	// forward or masquerade that connection as an exit flow.
	outbound := join(ipFamily(ipv6), fromTUN, iface(expr.MetaKeyOIFNAME, c.Interface, true), exitMark, original, withoutDestinationNAT())
	b.rule(forward, join(outbound, state(expr.CtStateBitNEW|expr.CtStateBitESTABLISHED), exitPermit))
	b.rule(forward, join(replyClient, iface(expr.MetaKeyIIFNAME, c.Interface, true), state(expr.CtStateBitESTABLISHED), exitPermit))
	related := join(replyClient, state(expr.CtStateBitRELATED), metaByte(expr.MetaKeyL4PROTO, icmpProto))
	b.rule(forward, join(iface(expr.MetaKeyIIFNAME, c.Interface, true), related, exitPermit))
	b.rule(output, join(related, verdict(expr.VerdictAccept))) // ICMP generated by this host.
	b.rule(nat, join(outbound, []expr.Any{&expr.Masq{}}))
	return nil
}

func withoutDestinationNAT() []expr.Any {
	return conntrackStatus(ctDestinationNAT, false)
}

func conntrackStatus(bits uint32, set bool) []expr.Any {
	var wanted uint32
	if set {
		wanted = bits
	}
	return join([]expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeySTATUS},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: native32(bits), Xor: native32(0)}}, compare(expr.CmpOpEq, native32(wanted)))
}

func (b ruleBuilder) newExitFlows(chain *nft.Chain, ipv6 bool, permit []expr.Any) {
	icmpProto, echoType := byte(1), byte(8)
	if ipv6 {
		icmpProto, echoType = 58, 128
	}
	for _, protocol := range []byte{6, 17, icmpProto} {
		rule := join(state(expr.CtStateBitNEW), metaByte(expr.MetaKeyL4PROTO, protocol))
		switch protocol {
		case 6:
			rule = join(rule, tcpOpening())
		case icmpProto:
			rule = join(rule, payload(expr.PayloadBaseTransportHeader, 0, 2), compare(expr.CmpOpEq, []byte{echoType, 0}))
		}
		b.rule(chain, join(rule, permit))
	}
}

func ctDirection(direction byte) []expr.Any {
	return join([]expr.Any{&expr.Ct{Register: 1, Key: expr.CtKeyDIRECTION}}, compare(expr.CmpOpEq, []byte{direction}))
}
