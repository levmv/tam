package netpolicy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	mnl "github.com/mdlayher/netlink"
	rtnl "github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"tam/internal/linuxio"
)

// RouteTable is reserved for tam's routes in this network namespace.
const RouteTable = 17431

// The protocol identifies our RPDB rules across restarts. Readback also
// checks their full selectors and actions before treating them as ours.
const routingProtocol = 253

type routingRule struct {
	priority, table, mark, mask uint32
	action, protocol            uint8
	incoming                    string
	source, destination         netip.Prefix
	ipProtocol                  uint8
	sport, dport                [2]uint16
	otherSelectors              bool
}

type ruleSlot struct {
	spec          routingRule
	offset        uint32
	wanted, found bool
}

type rulePlan struct {
	family int
	base   uint32
	rules  []ruleSlot
}

func (p rulePlan) install(h *rtnl.Handle) error {
	for _, slot := range p.rules {
		spec := slot.spec
		if slot.found == slot.wanted {
			continue
		}
		rule := rtnl.NewRule()
		rule.Family, rule.Priority = p.family, int(p.base+slot.offset)
		rule.Table, rule.Type, rule.Protocol = int(spec.table), spec.action, spec.protocol
		rule.IifName = spec.incoming
		if spec.mask != 0 {
			rule.Mark, rule.Mask = spec.mark, &spec.mask
		}
		if spec.destination.IsValid() {
			rule.Dst = ipNet(spec.destination)
		}
		if spec.source.IsValid() {
			rule.Src = ipNet(spec.source)
		}
		rule.IPProto = int(spec.ipProtocol)
		if spec.sport != ([2]uint16{}) {
			rule.Sport = rtnl.NewRulePortRange(spec.sport[0], spec.sport[1])
		}
		if spec.dport != ([2]uint16{}) {
			rule.Dport = rtnl.NewRulePortRange(spec.dport[0], spec.dport[1])
		}
		if slot.wanted {
			if err := h.RuleAdd(rule); err != nil {
				return fmt.Errorf("add routing rule at priority %d: %w", rule.Priority, err)
			}
		} else if err := h.RuleDel(rule); err != nil {
			return fmt.Errorf("remove routing rule at priority %d: %w", rule.Priority, err)
		}
	}
	return nil
}

// RuleList in the netlink library omits the action. Read the kernel header
// to distinguish a lookup from a terminal rule with the same selectors.
func decodeRoutingRule(data []byte) (routingRule, error) {
	if len(data) < unix.SizeofRtMsg {
		return routingRule{}, unix.EBADMSG
	}
	rule := routingRule{
		table: uint32(data[4]), action: data[7],
		otherSelectors: data[3] != 0 || binary.NativeEndian.Uint32(data[8:12]) != 0,
	}
	attrs, err := mnl.NewAttributeDecoder(data[unix.SizeofRtMsg:])
	if err != nil {
		return rule, err
	}
	for attrs.Next() {
		switch attrs.Type() {
		case unix.FRA_DST, unix.FRA_SRC:
			addr, ok := netip.AddrFromSlice(attrs.Bytes())
			target, bits := &rule.destination, int(data[1])
			if attrs.Type() == unix.FRA_SRC {
				target, bits = &rule.source, int(data[2])
			}
			if !ok || bits > addr.BitLen() {
				return rule, unix.EBADMSG
			}
			*target = netip.PrefixFrom(addr, bits).Masked()
		case unix.FRA_IP_PROTO:
			rule.ipProtocol = attrs.Uint8()
		case unix.FRA_SPORT_RANGE, unix.FRA_DPORT_RANGE:
			raw := attrs.Bytes()
			if len(raw) != 4 {
				return rule, unix.EBADMSG
			}
			ports := [2]uint16{binary.NativeEndian.Uint16(raw), binary.NativeEndian.Uint16(raw[2:])}
			if attrs.Type() == unix.FRA_SPORT_RANGE {
				rule.sport = ports
			} else {
				rule.dport = ports
			}
		case unix.FRA_PRIORITY:
			rule.priority = attrs.Uint32()
		case unix.FRA_TABLE:
			rule.table = attrs.Uint32()
		case unix.FRA_FWMARK:
			rule.mark = attrs.Uint32()
		case unix.FRA_FWMASK:
			rule.mask = attrs.Uint32()
		case unix.FRA_IIFNAME:
			rule.incoming = attrs.String()
		case unix.FRA_PROTOCOL:
			rule.protocol = attrs.Uint8()
		case unix.FRA_SUPPRESS_IFGROUP, unix.FRA_SUPPRESS_PREFIXLEN:
			rule.otherSelectors = attrs.Int32() != -1 || rule.otherSelectors
		case unix.FRA_PAD:
		default:
			rule.otherSelectors = true
		}
	}
	if data[1] != 0 && !rule.destination.IsValid() || data[2] != 0 && !rule.source.IsValid() {
		return rule, unix.EBADMSG
	}
	return rule, attrs.Err()
}

func planRules(family int, prefix netip.Prefix, c Config, rules []routingRule) (rulePlan, *KernelConflict) {
	plan := rulePlan{family: family}
	add := func(offset uint32, wanted bool, rule routingRule) {
		rule.protocol = routingProtocol
		plan.rules = append(plan.rules, ruleSlot{spec: rule, offset: offset, wanted: wanted})
	}
	markedMain := func(offset uint32, wanted bool, mark, mask uint32) {
		add(offset, wanted, routingRule{table: unix.RT_TABLE_MAIN, mark: mark, mask: mask, action: unix.FR_ACT_TO_TBL, incoming: "lo"})
		// Never continue into the TUN table when main has no route.
		add(offset+1, wanted, routingRule{mark: mark, mask: mask, action: unix.FR_ACT_UNREACHABLE, incoming: "lo"})
	}
	markedMain(0, true, linuxio.TransportMark, ^uint32(0))
	// Limit lookups to owned prefixes even if a foreign route appears in the table.
	add(2, true, routingRule{table: RouteTable, destination: prefix, action: unix.FR_ACT_TO_TBL})
	proxyMarkWanted := c.ProxyLAN || c.ProxyExit
	markedMain(3, proxyMarkWanted, linuxio.ProxyMark, linuxio.ProxyMarkMask)
	// Locally originated proxy sockets and requests forwarded from TUN
	// have disjoint input-interface selectors, so they can share slots.
	exitForward := c.IPv4Exit
	if family == unix.AF_INET6 {
		exitForward = c.IPv6Exit
	}
	add(3, exitForward, routingRule{table: unix.RT_TABLE_MAIN, incoming: c.Interface, action: unix.FR_ACT_TO_TBL})
	add(4, exitForward, routingRule{incoming: c.Interface, action: unix.FR_ACT_UNREACHABLE})
	if family == unix.AF_INET {
		// The table chooses the longest explicit prefix. Let a miss fall
		// through so the reverse lookup can still find a unicast route for
		// overlapping transport addresses. An unreachable rule would break
		// loose rp_filter here. The nftables guard protects the prefix meanwhile.
		explicit := func(prefix netip.Prefix, wanted bool) {
			add(5, wanted, routingRule{table: RouteTable, destination: prefix, action: unix.FR_ACT_TO_TBL})
		}
		for _, prefix := range c.IPv4Routes {
			explicit(prefix, true)
		}
		if prefix := c.ChangingIPv4Route; prefix.IsValid() && !slices.Contains(c.IPv4Routes, prefix) {
			explicit(prefix, false)
		}
		for _, lease := range c.VPNDHCP {
			lookup, stop := vpnDHCPRules(lease.Address, lease.Server)
			add(vpnDHCPRuleOffset, c.VPN, lookup)
			add(vpnDHCPRuleOffset+1, c.VPN, stop)
		}
	}
	vpnSlot := len(plan.rules)
	add(vpnRuleOffset, c.VPN, routingRule{table: vpnRouteTable, action: unix.FR_ACT_TO_TBL})
	firstForeign := ^uint32(0)
	local, foreignVPNRule := false, false
	for _, rule := range rules {
		priority := rule.priority
		rule.priority = 0
		if priority == 0 && rule.table == unix.RT_TABLE_LOCAL && rule.action == unix.FR_ACT_TO_TBL &&
			!rule.otherSelectors && !rule.destination.IsValid() && !rule.source.IsValid() && rule.ipProtocol == 0 &&
			rule.sport == ([2]uint16{}) && rule.dport == ([2]uint16{}) && rule.incoming == "" && rule.mark == 0 && rule.mask == 0 && !local {
			local = true
			continue
		}
		i := slices.IndexFunc(plan.rules, func(slot ruleSlot) bool { return slot.spec == rule })
		if i < 0 && family == unix.AF_INET {
			if offset, owned := oldVPNDHCPRule(rule); owned {
				i = len(plan.rules)
				add(offset, false, rule)
			}
		}
		if i >= 0 {
			slot := &plan.rules[i]
			if priority <= slot.offset || slot.found || plan.base != 0 && plan.base != priority-slot.offset {
				return plan, kernelConflict("Inconsistent tam routing rules at priority %d", priority)
			}
			plan.base, slot.found = priority-slot.offset, true
			continue
		}
		if rule.table == RouteTable {
			return plan, kernelConflict("Foreign rule refers to routing table %d", RouteTable)
		}
		foreignVPNRule = foreignVPNRule || rule.table == vpnRouteTable
		if rule.mask != 0 && (rule.mark^linuxio.TransportMark)&rule.mask == 0 {
			return plan, kernelConflict("Routing rule at priority %d uses mask %#x matching the tam transport mark %#x", priority, rule.mask, linuxio.TransportMark)
		}
		if proxyMarkWanted && rule.mask != 0 && (rule.mark^linuxio.ProxyMark)&rule.mask&linuxio.ProxyMarkMask == 0 {
			return plan, kernelConflict("Routing rule at priority %d uses mask %#x matching the tam proxy mark %#x", priority, rule.mask, linuxio.ProxyMark)
		}
		firstForeign = min(firstForeign, priority)
	}
	if !local {
		return plan, kernelConflict("Primary lookup of the local routing table is missing")
	}
	if foreignVPNRule && (c.VPN || plan.rules[vpnSlot].found) {
		return plan, kernelConflict("Foreign rule refers to VPN routing table %d", vpnRouteTable)
	}
	var span uint32
	for _, slot := range plan.rules {
		if slot.wanted {
			span = max(span, slot.offset+1)
		}
	}
	if firstForeign <= span {
		return plan, kernelConflict("Routing rules leave no room for tam before priority %d", firstForeign)
	}
	if plan.base != 0 {
		if plan.base > firstForeign-span {
			return plan, kernelConflict("Foreign rule at priority %d precedes or overlaps tam rules starting at %d", firstForeign, plan.base)
		}
	} else {
		plan.base = min(100, firstForeign-span)
	}
	return plan, nil
}

func planRouting(ctx context.Context, c Config) ([2]rulePlan, error) {
	var plans [2]rulePlan
	if err := ctx.Err(); err != nil {
		return plans, err
	}
	socket, err := nl.Subscribe(unix.NETLINK_ROUTE)
	if err != nil {
		return plans, err
	}
	defer socket.Close()
	if err := raiseReceiveBuffer(socket.SetReceiveBufferSize, netlinkReceiveBuffer); err != nil {
		return plans, err
	}
	timeout := unix.NsecToTimeval(requestTimeout(ctx).Nanoseconds())
	if err := socket.SetSendTimeout(&timeout); err != nil {
		return plans, err
	}
	if err := socket.SetReceiveTimeout(&timeout); err != nil {
		return plans, err
	}
	sockets := map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: socket}}
	for i, prefix := range [...]netip.Prefix{c.Service.IPv4, c.Service.IPv6} {
		family := unix.AF_INET
		if prefix.Addr().Is6() {
			family = unix.AF_INET6
		}
		request := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
		request.Sockets = sockets
		request.AddData(nl.NewIfInfomsg(family))
		messages, err := request.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
		if err != nil {
			return plans, err
		}
		rules := make([]routingRule, 0, len(messages))
		for _, message := range messages {
			rule, err := decodeRoutingRule(message)
			if err != nil {
				return plans, err
			}
			rules = append(rules, rule)
		}
		plan, conflict := planRules(family, prefix, c, rules)
		if conflict != nil {
			return plans, kernelConflict("IPv%d: %s", 4+2*i, conflict)
		}
		plans[i] = plan
	}
	return plans, nil
}
