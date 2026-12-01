package netpolicy

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sort"

	"golang.org/x/sys/unix"

	"tam/internal/ipcheck"
	"tam/internal/linuxio"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

// Conntrack attributes are the stable nfnetlink UAPI from
// linux/netfilter/nfnetlink_conntrack.h. Nested attributes retain their wire
// flags when copied into a delete; identity is original tuple + zone + kernel ID.
const (
	ctOriginal = 1
	ctReply    = 2
	ctMark     = 8
	ctID       = 12
	ctZone     = 18
	ctGet      = 1
	ctDelete   = 2
)

type flow struct {
	source, destination netip.Addr
	protocol            byte
	port                uint16
}

// Cleanup streams bounded netlink datagrams, never a full in-memory flow table.
// A second socket deletes while the first dump remains active. Tuple + ID
// prevent a replacement connection from being removed after tuple reuse.
// ENOENT is normal when an application closes during the scan.
// A nil keepClient preserves flows through an exit unless reset is set.
// Bridge and routing changes can also clear stale source NAT bindings.
func Cleanup(ctx context.Context, c Config, change rostersync.PolicyChange, reset bool, keepClient func(netip.Addr, uint8) bool, checkBridgeNAT bool) error {
	return cleanup(ctx, c, change, reset, keepClient, false, checkBridgeNAT && len(c.BridgePaths) != 0)
}

func cleanupExitAdmissions(ctx context.Context, c Config) error {
	return cleanup(ctx, c, rostersync.PolicyChange{}, true, nil, true, false)
}

func cleanup(ctx context.Context, c Config, change rostersync.PolicyChange, reset bool, keepClient func(netip.Addr, uint8) bool, admissionsOnly, checkBridgeNAT bool) error {
	if err := c.validate(); err != nil {
		return err
	}
	accessChanged := change.Before != nil && change.Before != change.After && !rostersync.AccessEqual(change.Before, change.After)
	if !reset && !accessChanged && keepClient == nil && !checkBridgeNAT {
		return nil
	}
	var policy flowPolicy
	if !reset && accessChanged {
		policy = newFlowPolicy(c, change)
	}
	dump, err := ctSocket()
	if err != nil {
		return err
	}
	defer unix.Close(dump)
	remove, err := ctSocket()
	if err != nil {
		return err
	}
	defer unix.Close(remove)
	var data [65536]byte
	var request [1024]byte
	var sequence uint32
	families := []byte{unix.AF_INET, unix.AF_INET6}
	for _, family := range families {
		sequence++
		q := ctMessage(request[:], ctGet, unix.NLM_F_REQUEST|unix.NLM_F_DUMP, sequence, family, nil)
		if err := unix.Sendto(dump, q, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return err
		}
		done := false
		for !done {
			n, _, flags, _, err := unix.Recvmsg(dump, data[:], nil, 0)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			if flags&unix.MSG_TRUNC != 0 {
				return unix.ENOBUFS
			}
			for raw := data[:n]; len(raw) != 0; {
				if err := ctx.Err(); err != nil {
					return err
				}
				if len(raw) < 16 {
					return unix.EBADMSG
				}
				length := int(binary.NativeEndian.Uint32(raw[:4]))
				if length < 16 || length > len(raw) {
					return unix.EBADMSG
				}
				msg := raw[:length]
				raw = raw[min((length+3)&^3, len(raw)):]
				if binary.NativeEndian.Uint32(msg[8:12]) != sequence {
					return unix.EBADMSG
				}
				if binary.NativeEndian.Uint16(msg[6:8])&unix.NLM_F_DUMP_INTR != 0 {
					return unix.EINTR
				}
				typ := binary.NativeEndian.Uint16(msg[4:6])
				if typ == unix.NLMSG_DONE {
					if len(msg) >= 20 {
						if err := netlinkError(msg); err != nil {
							return err
						}
					}
					done = true
					continue
				}
				if typ == unix.NLMSG_ERROR {
					return netlinkError(msg)
				}
				if typ != uint16(unix.NFNL_SUBSYS_CTNETLINK<<8) || len(msg) < 20 {
					return unix.EBADMSG
				}
				attrs := msg[20:]
				rawMark := attribute(attrs, ctMark)
				var mark uint32
				if len(rawMark) == 4 {
					mark = binary.BigEndian.Uint32(rawMark)
				}
				exit := mark&ExitAuthorizationMask == ExitAuthorizationMark
				proxyEgress := mark&ProxyEgressMask == linuxio.ProxyMark
				if admissionsOnly && ((!exit && !proxyEgress) || mark&exitAdmitted == 0) {
					continue
				}
				mesh := mark == AuthorizationMark || mark == dnsAuthorizationMark
				checkAccess := mesh || exit || proxyEgress || mark == ProxyAuthorizationMark
				client := mark == ClientAuthorizationMark
				checkPolicy := checkAccess && (reset || accessChanged) ||
					client && (reset || keepClient != nil) ||
					reset && mark == bridgeDNSMark
				if !checkPolicy && !checkBridgeNAT {
					continue
				}
				original := attribute(attrs, ctOriginal)
				f, err := decodeFlow(original)
				if err != nil {
					return err
				}
				discard := checkPolicy
				if checkPolicy && !reset {
					switch {
					case mesh:
						discard = !policy.keep(f, mark)
					case exit:
						discard = !policy.keepExit(f)
					case proxyEgress:
						discard = !policy.keepProxyEgress(f, uint8(mark))
					case client:
						discard = !keepClient(f.destination, f.protocol)
					case mark == ProxyAuthorizationMark:
						discard = !policy.keepProxy(f)
					}
				}
				if !discard && checkBridgeNAT {
					discard, err = c.staleBridgeNAT(f, attrs)
					if err != nil {
						return err
					}
				}
				if !discard {
					continue
				}
				id := attribute(attrs, ctID)
				if len(id) != 4 {
					return unix.EBADMSG
				}
				zone := attribute(attrs, ctZone)
				body := request[20:20]
				body = appendAttribute(body, ctOriginal|unix.NLA_F_NESTED, original)
				body = appendAttribute(body, ctID, id)
				if zone != nil {
					body = appendAttribute(body, ctZone, zone)
				}
				q = ctMessage(request[:], ctDelete, unix.NLM_F_REQUEST|unix.NLM_F_ACK, 1, family, body)
				if err := unix.Sendto(remove, q, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
					return err
				}
				var ack [1024]byte
				count, _, err := unix.Recvfrom(remove, ack[:], 0)
				if err != nil {
					return err
				}
				if count < 20 || binary.NativeEndian.Uint16(ack[4:6]) != unix.NLMSG_ERROR {
					return unix.EBADMSG
				}
				err = netlinkError(ack[:count])
				if err != nil && !errors.Is(err, unix.ENOENT) {
					return err
				}
			}
		}
	}
	return nil
}

func (c Config) staleBridgeNAT(f flow, attrs []byte) (bool, error) {
	if !c.bridgeSource(f.source) {
		return false, nil
	}
	destination := f.destination
	if !meshAddress(c, destination) &&
		!slices.ContainsFunc(c.IPv4Routes, func(p netip.Prefix) bool { return p.Contains(destination) }) &&
		!c.usesVPNDefault(destination) {
		return false, nil
	}
	self, _ := c.Service.Address(c.SelfID, f.source.Is6(), false)
	if destination == self {
		return false, nil // Local DNS receives the original container address.
	}
	reply, err := decodeFlow(attribute(attrs, ctReply))
	return reply.destination != self, err
}

func (c Config) usesVPNDefault(dest netip.Addr) bool {
	if !c.VPN || slices.ContainsFunc(c.VPNLAN, func(path LANPath) bool { return path.Prefix.Contains(dest) }) {
		return false
	}
	if dest.Is6() {
		return c.VPNIPv6 && ipcheck.PublicIPv6(dest, c.Service.IPv6)
	}
	return ipcheck.PublicIPv4(dest, c.Service.IPv4)
}

func ctSocket() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5})
	}
	if err == nil {
		err = setSocketReceiveBuffer(fd, netlinkReceiveBuffer)
	}
	if err == nil {
		err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 5})
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func ctMessage(dst []byte, kind uint16, flags uint16, sequence uint32, family byte, attrs []byte) []byte {
	clear(dst[:20])
	binary.NativeEndian.PutUint32(dst[:4], uint32(20+len(attrs)))
	binary.NativeEndian.PutUint16(dst[4:6], uint16(unix.NFNL_SUBSYS_CTNETLINK<<8)|kind)
	binary.NativeEndian.PutUint16(dst[6:8], flags)
	binary.NativeEndian.PutUint32(dst[8:12], sequence)
	dst[16] = family
	copy(dst[20:], attrs)
	return dst[:20+len(attrs)]
}

func netlinkError(msg []byte) error {
	if len(msg) < 20 {
		return unix.EBADMSG
	}
	code := int32(binary.NativeEndian.Uint32(msg[16:20]))
	if code == 0 {
		return nil
	}
	if code > 0 {
		return unix.EBADMSG
	}
	return unix.Errno(-code)
}

func attribute(raw []byte, typ uint16) []byte {
	for len(raw) >= 4 {
		length := int(binary.NativeEndian.Uint16(raw[:2]))
		if length < 4 || length > len(raw) {
			return nil
		}
		if binary.NativeEndian.Uint16(raw[2:4])&0x3fff == typ {
			return raw[4:length]
		}
		raw = raw[min((length+3)&^3, len(raw)):]
	}
	return nil
}
func appendAttribute(dst []byte, typ uint16, data []byte) []byte {
	start := len(dst)
	length := 4 + len(data)
	dst = append(dst, make([]byte, (length+3)&^3)...)
	binary.NativeEndian.PutUint16(dst[start:], uint16(length))
	binary.NativeEndian.PutUint16(dst[start+2:], typ)
	copy(dst[start+4:], data)
	return dst
}

func decodeFlow(raw []byte) (flow, error) {
	var f flow
	ip, proto := attribute(raw, 1), attribute(raw, 2)
	if a, b := attribute(ip, 1), attribute(ip, 2); len(a) == 4 && len(b) == 4 {
		f.source = netip.AddrFrom4([4]byte(a))
		f.destination = netip.AddrFrom4([4]byte(b))
	} else if a, b := attribute(ip, 3), attribute(ip, 4); len(a) == 16 && len(b) == 16 {
		f.source = netip.AddrFrom16([16]byte(a))
		f.destination = netip.AddrFrom16([16]byte(b))
	} else {
		return f, unix.EBADMSG
	}
	if p := attribute(proto, 1); len(p) == 1 {
		f.protocol = p[0]
	} else {
		return f, unix.EBADMSG
	}
	if port := attribute(proto, 3); len(port) == 2 {
		f.port = binary.BigEndian.Uint16(port)
	}
	return f, nil
}

// The policy-sized index is independent of the number of connections. A dump
// performs address attribution and a port search per flow, without repeatedly
// walking all peer identities and grants.
type flowPolicy struct {
	config            Config
	ipv4Exit          bool
	ipv6Exit          bool
	unchanged         [256]bool
	inbound, outbound [256]*roster.Rights
}

func newFlowPolicy(c Config, change rostersync.PolicyChange) flowPolicy {
	p := flowPolicy{config: c}
	if change.Before == nil || change.After == nil {
		return p
	}
	self := change.After.View.Self.Functions
	p.ipv4Exit = c.IPv4Exit && self.Exit
	p.ipv6Exit = c.IPv6Exit && self.Exit && self.ExitIPv6
	for id := 1; id < 255; id++ {
		p.unchanged[id] = sameIdentity(change.Before, change.After, uint8(id))
	}
	for i := range change.After.View.Inbound {
		g := &change.After.View.Inbound[i]
		p.inbound[g.Node.NodeID] = &g.Rights
	}
	for i := range change.After.View.Outbound {
		g := &change.After.View.Outbound[i]
		p.outbound[g.Node.NodeID] = &g.Rights
	}
	return p
}

func (p *flowPolicy) keepExit(f flow) bool {
	from, meshSource := p.config.Service.NodeAddress(f.source, false)
	rights := p.inbound[from]
	if !meshSource || !p.unchanged[from] || !p.unchanged[p.config.SelfID] || rights == nil || !rights.Exit {
		return false
	}
	if f.source.Is6() {
		return p.ipv6Exit && ipcheck.PublicIPv6(f.destination, p.config.Service.IPv6)
	}
	return p.ipv4Exit && f.source.Is4() && ipcheck.PublicIPv4(f.destination, p.config.Service.IPv4)
}

func (p *flowPolicy) keepProxy(f flow) bool {
	from, client := p.config.Service.NodeAddress(f.source, false)
	to, service := p.config.Service.NodeAddress(f.destination, true)
	if !p.config.SOCKS || !client || !service || !f.source.Is6() || f.protocol != 6 || f.port != roster.ProxyPort ||
		!p.unchanged[from] || !p.unchanged[to] {
		return false
	}
	self := p.config.SelfID
	switch {
	case from == self && to == self:
		return p.config.servesProxy()
	case to == self:
		rights := p.inbound[from]
		return rights != nil && (p.config.ProxyExit && rights.Exit || p.config.ProxyLAN && rights.Lan)
	case from == self:
		return p.outbound[to] != nil && p.outbound[to].Proxy()
	}
	return false
}

func (p *flowPolicy) keepProxyEgress(f flow, owner uint8) bool {
	self := p.config.SelfID
	if !p.config.ProxyExit || !p.unchanged[owner] || !p.unchanged[self] {
		return false
	}
	rights := p.inbound[owner]
	exit := owner == self || rights != nil && rights.Exit
	lan := p.config.ProxyLAN && (owner == self || rights != nil && rights.Lan)
	for _, upstream := range p.config.ProxyDNS {
		if upstream.Addr() == f.destination && upstream.Port() == f.port {
			return (exit || lan) && (f.protocol == 6 || f.protocol == 17)
		}
	}
	return exit && f.protocol == 6 && (ipcheck.PublicIPv4(f.destination, p.config.Service.IPv4) ||
		ipcheck.PublicIPv6(f.destination, p.config.Service.IPv6))
}
func (p *flowPolicy) keep(f flow, mark uint32) bool {
	from, source := p.config.Service.NodeAddress(f.source, false)
	if !source && mark == AuthorizationMark && p.config.bridgeSource(f.source) {
		// Conntrack stores the container's original source before SNAT.
		from, source = p.config.SelfID, true
	}
	to, destination := p.config.Service.NodeAddress(f.destination, false)
	if !source || !destination || !p.unchanged[from] || !p.unchanged[to] {
		return false
	}
	var rights *roster.Rights
	if mark == dnsAuthorizationMark && (!p.config.usesExitDNS() || f.port != roster.DNSPort ||
		f.protocol != 6 && f.protocol != 17 || to == p.config.SelfID && !p.config.ProxyExit) {
		return false
	}
	if from == p.config.SelfID {
		rights = p.outbound[to]
	} else if to == p.config.SelfID {
		rights = p.inbound[from]
	}
	if rights == nil {
		return false
	}
	if mark == dnsAuthorizationMark {
		return rights.Exit
	}
	if f.protocol == 1 || f.protocol == 58 {
		return rights.Echo
	}
	ports := rights.TCP
	if f.protocol == 17 {
		ports = rights.UDP
	} else if f.protocol != 6 {
		return false
	}
	i := sort.Search(len(ports), func(i int) bool { return ports[i][1] >= f.port })
	return i < len(ports) && ports[i][0] <= f.port
}

func sameIdentity(a, b *rostersync.Policy, id uint8) bool {
	find := func(p *rostersync.Policy) roster.Identity {
		if p.View.Self.Identity.NodeID == id {
			return p.View.Self.Identity
		}
		for _, peer := range p.View.Peers {
			if peer.Identity.NodeID == id {
				return peer.Identity
			}
		}
		return roster.Identity{}
	}
	x, y := find(a), find(b)
	return x.NodeID != 0 && x == y
}
