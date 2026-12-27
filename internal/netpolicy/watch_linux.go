package netpolicy

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Notice separates changes to mesh objects from changes that may affect UDP paths.
type Notice uint32

const (
	FiltersChanged Notice = 1 << iota
	MeshChanged
	TransportChanged
	InactiveLinkChanged // Recheck kernel policy without invalidating UDP paths.
	NotificationsLost
	ExitBudgetChanged
)

// Watcher subscribes before the initial policy snapshot is taken. ENOBUFS and
// truncated notifications require recovery even if the next snapshot matches:
// the owner cannot prove which intermediate kernel changes it missed.
type Watcher struct {
	linkIndex int
	mesh      atomic.Pointer[[2]netip.Prefix]
	file      *os.File
	raw       syscall.RawConn
	ready     func(uintptr) bool
	data      [65536]byte
	size      int
	err       error
	once      sync.Once
}

func OpenWatcher() (*Watcher, error) {
	return openWatcher(unix.NETLINK_NETFILTER, 1<<(unix.NFNLGRP_NFTABLES-1))
}

func OpenNetworkWatcher(c Config, index int) (*Watcher, error) {
	const ruleGroups = 1<<(unix.RTNLGRP_IPV4_RULE-1) | 1<<(unix.RTNLGRP_IPV6_RULE-1)
	groups := unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR | unix.RTMGRP_IPV4_ROUTE | unix.RTMGRP_IPV6_ROUTE | ruleGroups
	if len(c.Bridges) != 0 {
		groups |= 1<<(unix.RTNLGRP_IPV4_NETCONF-1) | 1<<(unix.RTNLGRP_IPV6_NETCONF-1)
	}
	w, err := openWatcher(unix.NETLINK_ROUTE, groups)
	if err != nil {
		return nil, err
	}
	w.SetNetwork(c)
	w.linkIndex = index
	return w, nil
}

// SetNetwork can publish the mesh prefixes while Wait reads notifications.
func (w *Watcher) SetNetwork(c Config) {
	w.mesh.Store(&[2]netip.Prefix{c.Service.IPv4, c.Service.IPv6})
}

func openWatcher(protocol, groups int) (*Watcher, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, protocol)
	if err != nil {
		return nil, err
	}
	if err = unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: uint32(groups)}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	_ = setSocketReceiveBuffer(fd, netlinkReceiveBuffer)
	file := os.NewFile(uintptr(fd), "tam-netlink-watch")
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, err
	}
	w := &Watcher{file: file, raw: raw}
	w.ready = w.readReady
	return w, nil
}
func (w *Watcher) Close() { w.once.Do(func() { _ = w.file.Close() }) }
func (w *Watcher) readReady(fd uintptr) bool {
	for {
		n, _, errno := unix.Syscall6(unix.SYS_RECVFROM, fd, uintptr(unsafe.Pointer(&w.data[0])), uintptr(len(w.data)), unix.MSG_DONTWAIT|unix.MSG_TRUNC, 0, 0)
		runtime.KeepAlive(w)
		if errno == unix.EINTR {
			continue
		}
		if errno == unix.EAGAIN {
			return false
		}
		w.err = nil
		w.size = 0
		if errno != 0 {
			w.err = errno
		} else if int(n) > len(w.data) {
			w.err = unix.ENOBUFS
		} else {
			w.size = int(n)
		}
		return true
	}
}
func (w *Watcher) Wait() (Notice, error) {
	if err := w.raw.Read(w.ready); err != nil {
		return 0, err
	}
	if w.err != nil {
		return 0, w.err
	}
	var changed Notice
	for raw := w.data[:w.size]; len(raw) != 0; {
		if len(raw) < 16 {
			return 0, unix.EBADMSG
		}
		length := int(binary.NativeEndian.Uint32(raw))
		if length < 16 || length > len(raw) {
			return 0, unix.EBADMSG
		}
		msg := raw[:length]
		raw = raw[min((length+3)&^3, len(raw)):]
		typ := binary.NativeEndian.Uint16(msg[4:6])
		if typ == unix.NLMSG_OVERRUN {
			return 0, unix.ENOBUFS
		}
		if w.linkIndex != 0 {
			notice, err := w.routeNotice(typ, msg[16:])
			if err != nil {
				return 0, err
			}
			changed |= notice
		} else if typ>>8 == unix.NFNL_SUBSYS_NFTABLES && typ&255 != unix.NFT_MSG_TRACE && length >= 20 && msg[16] == unix.NFPROTO_INET {
			// Object notifications, including DESTROY, carry the table name
			// in their first attribute. Packet traces are excluded above.
			name := attribute(msg[20:], 1)
			if len(name) == len(Table)+1 && string(name[:len(name)-1]) == Table && name[len(name)-1] == 0 {
				changed |= FiltersChanged
				switch typ & 255 {
				case unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM:
					set := attribute(msg[20:], unix.NFTA_SET_ELEM_LIST_SET)
					if len(set) > 0 && set[len(set)-1] == 0 && exitPeerSet(string(set[:len(set)-1])) {
						changed |= ExitBudgetChanged
					}
				}
			}
		}
	}
	return changed, nil
}

// Changes to our TUN and its mesh routes do not change the outer UDP path.
// Other route changes may affect a roaming endpoint, so notify the engine.
func (w *Watcher) routeNotice(typ uint16, data []byte) (Notice, error) {
	var changed Notice
	mesh := w.mesh.Load()
	switch typ {
	case unix.RTM_NEWNETCONF, unix.RTM_DELNETCONF:
		// NETCONF also covers route selection (ignore_routes_with_linkdown).
		return TransportChanged, nil
	case unix.RTM_NEWLINK, unix.RTM_DELLINK:
		if len(data) < unix.SizeofIfInfomsg {
			return 0, unix.EBADMSG
		}
		link := nl.DeserializeIfInfomsg(data)
		if int(link.Index) == w.linkIndex {
			return MeshChanged, nil
		}
		// A link that stayed administratively down cannot carry the outer
		// traffic. A transition to down has the same flags but a nonzero
		// ifi_change mask. Keep revalidating paths on all flag changes.
		if typ == unix.RTM_NEWLINK && link.Family == unix.AF_UNSPEC && link.Index > 0 &&
			link.Flags&unix.IFF_UP == 0 && link.Change == 0 {
			return InactiveLinkChanged, nil
		}
		return TransportChanged, nil
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		if len(data) < unix.SizeofIfAddrmsg {
			return 0, unix.EBADMSG
		}
		if binary.NativeEndian.Uint32(data[4:8]) == uint32(w.linkIndex) {
			return MeshChanged, nil
		}
		changed = TransportChanged
		attrs := data[unix.SizeofIfAddrmsg:]
		addr := attribute(attrs, unix.IFA_LOCAL)
		if addr == nil {
			addr = attribute(attrs, unix.IFA_ADDRESS)
		}
		if ip, ok := netip.AddrFromSlice(addr); ok && mesh != nil && (mesh[0].Contains(ip.Unmap()) || mesh[1].Contains(ip.Unmap())) {
			changed |= MeshChanged
		}
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		if len(data) < unix.SizeofRtMsg {
			return 0, unix.EBADMSG
		}
		changed = TransportChanged
		attrs := data[unix.SizeofRtMsg:]
		table := uint32(data[4])
		if id := attribute(attrs, unix.RTA_TABLE); len(id) == 4 {
			table = binary.NativeEndian.Uint32(id)
		}
		if table == RouteTable || table == vpnRouteTable {
			return MeshChanged, nil
		}
		oif := attribute(attrs, unix.RTA_OIF)
		ours := len(oif) == 4 && binary.NativeEndian.Uint32(oif) == uint32(w.linkIndex)
		if ours && table == unix.RT_TABLE_LOCAL {
			return MeshChanged, nil
		}
		if ip, ok := netip.AddrFromSlice(attribute(attrs, unix.RTA_DST)); ok && table == unix.RT_TABLE_MAIN {
			prefix := netip.PrefixFrom(ip, int(data[1]))
			if mesh != nil && (prefix == mesh[0] || prefix == mesh[1]) {
				changed |= MeshChanged
				if ours {
					changed = MeshChanged
				}
			}
		}
	case unix.RTM_NEWRULE, unix.RTM_DELRULE:
		rule, err := decodeRoutingRule(data)
		if err != nil {
			return 0, err
		}
		if rule.protocol == routingProtocol {
			return MeshChanged, nil
		}
		return MeshChanged | TransportChanged, nil
	}
	return changed, nil
}
