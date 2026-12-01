// Package linuxio implements Linux UDP and TUN packet I/O.
package linuxio

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/node"
	"tam/internal/session/envelope"
	"tam/internal/wire"
)

const (
	BatchSize        = 32
	ReceiveBatchSize = 64
	// Eight 64 KiB GRO receive slots (512 KiB per UDP socket) can deliver up
	// to ~360 coalesced packets in one recvmmsg while keeping dual-stack heap
	// small on 128 MiB hosts.
	groBatchSize = 8
	// Maximum IPv4/IPv6 UDP payload (65507) rounded to 64 KiB so a coalesced
	// UDP_GRO super-datagram never triggers MSG_TRUNC.
	groSlotSize = 65536
	// Fits SOL_UDP/UDP_GRO cmsg (uint16 or int32) with alignment padding.
	groControlSize = 64
	// Request 2 MiB socket buffers (Linux doubles the value internally to 4 MiB
	// for sk_buff accounting, ~1450 full packets) so TCP bursts do not overflow
	// default 128-208 KiB ceilings while keeping worst-case kernel memory modest
	// on small hosts. Memory is allocated only when packets are queued.
	udpSocketBuffer = 2 << 20
	TransportMark   = 0x74616d
	// Proxy sockets carry the caller's NodeID in the low byte.
	ProxyMark     = 0x74616e00
	ProxyMarkMask = 0xffffff00
	// DNSListenerMark distinguishes tam's port 53 from an application socket.
	DNSListenerMark = 0x74610005
)

var ErrAddress = errors.New("linuxio: invalid UDP address")
var ErrConfig = errors.New("linuxio: invalid UDP configuration")
var errDatagramTooLarge = errors.Join(node.ErrDatagramTooLarge, unix.EMSGSIZE)

type UDPConfig struct {
	Listen netip.AddrPort
	Pool   *buffer.Pool
	// Now shares the engine's monotonic origin. Complete must enqueue the
	// result without blocking or reentering this sender.
	Now      func() node.Time
	Complete func(node.Event)
}

type messages struct {
	headers   [BatchSize]unix.Mmsghdr
	vectors   [BatchSize]unix.Iovec
	addresses [BatchSize]unix.RawSockaddrAny
}

// A segment batch reuses the addresses and vectors of the ordinary batch.
// ends[i] is the index of the first action after message i.
type segmentBatch struct {
	headers    [BatchSize]unix.Mmsghdr
	ends       [BatchSize]int
	controls   [BatchSize / 2]segmentControl
	first, end int
}

type segmentControl struct {
	header unix.Cmsghdr
	// UDP_SEGMENT takes the datagram size in native byte order.
	size uint16
}

// UDP supports one reader and one writer at the same time. Close interrupts
// both. The socket reuses batch buffers and headers across syscalls.
type UDP struct {
	closeOnce               sync.Once
	closeErr                error
	closed                  atomic.Bool
	receiveMu               sync.Mutex
	writeDeadline, expires  node.Time
	writeBlocked            bool
	file                    *os.File
	raw                     syscall.RawConn
	config                  UDPConfig
	local                   netip.AddrPort
	rx, tx                  messages
	segments                segmentBatch
	receiveReady, sendReady func(uintptr) bool
	received, prepared      int
	receiveErr              error
	buffers                 [BatchSize]buffer.Buffer
	discard                 [envelope.MaxDatagram]byte
	dropping                bool
	gro                     bool
	groBufs                 []byte
	groControls             [][groControlSize]byte
	groMsg, groCount        int
	groOffset               int
	actions                 [BatchSize]node.UDPSend
	first, end              int
	sendErr                 error
	// Replaced only by deterministic syscall-failure tests, before any I/O.
	sendCall                                   func(uintptr, []unix.Mmsghdr) (int, error)
	readCalls, writeCalls, truncated, noBuffer atomic.Uint64
	receiveErrors, sendDrops                   atomic.Uint64
}

// UDPStats counts read and write syscall attempts and discarded packets.
type UDPStats struct{ ReadCalls, WriteCalls, Truncated, NoBuffer, ReceiveErrors, SendDrops uint64 }

func OpenUDP(c UDPConfig) (*UDP, error) {
	a := c.Listen.Addr()
	if !c.Listen.IsValid() || a.Is4In6() || a.Zone() != "" || a.IsMulticast() {
		return nil, ErrAddress
	}
	if c.Pool == nil || c.Pool.BufferSize() < wire.MaxLinkMessage || c.Now == nil || c.Complete == nil {
		return nil, ErrConfig
	}
	family := unix.AF_INET6
	if a.Is4() {
		family = unix.AF_INET
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "tam-udp")
	fail := func(err error) (*UDP, error) { _ = file.Close(); return nil, err }
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, TransportMark); err != nil {
		return fail(err)
	}
	if err = raiseSocketBuffer(fd, unix.SO_RCVBUF, unix.SO_RCVBUFFORCE, udpSocketBuffer); err != nil {
		return fail(err)
	}
	if err = raiseSocketBuffer(fd, unix.SO_SNDBUF, unix.SO_SNDBUFFORCE, udpSocketBuffer); err != nil {
		return fail(err)
	}
	if family == unix.AF_INET6 {
		if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			return fail(err)
		}
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
	} else {
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
	}
	if err != nil {
		return fail(err)
	}
	if a.Is4() {
		err = unix.Bind(fd, &unix.SockaddrInet4{Port: int(c.Listen.Port()), Addr: a.As4()})
	} else {
		err = unix.Bind(fd, &unix.SockaddrInet6{Port: int(c.Listen.Port()), Addr: a.As16()})
	}
	if err != nil {
		return fail(err)
	}
	bound, err := unix.Getsockname(fd)
	if err != nil {
		return fail(err)
	}
	port := c.Listen.Port()
	switch b := bound.(type) {
	case *unix.SockaddrInet4:
		port = uint16(b.Port)
	case *unix.SockaddrInet6:
		port = uint16(b.Port)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return fail(err)
	}
	gro := unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_GRO, 1) == nil
	u := &UDP{file: file, raw: raw, config: c, local: netip.AddrPortFrom(a, port), sendCall: sendMessages, writeDeadline: node.Never, gro: gro}
	u.rx.init()
	u.tx.init()
	if gro {
		u.groBufs = make([]byte, groBatchSize*groSlotSize)
		u.groControls = make([][groControlSize]byte, groBatchSize)
		for i := range groBatchSize {
			u.rx.initGRO(i, u.groBufs[i*groSlotSize:(i+1)*groSlotSize], u.groControls[i][:])
		}
	}
	u.receiveReady, u.sendReady = u.readReady, u.writeReady
	return u, nil
}

func (u *UDP) Local() netip.AddrPort { return u.local }
func (u *UDP) GROEnabled() bool      { return u.gro }
func (u *UDP) Close() error {
	u.closeOnce.Do(func() {
		u.closed.Store(true)
		u.closeErr = u.file.Close()
		u.receiveMu.Lock()
		for i, b := range u.buffers {
			b.Release()
			u.buffers[i] = buffer.Buffer{}
		}
		u.groBufs = nil
		u.groControls = nil
		u.groMsg, u.groCount, u.groOffset = 0, 0, 0
		u.receiveMu.Unlock()
	})
	return u.closeErr
}
func (u *UDP) Stats() UDPStats {
	return UDPStats{u.readCalls.Load(), u.writeCalls.Load(), u.truncated.Load(), u.noBuffer.Load(), u.receiveErrors.Load(), u.sendDrops.Load()}
}

// Receive waits for a datagram, then returns up to len(dst) available packets
// (capped at BatchSize per recvmmsg when UDP_GRO is unavailable; coalesced GRO
// messages may fill more than BatchSize slots and keep any remainder for the
// next call). It drops oversized datagrams and packets that arrive when the
// pool is empty. The caller owns returned buffers.
func (u *UDP) Receive(dst []node.Packet) (int, error) {
	u.receiveMu.Lock()
	defer u.receiveMu.Unlock()
	if u.closed.Load() {
		return 0, os.ErrClosed
	}
	if len(dst) == 0 {
		return 0, unix.EINVAL
	}
	if u.gro {
		return u.receiveGRO(dst)
	}
	u.prepared, u.received, u.receiveErr = 0, 0, nil
	u.dropping = false
	// Carry unused buffers into the next batch so a single-packet read needs
	// only one new lease.
	maxSize := min(u.config.Pool.BufferSize(), envelope.MaxDatagram)
	kept := 0
	for _, b := range u.buffers {
		if !b.IsZero() {
			u.buffers[kept] = b
			kept++
		}
	}
	clear(u.buffers[kept:])
	for i := range min(len(dst), BatchSize) {
		b := u.buffers[i]
		if b.IsZero() {
			var ok bool
			b, ok = u.config.Pool.Acquire()
			if !ok {
				break
			}
			b = b.Window(0, maxSize)
			u.buffers[i] = b
		}
		u.rx.prepareReceive(i, b.Bytes())
		u.prepared++
	}
	if u.prepared == 0 {
		u.dropping, u.prepared = true, 1
		u.rx.prepareReceive(0, u.discard[:])
	}
	err := u.raw.Read(u.receiveReady)
	if err == nil {
		err = u.receiveErr
	} else if u.closed.Load() {
		// RawConn can return the poller's close error when a listener is replaced.
		err = os.ErrClosed
	}
	if u.dropping {
		if u.received != 0 {
			u.noBuffer.Add(uint64(u.received))
		}
		return 0, err
	}
	n := 0
	for i := range u.received {
		b := u.buffers[i]
		h := &u.rx.headers[i]
		remote, valid := decodeAddress(&u.rx.addresses[i], h.Hdr.Namelen)
		if h.Hdr.Flags&unix.MSG_TRUNC != 0 || int(h.Len) > maxSize || !valid {
			u.truncated.Add(1)
			continue
		}
		u.buffers[i] = buffer.Buffer{}
		dst[n] = node.Packet{Buffer: b.Window(0, int(h.Len)), Local: u.local, Remote: remote}
		n++
	}
	return n, err
}

func (u *UDP) receiveGRO(dst []node.Packet) (int, error) {
	maxSize := min(u.config.Pool.BufferSize(), envelope.MaxDatagram)
	if u.groMsg < u.groCount {
		return u.drainGRO(dst, maxSize), nil
	}
	u.prepared, u.received, u.receiveErr = min(len(dst), groBatchSize), 0, nil
	for i := range u.prepared {
		u.rx.resetGRO(i, groControlSize)
	}
	err := u.raw.Read(u.receiveReady)
	if err == nil {
		err = u.receiveErr
	} else if u.closed.Load() {
		err = os.ErrClosed
	}
	u.groMsg, u.groCount, u.groOffset = 0, u.received, 0
	return u.drainGRO(dst, maxSize), err
}

func (u *UDP) drainGRO(dst []node.Packet, maxSize int) int {
	n := 0
	for u.groMsg < u.groCount && n < len(dst) {
		i := u.groMsg
		h := &u.rx.headers[i]
		total := int(h.Len)
		remote, valid := decodeAddress(&u.rx.addresses[i], h.Hdr.Namelen)
		if !valid || h.Hdr.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || total > groSlotSize || int(h.Hdr.Controllen) > groControlSize {
			u.truncated.Add(1)
			u.groMsg++
			u.groOffset = 0
			continue
		}
		gsoSize, gsoOK := parseGROSize(u.groControls[i][:h.Hdr.Controllen])
		if !gsoOK {
			u.truncated.Add(1)
			u.groMsg++
			u.groOffset = 0
			continue
		}
		base := i * groSlotSize
		if gsoSize == 0 {
			if total > maxSize {
				u.truncated.Add(1)
				u.groMsg++
				u.groOffset = 0
				continue
			}
			b, ok := u.config.Pool.Acquire()
			if !ok {
				if n > 0 {
					return n
				}
				u.noBuffer.Add(1)
				u.groMsg++
				u.groOffset = 0
				continue
			}
			b = b.Window(0, total)
			copy(b.Bytes(), u.groBufs[base:base+total])
			dst[n] = node.Packet{Buffer: b, Local: u.local, Remote: remote}
			n++
			u.groMsg++
			u.groOffset = 0
			continue
		}
		for u.groOffset < total && n < len(dst) {
			segLen := min(gsoSize, total-u.groOffset)
			if segLen > maxSize {
				u.truncated.Add(1)
				u.groOffset += segLen
				continue
			}
			b, ok := u.config.Pool.Acquire()
			if !ok {
				if n > 0 {
					// Return already-acquired packets and resume from the saved
					// GRO cursor on the next Receive once buffers free up.
					return n
				}
				u.noBuffer.Add(1)
				u.groOffset += segLen
				continue
			}
			b = b.Window(0, segLen)
			copy(b.Bytes(), u.groBufs[base+u.groOffset:base+u.groOffset+segLen])
			dst[n] = node.Packet{Buffer: b, Local: u.local, Remote: remote}
			n++
			u.groOffset += segLen
		}
		if u.groOffset >= total {
			u.groMsg++
			u.groOffset = 0
		}
	}
	return n
}

// parseGROSize extracts the UDP_GRO segment size from received ancillary data.
// A zero size with ok=true means the datagram was not coalesced.
func parseGROSize(ctrl []byte) (int, bool) {
	for len(ctrl) >= unix.CmsgLen(0) {
		hdr, data, rem, err := unix.ParseOneSocketControlMessage(ctrl)
		if err != nil {
			return 0, false
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO {
			switch len(data) {
			case 2:
				size := int(binary.NativeEndian.Uint16(data))
				return size, size > 0
			case 4:
				size := int(int32(binary.NativeEndian.Uint32(data)))
				return size, size > 0
			default:
				return 0, false
			}
		}
		ctrl = rem
	}
	return 0, true
}

func (u *UDP) readReady(fd uintptr) bool {
	for {
		u.readCalls.Add(1)
		n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&u.rx.headers[0])), uintptr(u.prepared), unix.MSG_DONTWAIT|unix.MSG_TRUNC, 0, 0)
		runtime.KeepAlive(u)
		if errno == unix.EINTR {
			continue
		}
		if errno == unix.EAGAIN {
			return false
		}
		if errno != 0 {
			u.receiveErrors.Add(1)
			u.receiveErr = errno
		} else {
			u.received = int(n)
		}
		return true
	}
}

// SendBatch owns and releases every datagram's buffer and reports each requested
// completion once, even if the socket closes. If sendmmsg sends only a prefix,
// the next attempt starts at the first unsent packet and rechecks expirations.
func (u *UDP) SendBatch(actions []node.UDPSend) error {
	u.sendErr = nil
	if len(actions) > BatchSize {
		for _, a := range actions {
			u.finish(a, 0, unix.EINVAL)
		}
		return u.sendErr
	}
	u.prepareSend(actions)
	u.writeBlocked = false
	for u.first < u.end {
		now := u.config.Now()
		if now >= u.expires {
			u.discardExpired(now)
			if u.first == u.end {
				break
			}
		}
		// Arm a poll write deadline only after a real EAGAIN (or to update/clear
		// a previously armed deadline after earlier expiring packets finish).
		if u.writeBlocked || u.writeDeadline != node.Never && u.expires != u.writeDeadline {
			var until time.Time
			if u.expires != node.Never {
				until = time.Now().Add(time.Duration(u.expires - u.config.Now()))
			}
			if err := u.file.SetWriteDeadline(until); err != nil {
				u.failAll(err)
				break
			}
			u.writeDeadline = u.expires
			u.writeBlocked = false
		}
		err := u.raw.Write(u.sendReady)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			u.failAll(err)
		}
	}
	if u.writeDeadline != node.Never {
		_ = u.file.SetWriteDeadline(time.Time{})
		u.writeDeadline = node.Never
	}
	return u.sendErr
}

func (u *UDP) prepareSend(actions []node.UDPSend) {
	u.first, u.end, u.expires = 0, 0, node.Never
	now := u.config.Now()
	for _, a := range actions {
		var err error
		switch {
		case a.Expires != 0 && now >= a.Expires:
			err = node.ErrExpired
		case !a.Remote.IsValid() || a.Remote.Port() == 0 || a.Remote.Addr().Zone() != "" || a.Remote.Addr().Is4In6() || a.Remote.Addr().Is4() != u.local.Addr().Is4():
			err = ErrAddress
		case a.Local.IsValid() && a.Local != u.local:
			err = ErrAddress
		case a.Buffer.Len() == 0 || a.Buffer.Len() > envelope.MaxDatagram:
			err = unix.EMSGSIZE
		}
		if err == nil {
			err = a.Seal(rand.Reader)
		}
		if err != nil {
			u.finish(a, 0, err)
			continue
		}
		u.actions[u.end] = a
		u.tx.prepareSend(u.end, a.Buffer.Bytes(), a.Remote)
		u.end++
		if a.Expires != 0 {
			u.expires = min(u.expires, a.Expires)
		}
	}
	u.segments.prepare(0, u.actions[:u.end], &u.tx)
}

func (u *UDP) discardExpired(now node.Time) {
	end := u.first
	u.expires = node.Never
	for i := u.first; i < u.end; i++ {
		a := &u.actions[i]
		if a.Expires != 0 {
			if now >= a.Expires {
				u.finish(*a, 0, node.ErrExpired)
				continue
			}
			u.expires = min(u.expires, a.Expires)
		}
		if end != i {
			u.actions[end] = *a
			u.tx.prepareSend(end, a.Buffer.Bytes(), a.Remote)
		}
		end++
	}
	clear(u.actions[end:u.end])
	if end != u.end && u.segments.end != 0 {
		u.segments.prepare(u.first, u.actions[:end], &u.tx)
	}
	u.end = end
}

func (u *UDP) writeReady(fd uintptr) bool {
	now := u.config.Now()
	if now >= u.expires {
		// The outer loop removes expired actions and updates the poll deadline.
		return true
	}
	p := &u.segments
	headers := u.tx.headers[u.first:u.end]
	if p.first < p.end {
		headers = p.headers[p.first:p.end]
	}
	u.writeCalls.Add(1)
	n, err := u.sendCall(fd, headers)
	if err == unix.EAGAIN {
		if u.expires != node.Never && u.expires != u.writeDeadline {
			// Return to SendBatch to arm the poll write deadline before waiting.
			u.writeBlocked = true
			return true
		}
		return false
	}
	if err == unix.EINTR {
		return true
	}
	if n != 0 && p.first < p.end {
		p.first += n
		n = p.ends[p.first-1] - u.first
	}
	sent := u.actions[u.first : u.first+n]
	for i := range sent {
		u.finish(sent[i], now, nil)
	}
	clear(sent)
	u.first += n
	if err != nil && u.first < u.end {
		if p.first < p.end {
			// Offload can fail on a particular route. Try the same suffix
			// as ordinary datagrams before reporting any send failure.
			if p.ends[p.first] > u.first+1 {
				p.first, p.end = 0, 0
				return true
			}
			p.first++
		}
		u.finish(u.actions[u.first], 0, err)
		u.actions[u.first] = node.UDPSend{}
		u.first++
	}
	// If the earliest action has already completed, the deadline can wake
	// the writer early. Only then do we scan the unsent actions again.
	return true
}

func (u *UDP) finish(a node.UDPSend, at node.Time, err error) {
	a.Buffer.Release()
	if err != nil {
		u.sendDrops.Add(1)
	}
	if err != nil && u.sendErr == nil {
		u.sendErr = err
	}
	if a.Report {
		if err == unix.EMSGSIZE {
			err = errDatagramTooLarge
		}
		u.config.Complete(node.Event{Kind: node.SendDone, Op: a.Op, At: at, Err: err})
	}
}
func (u *UDP) failAll(err error) {
	pending := u.actions[u.first:u.end]
	for i := range pending {
		u.finish(pending[i], 0, err)
	}
	clear(pending)
	u.first = u.end
}

func (p *segmentBatch) prepare(first int, actions []node.UDPSend, tx *messages) {
	p.first, p.end = 0, 0
	if len(actions)-first < 2 {
		return
	}
	// Stay within Linux's segment limit and the IP packet size limit,
	// including space for an IPv6 header and the UDP header.
	const maxSegments = min(64, (65535-40-8)/envelope.MaxDatagram)
	controls := 0
	for i := first; i < len(actions); {
		packet := &actions[i]
		size, limit := packet.Buffer.Len(), min(len(actions), i+maxSegments)
		end := i + 1
		for size > 0 && end < limit {
			next := &actions[end]
			if next.Remote != packet.Remote {
				break
			}
			nextLen := next.Buffer.Len()
			if nextLen != size {
				// Linux UDP_SEGMENT splits a contiguous payload by gso_size,
				// allowing one non-empty shorter trailing datagram at the end.
				if nextLen > 0 && nextLen < size {
					end++
				}
				break
			}
			end++
		}
		p.headers[p.end] = tx.headers[i]
		if end > i+1 {
			c := &p.controls[controls]
			c.header.Level, c.header.Type = unix.SOL_UDP, unix.UDP_SEGMENT
			c.header.SetLen(unix.CmsgLen(2))
			c.size = uint16(size)
			h := &p.headers[p.end].Hdr
			h.Control = (*byte)(unsafe.Pointer(c))
			h.SetControllen(unix.CmsgLen(2))
			h.SetIovlen(end - i)
			controls++
		}
		p.ends[p.end] = end
		p.end++
		i = end
	}
	if controls == 0 {
		p.end = 0
	}
}

func (m *messages) init() {
	for i := range m.headers {
		h := &m.headers[i].Hdr
		h.Name = (*byte)(unsafe.Pointer(&m.addresses[i]))
		h.Iov = &m.vectors[i]
		h.SetIovlen(1)
	}
}

func (m *messages) prepareReceive(i int, data []byte) {
	v := &m.vectors[i]
	v.Base = unsafe.SliceData(data)
	v.SetLen(len(data))
	// recvmmsg replaces Namelen with the size of the received address.
	m.headers[i].Hdr.Namelen = unix.SizeofSockaddrAny
}

func (m *messages) initGRO(i int, data, control []byte) {
	v := &m.vectors[i]
	v.Base = unsafe.SliceData(data)
	v.SetLen(len(data))
	h := &m.headers[i].Hdr
	h.Control = unsafe.SliceData(control)
	h.SetControllen(len(control))
	h.Namelen = unix.SizeofSockaddrAny
	h.Flags = 0
}

func (m *messages) resetGRO(i, controlLen int) {
	h := &m.headers[i].Hdr
	h.Namelen = unix.SizeofSockaddrAny
	h.SetControllen(controlLen)
	h.Flags = 0
}

func (m *messages) prepareSend(i int, data []byte, remote netip.AddrPort) {
	h, v, a := &m.headers[i], &m.vectors[i], &m.addresses[i]
	v.Base = unsafe.SliceData(data)
	v.SetLen(len(data))
	if remote.Addr().Is4() {
		s := (*unix.RawSockaddrInet4)(unsafe.Pointer(a))
		s.Family = unix.AF_INET
		s.Addr = remote.Addr().As4()
		binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2), remote.Port())
		h.Hdr.Namelen = unix.SizeofSockaddrInet4
	} else {
		s := (*unix.RawSockaddrInet6)(unsafe.Pointer(a))
		s.Family = unix.AF_INET6
		s.Addr = remote.Addr().As16()
		binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2), remote.Port())
		h.Hdr.Namelen = unix.SizeofSockaddrInet6
	}
}

func decodeAddress(a *unix.RawSockaddrAny, size uint32) (netip.AddrPort, bool) {
	switch a.Addr.Family {
	case unix.AF_INET:
		if size < unix.SizeofSockaddrInet4 {
			break
		}
		s := (*unix.RawSockaddrInet4)(unsafe.Pointer(a))
		port := binary.BigEndian.Uint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2))
		return netip.AddrPortFrom(netip.AddrFrom4(s.Addr), port), true
	case unix.AF_INET6:
		if size < unix.SizeofSockaddrInet6 {
			break
		}
		s := (*unix.RawSockaddrInet6)(unsafe.Pointer(a))
		if s.Scope_id != 0 {
			break
		}
		port := binary.BigEndian.Uint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2))
		return netip.AddrPortFrom(netip.AddrFrom16(s.Addr), port), true
	}
	return netip.AddrPort{}, false
}

func sendMessages(fd uintptr, messages []unix.Mmsghdr) (int, error) {
	n, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&messages[0])), uintptr(len(messages)), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL, 0, 0)
	runtime.KeepAlive(messages)
	if errno != 0 {
		return 0, errno
	}
	return int(n), nil
}

// raiseSocketBuffer lifts a socket buffer floor to at least size (which Linux
// doubles internally for sk_buff accounting) without shrinking an already
// larger system default. It prefers CAP_NET_ADMIN's forced option and falls
// back to the ordinary option inside unprivileged user namespaces only when
// the kernel's ordinary ceiling (rmem_max/wmem_max) is readable and confirmed
// to raise the current buffer size.
func raiseSocketBuffer(fd, opt, forceOpt, size int) error {
	current, curErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt)
	if curErr == nil && current >= 2*size {
		return nil
	}
	err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, forceOpt, size)
	if !errors.Is(err, unix.EPERM) {
		return err
	}
	if curErr == nil {
		maxVal, ok := readSocketBufferMax(opt)
		if !shouldFallbackRaiseSocketBuffer(current, size, maxVal, ok) {
			return nil
		}
	}
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, opt, size)
}

func shouldFallbackRaiseSocketBuffer(current, size, maxVal int, hasMax bool) bool {
	return hasMax && current < 2*min(size, maxVal)
}

func readSocketBufferMax(opt int) (int, bool) {
	var path string
	switch opt {
	case unix.SO_RCVBUF:
		path = "/proc/sys/net/core/rmem_max"
	case unix.SO_SNDBUF:
		path = "/proc/sys/net/core/wmem_max"
	default:
		return 0, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return v, err == nil && v > 0
}
