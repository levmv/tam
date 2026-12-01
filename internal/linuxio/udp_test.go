package linuxio

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/node"
	"tam/internal/wire"
)

func TestPartialSendRechecksExpiryAndReportsOnce(t *testing.T) {
	pool, err := buffer.NewPool(4, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	var results []node.Event
	now := node.Time(1)
	u := &UDP{local: netip.MustParseAddrPort("127.0.0.1:9000"), config: UDPConfig{Pool: pool, Now: func() node.Time { return now }, Complete: func(ev node.Event) { results = append(results, ev) }}}
	u.tx.init()
	var actions [4]node.UDPSend
	for i := range 4 {
		b, _ := pool.Acquire()
		b = b.Window(0, i+1)
		b.Bytes()[0] = byte(i)
		actions[i] = node.UDPSend{Buffer: b, Remote: netip.MustParseAddrPort("127.0.0.1:9001"), Report: true, Op: node.OpID{Instance: 1, Seq: uint64(i + 1)}}
	}
	actions[1].Expires = 2
	u.prepareSend(actions[:])
	calls := 0
	u.sendCall = func(_ uintptr, m []unix.Mmsghdr) (int, error) {
		calls++
		switch calls {
		case 1:
			if len(m) != 4 || *m[0].Hdr.Iov.Base != 0 {
				t.Fatal("wrong first batch")
			}
			return 1, nil
		case 2:
			if len(m) != 2 || *m[0].Hdr.Iov.Base != 2 {
				t.Fatal("sent prefix repeated or expired packet retained")
			}
			return 0, unix.EMSGSIZE
		case 3:
			if len(m) != 1 || *m[0].Hdr.Iov.Base != 3 {
				t.Fatal("error discarded unrelated suffix")
			}
			return 1, nil
		}
		panic("unexpected send")
	}
	u.writeReady(0)
	now = 3
	if !u.writeReady(0) || calls != 1 {
		t.Fatal("expired batch reached sendmmsg")
	}
	u.discardExpired(now)
	u.writeReady(0)
	now = 4
	u.writeReady(0)
	if calls != 3 || u.first != u.end || pool.InUse() != 0 || len(results) != 4 {
		t.Fatal("send ownership or completion count", calls, u.end-u.first, pool.InUse(), results)
	}
	if results[0].Op.Seq != 1 || results[0].At != 1 || results[0].Err != nil || !errors.Is(results[1].Err, node.ErrExpired) || !errors.Is(results[2].Err, unix.EMSGSIZE) || results[3].At != 4 || results[3].Err != nil {
		t.Fatal("wrong send outcomes", results)
	}
	if !errors.Is(results[2].Err, node.ErrDatagramTooLarge) {
		t.Fatal("adapter did not report the datagram size failure")
	}
}

func TestSegmentedSendFallsBackAfterPartialWrite(t *testing.T) {
	pool, err := buffer.NewPool(5, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort("127.0.0.1:9000")
	remote := netip.MustParseAddrPort("127.0.0.1:9001")
	other := netip.MustParseAddrPort("127.0.0.1:9002")
	var results []node.Event
	u := &UDP{local: local, config: UDPConfig{
		Now:      func() node.Time { return 1 },
		Complete: func(ev node.Event) { results = append(results, ev) },
	}}
	u.tx.init()
	var actions [5]node.UDPSend
	for i, addr := range [5]netip.AddrPort{remote, remote, other, other, remote} {
		b, _ := pool.Acquire()
		b = b.Window(0, 64)
		b.Bytes()[0] = byte(i)
		actions[i] = node.UDPSend{Report: true, Op: node.OpID{Instance: 1, Seq: uint64(i + 1)},
			Buffer: b, Remote: addr}
	}
	u.prepareSend(actions[:])
	calls := 0
	u.sendCall = func(_ uintptr, m []unix.Mmsghdr) (int, error) {
		calls++
		group := func(h unix.Msghdr, first byte, addr netip.AddrPort) {
			t.Helper()
			if h.Iovlen != 2 || h.Control == nil {
				t.Fatal("missing segment group")
			}
			control := (*segmentControl)(unsafe.Pointer(h.Control))
			if control.header.Type != unix.UDP_SEGMENT || control.size != 64 {
				t.Fatalf("wrong segment control: %+v", control)
			}
			dst, ok := decodeAddress((*unix.RawSockaddrAny)(unsafe.Pointer(h.Name)), h.Namelen)
			vectors := unsafe.Slice(h.Iov, 2)
			if !ok || dst != addr || *vectors[0].Base != first || *vectors[1].Base != first+1 {
				t.Fatal("wrong segment address or packet order")
			}
		}
		switch calls {
		case 1:
			if len(m) != 3 {
				t.Fatalf("got %d messages, want 3", len(m))
			}
			group(m[0].Hdr, 0, remote)
			group(m[1].Hdr, 2, other)
			return 1, nil
		case 2, 3:
			if len(m) != 2 {
				t.Fatalf("got %d remaining messages, want 2", len(m))
			}
			group(m[0].Hdr, 2, other)
			if calls == 2 {
				return 0, unix.EAGAIN
			}
			return 0, unix.EMSGSIZE
		case 4:
			if len(m) != 3 {
				t.Fatalf("got %d fallback messages, want 3", len(m))
			}
			for i, msg := range m {
				if msg.Hdr.Iovlen != 1 || msg.Hdr.Control != nil || *msg.Hdr.Iov.Base != byte(i+2) {
					t.Fatalf("wrong fallback message at %d", i)
				}
			}
			return 3, nil
		}
		t.Fatal("unexpected send")
		return 0, nil
	}
	for _, ready := range []bool{true, false, true, true} {
		if got := u.writeReady(0); got != ready {
			t.Fatalf("attempt %d returned %t, want %t", calls, got, ready)
		}
	}
	if len(results) != len(actions) || pool.InUse() != 0 || u.first != u.end || u.sendErr != nil {
		t.Fatalf("wrong ownership or completion: %+v, pool in use %d, send error %v", results, pool.InUse(), u.sendErr)
	}
	for i, ev := range results {
		if ev.Op != actions[i].Op || ev.Err != nil || ev.At != 1 {
			t.Fatalf("wrong completion for action %d: %+v", i, ev)
		}
	}
}

func TestWriteReadyRequestsDeadlineOnEAGAINWithExpiry(t *testing.T) {
	pool, err := buffer.NewPool(1, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pool.Acquire()
	b = b.Window(0, 16)
	u := &UDP{
		local:         netip.MustParseAddrPort("127.0.0.1:9000"),
		writeDeadline: node.Never,
		config:        UDPConfig{Now: func() node.Time { return 10 }, Complete: func(node.Event) {}},
		sendCall:      func(uintptr, []unix.Mmsghdr) (int, error) { return 0, unix.EAGAIN },
	}
	u.tx.init()
	u.prepareSend([]node.UDPSend{{Buffer: b, Remote: netip.MustParseAddrPort("127.0.0.1:9001"), Expires: 100}})

	// First EAGAIN with an unarmed deadline returns true so SendBatch arms the poll timer.
	if !u.writeReady(0) || !u.writeBlocked {
		t.Fatalf("first EAGAIN did not request write deadline: writeBlocked=%t", u.writeBlocked)
	}
	// Once SendBatch arms the deadline, subsequent EAGAIN returns false so raw.Write parks.
	u.writeDeadline = u.expires
	u.writeBlocked = false
	if u.writeReady(0) || u.writeBlocked {
		t.Fatalf("second EAGAIN did not yield to poller: writeBlocked=%t", u.writeBlocked)
	}
	u.failAll(unix.ECANCELED)
	if pool.InUse() != 0 {
		t.Fatalf("leaked %d buffers", pool.InUse())
	}
}

func TestRaiseSocketBufferDoesNotShrink(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)

	if err := raiseSocketBuffer(fd, unix.SO_RCVBUF, unix.SO_RCVBUFFORCE, udpSocketBuffer); err != nil {
		t.Fatalf("raiseSocketBuffer(4MiB): %v", err)
	}
	raised, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatal(err)
	}
	// Requesting a smaller floor must never reduce an already larger buffer.
	if err := raiseSocketBuffer(fd, unix.SO_RCVBUF, unix.SO_RCVBUFFORCE, 16<<10); err != nil {
		t.Fatalf("raiseSocketBuffer(16KiB): %v", err)
	}
	after, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatal(err)
	}
	if after < raised {
		t.Fatalf("raiseSocketBuffer shrank socket buffer from %d to %d", raised, after)
	}
}

func TestShouldFallbackRaiseSocketBuffer(t *testing.T) {
	tests := []struct {
		name    string
		current int
		size    int
		maxVal  int
		hasMax  bool
		want    bool
	}{
		{"unreadable sysctl preserves current", 1 << 20, 4 << 20, 0, false, false},
		{"current above 2*rmem_max must not shrink", 1 << 20, 4 << 20, 212992, true, false},
		{"current at 2*rmem_max is no-op", 425984, 4 << 20, 212992, true, false},
		{"current below 2*rmem_max raises", 212992, 4 << 20, 212992, true, true},
		{"current below 2*size with high rmem_max raises", 256 << 10, 4 << 20, 8 << 20, true, true},
		{"current already at 2*size is no-op", 8 << 20, 4 << 20, 16 << 20, true, false},
	}
	for _, tc := range tests {
		if got := shouldFallbackRaiseSocketBuffer(tc.current, tc.size, tc.maxVal, tc.hasMax); got != tc.want {
			t.Fatalf("%s: got %t, want %t", tc.name, got, tc.want)
		}
	}
}

func makeCmsg(level, typ int32, payload []byte) []byte {
	buf := make([]byte, unix.CmsgSpace(len(payload)))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
	hdr.Level = level
	hdr.Type = typ
	hdr.SetLen(unix.CmsgLen(len(payload)))
	copy(buf[unix.CmsgLen(0):], payload)
	return buf
}

func TestParseGROSize(t *testing.T) {
	if size, ok := parseGROSize(nil); !ok || size != 0 {
		t.Fatalf("empty cmsg: got (%d, %t), want (0, true)", size, ok)
	}
	var b2 [2]byte
	binary.NativeEndian.PutUint16(b2[:], 1390)
	if size, ok := parseGROSize(makeCmsg(unix.SOL_UDP, unix.UDP_GRO, b2[:])); !ok || size != 1390 {
		t.Fatalf("uint16 UDP_GRO: got (%d, %t), want (1390, true)", size, ok)
	}
	var b4 [4]byte
	binary.NativeEndian.PutUint32(b4[:], 1390)
	if size, ok := parseGROSize(makeCmsg(unix.SOL_UDP, unix.UDP_GRO, b4[:])); !ok || size != 1390 {
		t.Fatalf("int32 UDP_GRO: got (%d, %t), want (1390, true)", size, ok)
	}
	// Unrelated cmsg followed by UDP_GRO.
	combined := append(makeCmsg(unix.SOL_IP, unix.IP_TTL, b4[:]), makeCmsg(unix.SOL_UDP, unix.UDP_GRO, b4[:])...)
	if size, ok := parseGROSize(combined); !ok || size != 1390 {
		t.Fatalf("trailing UDP_GRO: got (%d, %t), want (1390, true)", size, ok)
	}
	// Invalid sizes and malformed cmsg must be rejected.
	binary.NativeEndian.PutUint32(b4[:], 0)
	if _, ok := parseGROSize(makeCmsg(unix.SOL_UDP, unix.UDP_GRO, b4[:])); ok {
		t.Fatal("zero UDP_GRO size accepted")
	}
	if _, ok := parseGROSize(makeCmsg(unix.SOL_UDP, unix.UDP_GRO, []byte{1, 2, 3})); ok {
		t.Fatal("3-byte UDP_GRO payload accepted")
	}
	bad := makeCmsg(unix.SOL_UDP, unix.UDP_GRO, b4[:])
	(*unix.Cmsghdr)(unsafe.Pointer(&bad[0])).Len = 4
	if _, ok := parseGROSize(bad); ok {
		t.Fatal("malformed cmsghdr accepted")
	}
}

func TestDrainGROSplitsUnevenSegmentsAndSpansCalls(t *testing.T) {
	pool, err := buffer.NewPool(16, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort("127.0.0.1:9000")
	remote := netip.MustParseAddrPort("127.0.0.1:9001")
	u := &UDP{
		local:       local,
		config:      UDPConfig{Pool: pool},
		gro:         true,
		groBufs:     make([]byte, 4*groSlotSize),
		groControls: make([][groControlSize]byte, 4),
	}
	u.rx.init()
	for i := range 4 {
		u.rx.initGRO(i, u.groBufs[i*groSlotSize:(i+1)*groSlotSize], u.groControls[i][:])
		s := (*unix.RawSockaddrInet4)(unsafe.Pointer(&u.rx.addresses[i]))
		s.Family = unix.AF_INET
		s.Addr = remote.Addr().As4()
		binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2), remote.Port())
		u.rx.headers[i].Hdr.Namelen = unix.SizeofSockaddrInet4
	}

	// Slot 0: coalesced 3 full segments of 100 bytes + 1 trailing 40-byte segment.
	slot0 := u.groBufs[0:340]
	for seg := range 3 {
		slot0[seg*100] = byte(seg + 1)
	}
	slot0[300] = 4
	var gso [4]byte
	binary.NativeEndian.PutUint32(gso[:], 100)
	cmsg := makeCmsg(unix.SOL_UDP, unix.UDP_GRO, gso[:])
	copy(u.groControls[0][:], cmsg)
	u.rx.headers[0].Len = 340
	u.rx.headers[0].Hdr.SetControllen(len(cmsg))

	// Slot 1: MSG_CTRUNC -> must be counted as truncated and skipped.
	u.rx.headers[1].Len = 64
	u.rx.headers[1].Hdr.Flags = unix.MSG_CTRUNC
	u.rx.headers[1].Hdr.SetControllen(0)

	// Slot 2: uncoalesced oversized datagram -> truncated and skipped.
	u.rx.headers[2].Len = 200
	u.rx.headers[2].Hdr.SetControllen(0)

	// Slot 3: uncoalesced valid 50-byte datagram.
	u.groBufs[3*groSlotSize] = 5
	u.rx.headers[3].Len = 50
	u.rx.headers[3].Hdr.SetControllen(0)

	u.groMsg, u.groCount, u.groOffset = 0, 4, 0

	// Drain in tiny chunks of 2 to verify pending-cursor continuity across calls.
	var got []node.Packet
	var dst [2]node.Packet
	for u.groMsg < u.groCount {
		n := u.drainGRO(dst[:], 120)
		got = append(got, dst[:n]...)
	}
	wantLens := []int{100, 100, 100, 40, 50}
	if len(got) != len(wantLens) {
		t.Fatalf("got %d packets, want %d", len(got), len(wantLens))
	}
	for i, p := range got {
		if p.Local != local || p.Remote != remote || p.Buffer.Len() != wantLens[i] || p.Buffer.Bytes()[0] != byte(i+1) {
			t.Fatalf("packet %d mismatch: len=%d tag=%d remote=%v", i, p.Buffer.Len(), p.Buffer.Bytes()[0], p.Remote)
		}
		p.Buffer.Release()
	}
	if u.Stats().Truncated != 2 || pool.InUse() != 0 {
		t.Fatalf("unexpected stats=%+v inUse=%d", u.Stats(), pool.InUse())
	}
}

func TestDrainGROPreservesRemainderOnTransientPoolExhaustion(t *testing.T) {
	pool, err := buffer.NewPool(1, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort("127.0.0.1:9000")
	remote := netip.MustParseAddrPort("127.0.0.1:9001")
	u := &UDP{
		local:       local,
		config:      UDPConfig{Pool: pool},
		gro:         true,
		groBufs:     make([]byte, groSlotSize),
		groControls: make([][groControlSize]byte, 1),
	}
	u.rx.init()
	u.rx.initGRO(0, u.groBufs[:groSlotSize], u.groControls[0][:])
	s := (*unix.RawSockaddrInet4)(unsafe.Pointer(&u.rx.addresses[0]))
	s.Family = unix.AF_INET
	s.Addr = remote.Addr().As4()
	binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2), remote.Port())
	u.rx.headers[0].Hdr.Namelen = unix.SizeofSockaddrInet4

	// Coalesced 3 segments of 64 bytes each; pool has capacity 1.
	for seg := range 3 {
		u.groBufs[seg*64] = byte(seg + 1)
	}
	var gso [4]byte
	binary.NativeEndian.PutUint32(gso[:], 64)
	cmsg := makeCmsg(unix.SOL_UDP, unix.UDP_GRO, gso[:])
	copy(u.groControls[0][:], cmsg)
	u.rx.headers[0].Len = 192
	u.rx.headers[0].Hdr.SetControllen(len(cmsg))
	u.groMsg, u.groCount, u.groOffset = 0, 1, 0

	var dst [4]node.Packet
	for want := byte(1); want <= 3; want++ {
		n := u.drainGRO(dst[:], 128)
		if n != 1 || dst[0].Buffer.Len() != 64 || dst[0].Buffer.Bytes()[0] != want {
			t.Fatalf("segment %d: got n=%d len=%d tag=%v", want, n, dst[0].Buffer.Len(), dst[0].Buffer.Bytes())
		}
		dst[0].Buffer.Release()
	}
	if u.groMsg != u.groCount || u.Stats().NoBuffer != 0 || pool.InUse() != 0 {
		t.Fatalf("transient exhaustion dropped packets or leaked: msg=%d/%d stats=%+v inUse=%d",
			u.groMsg, u.groCount, u.Stats(), pool.InUse())
	}

	// With zero free buffers at entry (n == 0), segments must be dropped rather
	// than spinning forever.
	held, _ := pool.Acquire()
	u.groMsg, u.groCount, u.groOffset = 0, 1, 0
	if n := u.drainGRO(dst[:], 128); n != 0 || u.groMsg != u.groCount || u.Stats().NoBuffer != 3 {
		t.Fatalf("empty pool did not drop coalesced segments: n=%d msg=%d/%d stats=%+v",
			n, u.groMsg, u.groCount, u.Stats())
	}
	held.Release()
}

func TestDrainGROKeepsValidShortTailWhenGSOSizeExceedsMax(t *testing.T) {
	pool, err := buffer.NewPool(4, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort("127.0.0.1:9000")
	remote := netip.MustParseAddrPort("127.0.0.1:9001")
	u := &UDP{
		local:       local,
		config:      UDPConfig{Pool: pool},
		gro:         true,
		groBufs:     make([]byte, groSlotSize),
		groControls: make([][groControlSize]byte, 1),
	}
	u.rx.init()
	u.rx.initGRO(0, u.groBufs[:groSlotSize], u.groControls[0][:])
	s := (*unix.RawSockaddrInet4)(unsafe.Pointer(&u.rx.addresses[0]))
	s.Family = unix.AF_INET
	s.Addr = remote.Addr().As4()
	binary.BigEndian.PutUint16(unsafe.Slice((*byte)(unsafe.Pointer(&s.Port)), 2), remote.Port())
	u.rx.headers[0].Hdr.Namelen = unix.SizeofSockaddrInet4

	// Two oversized 200-byte segments followed by a valid 50-byte tail (maxSize = 120).
	u.groBufs[400] = 0x7a
	var gso [4]byte
	binary.NativeEndian.PutUint32(gso[:], 200)
	cmsg := makeCmsg(unix.SOL_UDP, unix.UDP_GRO, gso[:])
	copy(u.groControls[0][:], cmsg)
	u.rx.headers[0].Len = 450
	u.rx.headers[0].Hdr.SetControllen(len(cmsg))
	u.groMsg, u.groCount, u.groOffset = 0, 1, 0

	var dst [4]node.Packet
	n := u.drainGRO(dst[:], 120)
	if n != 1 || dst[0].Buffer.Len() != 50 || dst[0].Buffer.Bytes()[0] != 0x7a {
		t.Fatalf("short tail lost or corrupted: n=%d", n)
	}
	dst[0].Buffer.Release()
	if u.Stats().Truncated != 2 || pool.InUse() != 0 {
		t.Fatalf("unexpected stats=%+v inUse=%d", u.Stats(), pool.InUse())
	}
}

func TestSegmentBatchIncludesTrailingShortDatagram(t *testing.T) {
	pool, err := buffer.NewPool(8, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddrPort("127.0.0.1:9000")
	remote := netip.MustParseAddrPort("127.0.0.1:9001")
	u := &UDP{local: local, config: UDPConfig{
		Now:      func() node.Time { return 1 },
		Complete: func(node.Event) {},
	}}
	u.tx.init()

	// Sequence: [1280, 1280, 400, 1280, 1300, 300] to the same remote:
	//   group 0: [1280, 1280, 400] (gso_size=1280, iovlen=3)
	//   group 1: [1280]            (next is 1300 > 1280, so single unsegmented)
	//   group 2: [1300, 300]       (gso_size=1300, iovlen=2)
	sizes := []int{1280, 1280, 400, 1280, 1300, 300}
	actions := make([]node.UDPSend, len(sizes))
	for i, sz := range sizes {
		b, ok := pool.Acquire()
		if !ok {
			t.Fatal("pool exhausted")
		}
		b = b.Window(0, sz)
		b.Bytes()[0] = byte(i)
		actions[i] = node.UDPSend{Buffer: b, Remote: remote}
	}
	u.prepareSend(actions)
	if u.segments.end != 3 {
		t.Fatalf("got %d segment messages, want 3", u.segments.end)
	}
	check := func(idx, wantEnd, wantIov int, wantGSO uint16) {
		t.Helper()
		if u.segments.ends[idx] != wantEnd {
			t.Fatalf("msg %d end=%d, want %d", idx, u.segments.ends[idx], wantEnd)
		}
		h := u.segments.headers[idx].Hdr
		if int(h.Iovlen) != wantIov {
			t.Fatalf("msg %d iovlen=%d, want %d", idx, h.Iovlen, wantIov)
		}
		if wantGSO == 0 {
			if h.Control != nil {
				t.Fatalf("msg %d unexpectedly set UDP_SEGMENT", idx)
			}
			return
		}
		if h.Control == nil {
			t.Fatalf("msg %d missing UDP_SEGMENT control", idx)
		}
		c := (*segmentControl)(unsafe.Pointer(h.Control))
		if c.header.Type != unix.UDP_SEGMENT || c.size != wantGSO {
			t.Fatalf("msg %d control=%+v, want UDP_SEGMENT size=%d", idx, c, wantGSO)
		}
	}
	check(0, 3, 3, 1280)
	check(1, 4, 1, 0)
	check(2, 6, 2, 1300)

	u.failAll(unix.ECANCELED)
	if pool.InUse() != 0 {
		t.Fatalf("leaked %d pool buffers", pool.InUse())
	}
}
