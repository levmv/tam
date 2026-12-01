package linuxio

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
)

const (
	// VirtioNetHdrSize is the base Linux struct virtio_net_hdr size requested
	// via TUNSETVNETHDRSZ (without mergeable RX buffers).
	VirtioNetHdrSize = 10

	// TUNOffloadBufferSize accommodates the 10-byte virtio_net_hdr plus the
	// largest possible IPv6 GSO packet (40-byte header + 65535-byte payload)
	// and 1 extra byte to detect oversized reads.
	TUNOffloadBufferSize = VirtioNetHdrSize + 65576

	// TUNWriteBatchSize caps the number of queued TUN writes coalesced per
	// non-blocking gather in writeTUN. A 64 KiB TCP GRO superpacket at 1280 MTU
	// holds ~53 segments, so 64 lets one UDP GRO burst coalesce into one write.
	TUNWriteBatchSize = 64

	// VirtioNetHdr flags and GSO types from Linux uapi/linux/virtio_net.h.
	VirtioNetHdrFNeedsCsum = 1
	VirtioNetHdrFDataValid = 2

	VirtioNetHdrGSONone  = 0
	VirtioNetHdrGSOTCPv4 = 1
	VirtioNetHdrGSOTCPv6 = 4
	VirtioNetHdrGSOECN   = 0x80

	tcpFlagFIN = 0x01
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10
	tcpFlagCWR = 0x80

	groTableSlots = 16
	maxIPv4Total  = 65535
)

// VirtioNetHdr mirrors Linux struct virtio_net_hdr in native byte order
// (Linux's default when neither TUNSETVNETLE nor TUNSETVNETBE is called).
type VirtioNetHdr struct {
	Flags      uint8
	GSOType    uint8
	HdrLen     uint16
	GSOSize    uint16
	CsumStart  uint16
	CsumOffset uint16
}

// DecodeVirtioNetHdr decodes a 10-byte virtio_net_hdr prefix from b.
func DecodeVirtioNetHdr(b []byte) VirtioNetHdr {
	return VirtioNetHdr{
		Flags:      b[0],
		GSOType:    b[1],
		HdrLen:     binary.NativeEndian.Uint16(b[2:4]),
		GSOSize:    binary.NativeEndian.Uint16(b[4:6]),
		CsumStart:  binary.NativeEndian.Uint16(b[6:8]),
		CsumOffset: binary.NativeEndian.Uint16(b[8:10]),
	}
}

// EncodeVirtioNetHdr encodes h into the first 10 bytes of b.
func EncodeVirtioNetHdr(b []byte, h VirtioNetHdr) {
	b[0] = h.Flags
	b[1] = h.GSOType
	binary.NativeEndian.PutUint16(b[2:4], h.HdrLen)
	binary.NativeEndian.PutUint16(b[4:6], h.GSOSize)
	binary.NativeEndian.PutUint16(b[6:8], h.CsumStart)
	binary.NativeEndian.PutUint16(b[8:10], h.CsumOffset)
}

// SplitTUNOffload decodes a frame read from an IFF_VNET_HDR TUN device,
// completing partial checksums (VIRTIO_NET_HDR_F_NEEDS_CSUM) and splitting
// TCP GSO superpackets (TCPv4/TCPv6) into individual IP packets of at most
// maxSegment bytes.
//
// Each resulting segment is copied into a pool buffer positioned at offset
// (e.g. wire.ProtectedPayloadOffset) and passed to emit, which takes ownership
// of the buffer. Returning false from emit stops splitting early and returns
// stopped=true without allocating further segments.
func SplitTUNOffload(raw []byte, maxSegment int, pool *buffer.Pool, offset int, emit func(buffer.Buffer) bool) (emitted, dropped int, stopped bool) {
	if len(raw) <= VirtioNetHdrSize {
		return 0, 1, false
	}
	hdr := DecodeVirtioNetHdr(raw[:VirtioNetHdrSize])
	pkt := raw[VirtioNetHdrSize:]
	gsoType := hdr.GSOType &^ VirtioNetHdrGSOECN

	if gsoType == VirtioNetHdrGSONone {
		if len(pkt) > maxSegment {
			return 0, 1, false
		}
		needsCsum := hdr.Flags&VirtioNetHdrFNeedsCsum != 0
		var csumStart, csumOff int
		if needsCsum {
			csumStart, csumOff = int(hdr.CsumStart), int(hdr.CsumOffset)
			if csumStart < 20 || csumOff%2 != 0 || csumStart+csumOff+2 > len(pkt) {
				return 0, 1, false
			}
		}
		b, ok := pool.Acquire()
		if !ok {
			return 0, 1, false
		}
		b = b.Window(offset, len(pkt))
		dst := b.Bytes()
		copy(dst, pkt)
		if needsCsum {
			completePartialChecksum(dst, csumStart, csumOff)
		}
		if !emit(b) {
			return 1, 0, true
		}
		return 1, 0, false
	}

	if hdr.GSOSize == 0 {
		return 0, 1, false
	}
	var isV6 bool
	var ipHdrLen int
	var firstID uint16
	var basePseudo uint64
	switch gsoType {
	case VirtioNetHdrGSOTCPv4:
		if len(pkt) < 40 || pkt[0]>>4 != 4 {
			return 0, 1, false
		}
		ipHdrLen = int(pkt[0]&0x0f) * 4
		if ipHdrLen < 20 || ipHdrLen+20 > len(pkt) || pkt[9] != unix.IPPROTO_TCP {
			return 0, 1, false
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return 0, 1, false
		}
		firstID = binary.BigEndian.Uint16(pkt[4:6])
		basePseudo = checksumAdd(0, pkt[12:20]) + uint64(unix.IPPROTO_TCP)
	case VirtioNetHdrGSOTCPv6:
		isV6 = true
		if len(pkt) < 60 || pkt[0]>>4 != 6 {
			return 0, 1, false
		}
		var ok bool
		ipHdrLen, ok = ipv6TCPHeaderOffset(pkt)
		if !ok || ipHdrLen+20 > len(pkt) {
			return 0, 1, false
		}
		basePseudo = checksumAdd(0, pkt[8:40]) + uint64(unix.IPPROTO_TCP)
	default:
		return 0, 1, false
	}

	tcpHdrLen := int(pkt[ipHdrLen+12]>>4) * 4
	hdrLen := ipHdrLen + tcpHdrLen
	if tcpHdrLen < 20 || hdrLen > len(pkt) || hdrLen >= maxSegment {
		return 0, 1, false
	}
	segMSS := min(int(hdr.GSOSize), maxSegment-hdrLen)
	firstSeq := binary.BigEndian.Uint32(pkt[ipHdrLen+4 : ipHdrLen+8])
	payload := pkt[hdrLen:]

	emitSegment := func(off, segPayloadLen, segIdx int, isLast bool) bool {
		segLen := hdrLen + segPayloadLen
		b, ok := pool.Acquire()
		if !ok {
			dropped++
			return true
		}
		b = b.Window(offset, segLen)
		dst := b.Bytes()
		copy(dst[:hdrLen], pkt[:hdrLen])
		if segPayloadLen > 0 {
			copy(dst[hdrLen:], payload[off:off+segPayloadLen])
		}
		if !isV6 {
			binary.BigEndian.PutUint16(dst[2:4], uint16(segLen))
			binary.BigEndian.PutUint16(dst[4:6], firstID+uint16(segIdx))
			dst[10], dst[11] = 0, 0
			binary.BigEndian.PutUint16(dst[10:12], ^checksumFold(checksumAdd(0, dst[:ipHdrLen])))
		} else {
			binary.BigEndian.PutUint16(dst[4:6], uint16(segLen-40))
		}
		tcp := dst[ipHdrLen:]
		binary.BigEndian.PutUint32(tcp[4:8], firstSeq+uint32(off))
		if off > 0 {
			// Per RFC 3168 and Linux tcp_gso_segment, CWR belongs only on the first segment.
			tcp[13] &^= tcpFlagCWR
		}
		if !isLast {
			// FIN and PSH belong only on the final segment of the split superpacket.
			tcp[13] &^= tcpFlagFIN | tcpFlagPSH
		}
		tcp[16], tcp[17] = 0, 0
		sum := checksumAdd(basePseudo+uint64(tcpHdrLen+segPayloadLen), tcp)
		binary.BigEndian.PutUint16(tcp[16:18], ^checksumFold(sum))
		emitted++
		if !emit(b) {
			stopped = true
			return false
		}
		return true
	}

	if len(payload) == 0 {
		emitSegment(0, 0, 0, true)
		return emitted, dropped, stopped
	}
	for off, segIdx := 0, 0; off < len(payload); off, segIdx = off+segMSS, segIdx+1 {
		segPayloadLen := min(segMSS, len(payload)-off)
		isLast := off+segPayloadLen == len(payload)
		if !emitSegment(off, segPayloadLen, segIdx, isLast) {
			return emitted, dropped, true
		}
	}
	return emitted, dropped, false
}

// TUNGRO coalesces consecutive in-order IPv4/IPv6 TCP segments within a write
// batch into virtio-net GSO superpackets to amortize TUN writes and kernel RX
// processing. Owned exclusively by a single writer goroutine; performs zero
// heap allocations after creation.
type TUNGRO struct {
	out     [VirtioNetHdrSize + maxIPv4Total]byte
	buckets [groTableSlots]groBucket
	next    [TUNWriteBatchSize]int8
	used    int
}

type groKey struct {
	src     [16]byte
	dst     [16]byte
	srcPort uint16
	dstPort uint16
	isV6    bool
}

type groBucket struct {
	key          groKey
	headIdx      int8
	tailIdx      int8
	count        int
	ipHdrLen     int
	tcpHdrLen    int
	gsoSize      int
	totalLen     int
	nextSeq      uint32
	firstIPv4ID  uint16
	ipv4DF       bool
	csumVerified bool
	psh          bool
}

// ProcessBatch groups eligible in-order TCP segments in pkts into coalesced
// virtio-net GSO frames and invokes emit(frame, count) for each resulting TUN
// write. Ordering within each TCP 4-tuple is strictly preserved; corrupted
// segments fail checksum verification before coalescing and pass through as
// ordinary CHECKSUM_NONE frames so the kernel rejects and accounts for them.
func (g *TUNGRO) ProcessBatch(pkts [][]byte, emit func(frame []byte, count int)) {
	for len(pkts) > 0 {
		chunk := pkts[:min(len(pkts), TUNWriteBatchSize)]
		g.processChunk(chunk, emit)
		pkts = pkts[len(chunk):]
	}
}

func (g *TUNGRO) processChunk(pkts [][]byte, emit func(frame []byte, count int)) {
	if len(pkts) == 1 {
		g.emitSingle(pkts[0], emit)
		return
	}
	g.used = 0
	for idx, pkt := range pkts {
		key, ipHdrLen, tcpHdrLen, ok := parseGROTCP(pkt)
		if !ok {
			if g.used > 0 {
				if nonKey, hasKey, flushAll := classifyNonGROPacket(pkt); flushAll {
					for g.used > 0 {
						g.flushBucket(0, pkts, emit)
					}
				} else if hasKey {
					if slot := g.findBucket(nonKey); slot >= 0 {
						g.flushBucket(slot, pkts, emit)
					}
				}
			}
			g.emitSingle(pkt, emit)
			continue
		}
		slot := g.findBucket(key)
		tcp := pkt[ipHdrLen:]
		payloadLen := len(pkt) - ipHdrLen - tcpHdrLen
		flags := tcp[13]
		reserved := tcp[12] & 0x0f
		eligible := payloadLen > 0 && reserved == 0 && (flags == tcpFlagACK || flags == tcpFlagACK|tcpFlagPSH)
		if !eligible {
			if slot >= 0 {
				g.flushBucket(slot, pkts, emit)
			}
			g.emitSingle(pkt, emit)
			continue
		}
		seq := binary.BigEndian.Uint32(tcp[4:8])
		if slot >= 0 {
			b := &g.buckets[slot]
			head := pkts[b.headIdx]
			if groHeadersMatch(b, head, pkt, ipHdrLen, tcpHdrLen, payloadLen, seq) {
				if !b.csumVerified {
					if !tcpPacketChecksumsValid(head, b.ipHdrLen, b.key.isV6) {
						// Head checksum is invalid: flush head untouched as
						// CHECKSUM_NONE and reconsider pkt on its own.
						g.flushBucket(slot, pkts, emit)
						slot = -1
						goto startBucket
					}
					b.csumVerified = true
				}
				if !tcpPacketChecksumsValid(pkt, ipHdrLen, key.isV6) {
					g.flushBucket(slot, pkts, emit)
					g.emitSingle(pkt, emit)
					continue
				}
				g.next[b.tailIdx] = int8(idx)
				g.next[idx] = -1
				b.tailIdx = int8(idx)
				b.count++
				b.totalLen += payloadLen
				b.nextSeq += uint32(payloadLen)
				if flags&tcpFlagPSH != 0 {
					b.psh = true
				}
				if b.psh || payloadLen < b.gsoSize {
					g.flushBucket(slot, pkts, emit)
				}
				continue
			}
			g.flushBucket(slot, pkts, emit)
		}
	startBucket:
		if flags&tcpFlagPSH != 0 {
			g.emitSingle(pkt, emit)
			continue
		}
		if g.used == groTableSlots {
			g.flushBucket(0, pkts, emit)
		}
		var firstID uint16
		var df bool
		if !key.isV6 {
			firstID = binary.BigEndian.Uint16(pkt[4:6])
			df = pkt[6]&0x40 != 0
		}
		g.next[idx] = -1
		g.buckets[g.used] = groBucket{
			key:         key,
			headIdx:     int8(idx),
			tailIdx:     int8(idx),
			count:       1,
			ipHdrLen:    ipHdrLen,
			tcpHdrLen:   tcpHdrLen,
			gsoSize:     payloadLen,
			totalLen:    len(pkt),
			nextSeq:     seq + uint32(payloadLen),
			firstIPv4ID: firstID,
			ipv4DF:      df,
		}
		g.used++
	}
	for g.used > 0 {
		g.flushBucket(0, pkts, emit)
	}
}

func (g *TUNGRO) findBucket(key groKey) int {
	for i := range g.used {
		if g.buckets[i].key == key {
			return i
		}
	}
	return -1
}

func (g *TUNGRO) emitSingle(pkt []byte, emit func(frame []byte, count int)) {
	if len(pkt) == 0 || len(pkt) > len(g.out)-VirtioNetHdrSize {
		emit(nil, 1)
		return
	}
	clear(g.out[:VirtioNetHdrSize])
	copy(g.out[VirtioNetHdrSize:], pkt)
	emit(g.out[:VirtioNetHdrSize+len(pkt)], 1)
}

func (g *TUNGRO) flushBucket(slot int, pkts [][]byte, emit func(frame []byte, count int)) {
	b := g.buckets[slot]
	copy(g.buckets[slot:g.used-1], g.buckets[slot+1:g.used])
	g.used--
	if b.count == 1 {
		g.emitSingle(pkts[b.headIdx], emit)
		return
	}
	hdrLen := b.ipHdrLen + b.tcpHdrLen
	head := pkts[b.headIdx]
	dst := g.out[VirtioNetHdrSize : VirtioNetHdrSize+b.totalLen]
	copy(dst[:hdrLen], head[:hdrLen])
	pos := hdrLen
	for cur := b.headIdx; cur >= 0; cur = g.next[cur] {
		seg := pkts[cur]
		pos += copy(dst[pos:], seg[hdrLen:])
	}
	var gsoType uint8
	var pseudo uint16
	if !b.key.isV6 {
		gsoType = VirtioNetHdrGSOTCPv4
		binary.BigEndian.PutUint16(dst[2:4], uint16(b.totalLen))
		dst[10], dst[11] = 0, 0
		binary.BigEndian.PutUint16(dst[10:12], ^checksumFold(checksumAdd(0, dst[:20])))
		pseudo = checksumFold(ipv4PseudoSum(dst, unix.IPPROTO_TCP, b.totalLen-b.ipHdrLen))
	} else {
		gsoType = VirtioNetHdrGSOTCPv6
		binary.BigEndian.PutUint16(dst[4:6], uint16(b.totalLen-40))
		pseudo = checksumFold(ipv6PseudoSum(dst, unix.IPPROTO_TCP, b.totalLen-b.ipHdrLen))
	}
	if b.psh {
		dst[b.ipHdrLen+13] |= tcpFlagPSH
	}
	// Linux CHECKSUM_PARTIAL expects the non-inverted pseudo-header sum in th->check.
	binary.BigEndian.PutUint16(dst[b.ipHdrLen+16:b.ipHdrLen+18], pseudo)
	EncodeVirtioNetHdr(g.out[:VirtioNetHdrSize], VirtioNetHdr{
		Flags:      VirtioNetHdrFNeedsCsum,
		GSOType:    gsoType,
		HdrLen:     uint16(hdrLen),
		GSOSize:    uint16(b.gsoSize),
		CsumStart:  uint16(b.ipHdrLen),
		CsumOffset: 16,
	})
	emit(g.out[:VirtioNetHdrSize+b.totalLen], b.count)
}

func parseGROTCP(pkt []byte) (key groKey, ipHdrLen, tcpHdrLen int, ok bool) {
	if len(pkt) < 40 || len(pkt) > maxIPv4Total {
		return groKey{}, 0, 0, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if pkt[0]&0x0f != 5 || pkt[9] != unix.IPPROTO_TCP {
			return groKey{}, 0, 0, false
		}
		if int(binary.BigEndian.Uint16(pkt[2:4])) != len(pkt) {
			return groKey{}, 0, 0, false
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
			return groKey{}, 0, 0, false
		}
		ipHdrLen = 20
		copy(key.src[:4], pkt[12:16])
		copy(key.dst[:4], pkt[16:20])
	case 6:
		if len(pkt) < 60 || pkt[6] != unix.IPPROTO_TCP {
			return groKey{}, 0, 0, false
		}
		if 40+int(binary.BigEndian.Uint16(pkt[4:6])) != len(pkt) {
			return groKey{}, 0, 0, false
		}
		ipHdrLen = 40
		key.isV6 = true
		copy(key.src[:], pkt[8:24])
		copy(key.dst[:], pkt[24:40])
	default:
		return groKey{}, 0, 0, false
	}
	tcpHdrLen = int(pkt[ipHdrLen+12]>>4) * 4
	if tcpHdrLen < 20 || ipHdrLen+tcpHdrLen > len(pkt) {
		return groKey{}, 0, 0, false
	}
	key.srcPort = binary.BigEndian.Uint16(pkt[ipHdrLen : ipHdrLen+2])
	key.dstPort = binary.BigEndian.Uint16(pkt[ipHdrLen+2 : ipHdrLen+4])
	return key, ipHdrLen, tcpHdrLen, true
}

// classifyNonGROPacket checks whether a packet skipped by parseGROTCP can
// belong to an active TCP GRO bucket (e.g., IPv6 TCP carrying Hop-by-Hop or
// Destination Options, IPv4 TCP with IP options, or a TCP fragment) so earlier
// queued segments of that flow—or all active buckets when ports are absent—are
// flushed before writing pkt to preserve strict per-flow ordering.
func classifyNonGROPacket(pkt []byte) (key groKey, hasKey, flushAll bool) {
	if len(pkt) < 20 {
		return groKey{}, false, true
	}
	switch pkt[0] >> 4 {
	case 4:
		ipHdrLen := int(pkt[0]&0x0f) * 4
		if ipHdrLen < 20 || ipHdrLen > len(pkt) {
			return groKey{}, false, true
		}
		if pkt[9] != unix.IPPROTO_TCP {
			return groKey{}, false, false
		}
		if binary.BigEndian.Uint16(pkt[6:8])&0x1fff == 0 && ipHdrLen+4 <= len(pkt) {
			copy(key.src[:4], pkt[12:16])
			copy(key.dst[:4], pkt[16:20])
			key.srcPort = binary.BigEndian.Uint16(pkt[ipHdrLen : ipHdrLen+2])
			key.dstPort = binary.BigEndian.Uint16(pkt[ipHdrLen+2 : ipHdrLen+4])
			return key, true, false
		}
		return groKey{}, false, true
	case 6:
		if len(pkt) < 40 {
			return groKey{}, false, true
		}
		if pkt[6] == unix.IPPROTO_UDP || pkt[6] == unix.IPPROTO_ICMPV6 {
			return groKey{}, false, false
		}
		off, proto, ok := ipv6TransportHeader(pkt, true, true)
		if !ok {
			return groKey{}, false, true
		}
		if proto != unix.IPPROTO_TCP {
			return groKey{}, false, false
		}
		if off+4 <= len(pkt) {
			key.isV6 = true
			copy(key.src[:], pkt[8:24])
			copy(key.dst[:], pkt[24:40])
			key.srcPort = binary.BigEndian.Uint16(pkt[off : off+2])
			key.dstPort = binary.BigEndian.Uint16(pkt[off+2 : off+4])
			return key, true, false
		}
		return groKey{}, false, true
	default:
		return groKey{}, false, true
	}
}

func groHeadersMatch(b *groBucket, head, pkt []byte, ipHdrLen, tcpHdrLen, payloadLen int, seq uint32) bool {
	if tcpHdrLen != b.tcpHdrLen || payloadLen > b.gsoSize || b.totalLen+payloadLen > maxIPv4Total || seq != b.nextSeq {
		return false
	}
	if !b.key.isV6 {
		// TOS/ECN, TTL, and DF must match so ECN CE marks or route changes never coalesce.
		if head[1] != pkt[1] || head[8] != pkt[8] || (head[6]&0x40) != (pkt[6]&0x40) {
			return false
		}
		// Match Linux inet_gro_receive (RFC 6864): require sequential IPv4 ID
		// only when DF is cleared; atomic (DF=1) datagrams may carry any ID.
		if !b.ipv4DF && binary.BigEndian.Uint16(pkt[4:6]) != b.firstIPv4ID+uint16(b.count) {
			return false
		}
	} else {
		// Version, Traffic Class (DSCP+ECN), Flow Label, and Hop Limit must match.
		if !bytes.Equal(head[0:4], pkt[0:4]) || head[7] != pkt[7] {
			return false
		}
	}
	tcpA := head[ipHdrLen : ipHdrLen+tcpHdrLen]
	tcpB := pkt[ipHdrLen : ipHdrLen+tcpHdrLen]
	// Ack, Window, Urgent pointer, and any TCP options (e.g. timestamps) must match.
	if !bytes.Equal(tcpA[8:12], tcpB[8:12]) || !bytes.Equal(tcpA[14:16], tcpB[14:16]) || !bytes.Equal(tcpA[18:20], tcpB[18:20]) {
		return false
	}
	if tcpHdrLen > 20 && !bytes.Equal(tcpA[20:tcpHdrLen], tcpB[20:tcpHdrLen]) {
		return false
	}
	return true
}

func completePartialChecksum(pkt []byte, csumStart, csumOff int) {
	// Linux CHECKSUM_PARTIAL already stores the non-inverted pseudo-header sum
	// at csumStart+csumOff; summing pkt[csumStart:] folds it with the payload.
	csum := ^checksumFold(checksumAdd(0, pkt[csumStart:]))
	if csum == 0 && isUDPPacket(pkt, csumStart) {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(pkt[csumStart+csumOff:csumStart+csumOff+2], csum)
}

func isUDPPacket(pkt []byte, csumStart int) bool {
	if len(pkt) < 20 {
		return false
	}
	switch pkt[0] >> 4 {
	case 4:
		return int(pkt[0]&0x0f)*4 == csumStart && pkt[9] == unix.IPPROTO_UDP
	case 6:
		if len(pkt) < 40 {
			return false
		}
		if csumStart == 40 {
			return pkt[6] == unix.IPPROTO_UDP
		}
		off, proto, ok := ipv6TransportHeader(pkt, true, true)
		return ok && off == csumStart && proto == unix.IPPROTO_UDP
	default:
		return false
	}
}

func ipv6TCPHeaderOffset(pkt []byte) (int, bool) {
	if pkt[6] == unix.IPPROTO_TCP {
		return 40, true
	}
	off, proto, ok := ipv6TransportHeader(pkt, false, false)
	return off, ok && proto == unix.IPPROTO_TCP
}

func ipv6TransportHeader(pkt []byte, allowFrag, allowRouting bool) (off int, proto uint8, ok bool) {
	if len(pkt) < 40 {
		return 0, 0, false
	}
	next := pkt[6]
	off = 40
	for {
		switch next {
		case unix.IPPROTO_HOPOPTS, unix.IPPROTO_DSTOPTS:
			if off+2 > len(pkt) {
				return 0, 0, false
			}
			extLen := (int(pkt[off+1]) + 1) * 8
			if off+extLen > len(pkt) {
				return 0, 0, false
			}
			next = pkt[off]
			off += extLen
		case unix.IPPROTO_ROUTING:
			if !allowRouting || off+2 > len(pkt) {
				return 0, 0, false
			}
			extLen := (int(pkt[off+1]) + 1) * 8
			if off+extLen > len(pkt) {
				return 0, 0, false
			}
			next = pkt[off]
			off += extLen
		case unix.IPPROTO_FRAGMENT:
			if !allowFrag || off+8 > len(pkt) {
				return 0, 0, false
			}
			// Only first fragment carries transport headers.
			if binary.BigEndian.Uint16(pkt[off+2:off+4])&0xfff8 != 0 {
				return 0, 0, false
			}
			next = pkt[off]
			off += 8
		case unix.IPPROTO_AH:
			if off+2 > len(pkt) {
				return 0, 0, false
			}
			extLen := (int(pkt[off+1]) + 2) * 4
			if off+extLen > len(pkt) {
				return 0, 0, false
			}
			next = pkt[off]
			off += extLen
		default:
			return off, next, true
		}
	}
}

func tcpPacketChecksumsValid(pkt []byte, ipHdrLen int, isV6 bool) bool {
	var sum uint64
	if !isV6 {
		if checksumFold(checksumAdd(0, pkt[:ipHdrLen])) != 0xffff {
			return false
		}
		sum = ipv4PseudoSum(pkt, unix.IPPROTO_TCP, len(pkt)-ipHdrLen)
	} else {
		sum = ipv6PseudoSum(pkt, unix.IPPROTO_TCP, len(pkt)-ipHdrLen)
	}
	return checksumFold(checksumAdd(sum, pkt[ipHdrLen:])) == 0xffff
}

func ipv4PseudoSum(pkt []byte, proto uint8, transportLen int) uint64 {
	return checksumAdd(0, pkt[12:20]) + uint64(proto) + uint64(transportLen)
}

func ipv6PseudoSum(pkt []byte, proto uint8, transportLen int) uint64 {
	return checksumAdd(0, pkt[8:40]) + uint64(proto) + uint64(transportLen)
}

func checksumAdd(sum uint64, b []byte) uint64 {
	for len(b) >= 16 {
		sum += uint64(binary.BigEndian.Uint32(b[0:4])) +
			uint64(binary.BigEndian.Uint32(b[4:8])) +
			uint64(binary.BigEndian.Uint32(b[8:12])) +
			uint64(binary.BigEndian.Uint32(b[12:16]))
		b = b[16:]
	}
	for len(b) >= 4 {
		sum += uint64(binary.BigEndian.Uint32(b[0:4]))
		b = b[4:]
	}
	for len(b) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(b[0:2]))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint64(b[0]) << 8
	}
	return sum
}

func checksumFold(sum uint64) uint16 {
	sum = (sum >> 32) + (sum & 0xffffffff)
	sum = (sum >> 16) + (sum & 0xffff)
	sum = (sum >> 16) + (sum & 0xffff)
	sum = (sum >> 16) + (sum & 0xffff)
	return uint16(sum)
}
