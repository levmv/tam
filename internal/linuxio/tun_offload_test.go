package linuxio

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"tam/internal/buffer"
	"tam/internal/wire"
)

func buildTestIPv4TCP(src, dst netip.Addr, sport, dport uint16, id uint16, df bool, tos, ttl uint8, seq, ack uint32, flags uint8, win uint16, opts, payload []byte) []byte {
	tcpHdrLen := 20 + len(opts)
	totalLen := 20 + tcpHdrLen + len(payload)
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	pkt[1] = tos
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], id)
	if df {
		binary.BigEndian.PutUint16(pkt[6:8], 0x4000)
	}
	pkt[8] = ttl
	pkt[9] = unix.IPPROTO_TCP
	s4, d4 := src.As4(), dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[10:12], ^checksumFold(checksumAdd(0, pkt[:20])))

	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte(tcpHdrLen/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(tcp[20:], opts)
	copy(tcp[tcpHdrLen:], payload)

	sum := checksumAdd(ipv4PseudoSum(pkt, unix.IPPROTO_TCP, len(tcp)), tcp)
	binary.BigEndian.PutUint16(tcp[16:18], ^checksumFold(sum))
	return pkt
}

func buildTestIPv6TCP(src, dst netip.Addr, sport, dport uint16, tc, hopLimit uint8, seq, ack uint32, flags uint8, win uint16, opts, payload []byte) []byte {
	tcpHdrLen := 20 + len(opts)
	tcpLen := tcpHdrLen + len(payload)
	pkt := make([]byte, 40+tcpLen)
	pkt[0] = 0x60 | (tc >> 4)
	pkt[1] = (tc << 4)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = unix.IPPROTO_TCP
	pkt[7] = hopLimit
	s16, d16 := src.As16(), dst.As16()
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte(tcpHdrLen/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(tcp[20:], opts)
	copy(tcp[tcpHdrLen:], payload)

	sum := checksumAdd(ipv6PseudoSum(pkt, unix.IPPROTO_TCP, len(tcp)), tcp)
	binary.BigEndian.PutUint16(tcp[16:18], ^checksumFold(sum))
	return pkt
}

func TestSplitTUNOffloadNonGSOChecksums(t *testing.T) {
	pool, err := buffer.NewPool(16, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	src4 := netip.MustParseAddr("10.77.0.1")
	dst4 := netip.MustParseAddr("10.77.0.2")

	// Non-GSO IPv4 TCP with NEEDS_CSUM: kernel places non-inverted pseudo sum at csum_start+16.
	pkt := buildTestIPv4TCP(src4, dst4, 40000, 443, 1, true, 0, 64, 100, 200, tcpFlagACK, 65535, nil, []byte("hello offload"))
	wantCsum := binary.BigEndian.Uint16(pkt[36:38])
	pseudo := checksumFold(ipv4PseudoSum(pkt, unix.IPPROTO_TCP, len(pkt)-20))
	binary.BigEndian.PutUint16(pkt[36:38], pseudo)

	raw := make([]byte, VirtioNetHdrSize+len(pkt))
	EncodeVirtioNetHdr(raw[:VirtioNetHdrSize], VirtioNetHdr{
		Flags:      VirtioNetHdrFNeedsCsum,
		GSOType:    VirtioNetHdrGSONone,
		CsumStart:  20,
		CsumOffset: 16,
	})
	copy(raw[VirtioNetHdrSize:], pkt)

	var got []byte
	emitted, dropped, stopped := SplitTUNOffload(raw, wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool {
		if b.Offset() != wire.ProtectedPayloadOffset {
			t.Errorf("offset=%d, want %d", b.Offset(), wire.ProtectedPayloadOffset)
		}
		got = append([]byte(nil), b.Bytes()...)
		b.Release()
		return true
	})
	if emitted != 1 || dropped != 0 || stopped {
		t.Fatalf("unexpected split result: emitted=%d dropped=%d stopped=%t", emitted, dropped, stopped)
	}
	if binary.BigEndian.Uint16(got[36:38]) != wantCsum || !tcpPacketChecksumsValid(got, 20, false) {
		t.Fatalf("completed TCP checksum mismatch: got=0x%04x want=0x%04x", binary.BigEndian.Uint16(got[36:38]), wantCsum)
	}

	// Non-GSO IPv4 UDP whose inverted folded sum equals 0 must emit 0xffff (RFC 768).
	udpPkt := make([]byte, 20+8+2)
	udpPkt[0] = 0x45
	binary.BigEndian.PutUint16(udpPkt[2:4], uint16(len(udpPkt)))
	udpPkt[8] = 64
	udpPkt[9] = unix.IPPROTO_UDP
	s4, d4 := src4.As4(), dst4.As4()
	copy(udpPkt[12:16], s4[:])
	copy(udpPkt[16:20], d4[:])
	binary.BigEndian.PutUint16(udpPkt[10:12], ^checksumFold(checksumAdd(0, udpPkt[:20])))
	binary.BigEndian.PutUint16(udpPkt[20:22], 1234)
	binary.BigEndian.PutUint16(udpPkt[22:24], 5678)
	binary.BigEndian.PutUint16(udpPkt[24:26], 10)
	udpPseudo := checksumFold(ipv4PseudoSum(udpPkt, unix.IPPROTO_UDP, 10))
	binary.BigEndian.PutUint16(udpPkt[26:28], udpPseudo)
	// Choose the 2-byte payload so sum(udpPkt[20:]) folds to 0xffff -> ^fold == 0.
	baseSum := checksumFold(checksumAdd(0, udpPkt[20:28]))
	binary.BigEndian.PutUint16(udpPkt[28:30], ^baseSum)

	rawUDP := make([]byte, VirtioNetHdrSize+len(udpPkt))
	EncodeVirtioNetHdr(rawUDP[:VirtioNetHdrSize], VirtioNetHdr{
		Flags:      VirtioNetHdrFNeedsCsum,
		GSOType:    VirtioNetHdrGSONone,
		CsumStart:  20,
		CsumOffset: 6,
	})
	copy(rawUDP[VirtioNetHdrSize:], udpPkt)
	var gotUDP []byte
	emitted, dropped, _ = SplitTUNOffload(rawUDP, wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool {
		gotUDP = append([]byte(nil), b.Bytes()...)
		b.Release()
		return true
	})
	if emitted != 1 || dropped != 0 || binary.BigEndian.Uint16(gotUDP[26:28]) != 0xffff {
		t.Fatalf("UDP zero checksum was not mangled to 0xffff: emitted=%d dropped=%d csum=0x%04x",
			emitted, dropped, binary.BigEndian.Uint16(gotUDP[26:28]))
	}

	// Reject oversized non-GSO and odd/out-of-bounds csum offsets.
	oversized := make([]byte, VirtioNetHdrSize+wire.MaxPacket+1)
	if e, d, _ := SplitTUNOffload(oversized, wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool { b.Release(); return true }); e != 0 || d != 1 {
		t.Fatalf("oversized non-GSO not dropped: e=%d d=%d", e, d)
	}
	EncodeVirtioNetHdr(raw[:VirtioNetHdrSize], VirtioNetHdr{Flags: VirtioNetHdrFNeedsCsum, CsumStart: 20, CsumOffset: 15})
	if e, d, _ := SplitTUNOffload(raw, wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool { b.Release(); return true }); e != 0 || d != 1 {
		t.Fatalf("odd CsumOffset not dropped: e=%d d=%d", e, d)
	}
	if pool.InUse() != 0 {
		t.Fatalf("leaked %d pool buffers", pool.InUse())
	}
}

func TestSplitTUNOffloadTCPv4AndIPv6GSO(t *testing.T) {
	pool, err := buffer.NewPool(16, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	opts := []byte{1, 1, 8, 10, 0, 0, 1, 2, 0, 0, 3, 4} // 12-byte NOP+NOP+Timestamp
	payload := make([]byte, 3*1200+333)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}

	t.Run("IPv4 GSO with ECN CWR PSH FIN and ID/Seq wrap", func(t *testing.T) {
		src := netip.MustParseAddr("10.77.0.1")
		dst := netip.MustParseAddr("10.77.0.2")
		super := buildTestIPv4TCP(src, dst, 50000, 8080, 0xfffe, true, 0x02, 64, 0xfffffff0, 777, tcpFlagACK|tcpFlagPSH|tcpFlagFIN|tcpFlagCWR, 32768, opts, payload)
		raw := make([]byte, VirtioNetHdrSize+len(super))
		EncodeVirtioNetHdr(raw[:VirtioNetHdrSize], VirtioNetHdr{
			Flags:      VirtioNetHdrFNeedsCsum,
			GSOType:    VirtioNetHdrGSOTCPv4 | VirtioNetHdrGSOECN,
			HdrLen:     52,
			GSOSize:    1200,
			CsumStart:  20,
			CsumOffset: 16,
		})
		copy(raw[VirtioNetHdrSize:], super)

		var segs [][]byte
		emitted, dropped, stopped := SplitTUNOffload(raw, wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool {
			segs = append(segs, append([]byte(nil), b.Bytes()...))
			b.Release()
			return true
		})
		if emitted != 4 || dropped != 0 || stopped || len(segs) != 4 {
			t.Fatalf("IPv4 GSO split: emitted=%d dropped=%d stopped=%t len=%d", emitted, dropped, stopped, len(segs))
		}
		var reassembled []byte
		wantPayloads := []int{1200, 1200, 1200, 333}
		wantIDs := []uint16{0xfffe, 0xffff, 0x0000, 0x0001}
		wantFlags := []uint8{tcpFlagACK | tcpFlagCWR, tcpFlagACK, tcpFlagACK, tcpFlagACK | tcpFlagPSH | tcpFlagFIN}
		seq := uint32(0xfffffff0)
		for i, seg := range segs {
			if len(seg) != 52+wantPayloads[i] || len(seg) > wire.MaxPacket {
				t.Fatalf("seg %d len=%d want=%d", i, len(seg), 52+wantPayloads[i])
			}
			if !tcpPacketChecksumsValid(seg, 20, false) {
				t.Fatalf("seg %d invalid IPv4/TCP checksum", i)
			}
			if binary.BigEndian.Uint16(seg[2:4]) != uint16(len(seg)) {
				t.Fatalf("seg %d ip total len mismatch", i)
			}
			if binary.BigEndian.Uint16(seg[4:6]) != wantIDs[i] {
				t.Fatalf("seg %d ip id=0x%04x want 0x%04x", i, binary.BigEndian.Uint16(seg[4:6]), wantIDs[i])
			}
			if binary.BigEndian.Uint32(seg[24:28]) != seq {
				t.Fatalf("seg %d seq=%d want %d", i, binary.BigEndian.Uint32(seg[24:28]), seq)
			}
			if seg[33] != wantFlags[i] {
				t.Fatalf("seg %d flags=0x%02x want 0x%02x", i, seg[33], wantFlags[i])
			}
			reassembled = append(reassembled, seg[52:]...)
			seq += uint32(wantPayloads[i])
		}
		if !bytes.Equal(reassembled, payload) {
			t.Fatal("IPv4 GSO reassembled payload mismatch")
		}
	})

	t.Run("IPv6 GSO and oversized GSOSize clamping", func(t *testing.T) {
		src := netip.MustParseAddr("fd00::1")
		dst := netip.MustParseAddr("fd00::2")
		super := buildTestIPv6TCP(src, dst, 50001, 443, 0x02, 64, 1000, 2000, tcpFlagACK|tcpFlagPSH|tcpFlagCWR, 65535, opts, payload)
		raw := make([]byte, VirtioNetHdrSize+len(super))
		// Request GSOSize=1400 > 1280-72=1208: must clamp cleanly to 1208 so
		// every emitted segment stays within wire.MaxPacket.
		EncodeVirtioNetHdr(raw[:VirtioNetHdrSize], VirtioNetHdr{
			Flags:      VirtioNetHdrFNeedsCsum,
			GSOType:    VirtioNetHdrGSOTCPv6 | VirtioNetHdrGSOECN,
			HdrLen:     72,
			GSOSize:    1400,
			CsumStart:  40,
			CsumOffset: 16,
		})
		copy(raw[VirtioNetHdrSize:], super)

		var segs [][]byte
		emitted, dropped, _ := SplitTUNOffload(raw, wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool {
			segs = append(segs, append([]byte(nil), b.Bytes()...))
			b.Release()
			return true
		})
		if emitted != 4 || dropped != 0 {
			t.Fatalf("IPv6 GSO split: emitted=%d dropped=%d", emitted, dropped)
		}
		var reassembled []byte
		seq := uint32(1000)
		for i, seg := range segs {
			if len(seg) > wire.MaxPacket || !tcpPacketChecksumsValid(seg, 40, true) {
				t.Fatalf("seg %d invalid (len=%d)", i, len(seg))
			}
			if int(binary.BigEndian.Uint16(seg[4:6])) != len(seg)-40 {
				t.Fatalf("seg %d IPv6 payload len mismatch", i)
			}
			if binary.BigEndian.Uint32(seg[44:48]) != seq {
				t.Fatalf("seg %d seq mismatch", i)
			}
			if i == 0 && seg[53]&tcpFlagCWR == 0 {
				t.Fatal("first IPv6 seg missing CWR")
			}
			if i > 0 && seg[53]&tcpFlagCWR != 0 {
				t.Fatalf("seg %d retained CWR", i)
			}
			if i < len(segs)-1 && seg[53]&tcpFlagPSH != 0 {
				t.Fatalf("non-last seg %d retained PSH", i)
			}
			if i == len(segs)-1 && seg[53]&tcpFlagPSH == 0 {
				t.Fatal("last seg missing PSH")
			}
			reassembled = append(reassembled, seg[72:]...)
			seq += uint32(len(seg) - 72)
		}
		if !bytes.Equal(reassembled, payload) {
			t.Fatal("IPv6 GSO reassembled payload mismatch")
		}
	})

	if pool.InUse() != 0 {
		t.Fatalf("leaked %d pool buffers", pool.InUse())
	}
}

func TestTUNGRORoundTripIPv4AndIPv6(t *testing.T) {
	pool, err := buffer.NewPool(16, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	opts := []byte{1, 1, 8, 10, 0, 0, 9, 9, 0, 0, 8, 8}
	var gro TUNGRO

	t.Run("IPv4 TCP GRO round-trip", func(t *testing.T) {
		src := netip.MustParseAddr("10.77.0.10")
		dst := netip.MustParseAddr("10.77.0.20")
		sizes := []int{1200, 1200, 1200, 417}
		pkts := make([][]byte, len(sizes))
		seq := uint32(50000)
		for i, sz := range sizes {
			p := make([]byte, sz)
			for j := range p {
				p[j] = byte(i*17 + j)
			}
			flags := uint8(tcpFlagACK)
			if i == len(sizes)-1 {
				flags |= tcpFlagPSH
			}
			pkts[i] = buildTestIPv4TCP(src, dst, 12345, 443, uint16(100+i), true, 0, 64, seq, 999, flags, 65535, opts, p)
			seq += uint32(sz)
		}

		var frames [][]byte
		var counts []int
		gro.ProcessBatch(pkts, func(frame []byte, count int) {
			frames = append(frames, append([]byte(nil), frame...))
			counts = append(counts, count)
		})
		if len(frames) != 1 || counts[0] != 4 {
			t.Fatalf("expected 1 coalesced frame of 4 segments, got %d frames counts=%v", len(frames), counts)
		}
		hdr := DecodeVirtioNetHdr(frames[0][:VirtioNetHdrSize])
		if hdr.Flags != VirtioNetHdrFNeedsCsum || hdr.GSOType != VirtioNetHdrGSOTCPv4 || hdr.GSOSize != 1200 || hdr.HdrLen != 52 || hdr.CsumStart != 20 || hdr.CsumOffset != 16 {
			t.Fatalf("unexpected VirtioNetHdr: %+v", hdr)
		}
		// Feed coalesced frame back through SplitTUNOffload to verify byte-for-byte identity.
		var recovered [][]byte
		emitted, dropped, _ := SplitTUNOffload(frames[0], wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool {
			recovered = append(recovered, append([]byte(nil), b.Bytes()...))
			b.Release()
			return true
		})
		if emitted != len(pkts) || dropped != 0 {
			t.Fatalf("round-trip split emitted=%d dropped=%d", emitted, dropped)
		}
		for i := range pkts {
			if !bytes.Equal(recovered[i], pkts[i]) {
				t.Fatalf("round-trip segment %d mismatch", i)
			}
		}
	})

	t.Run("IPv6 TCP GRO round-trip", func(t *testing.T) {
		src := netip.MustParseAddr("fd00::10")
		dst := netip.MustParseAddr("fd00::20")
		sizes := []int{1180, 1180, 250}
		pkts := make([][]byte, len(sizes))
		seq := uint32(9000)
		for i, sz := range sizes {
			p := make([]byte, sz)
			for j := range p {
				p[j] = byte(i*23 + j)
			}
			flags := uint8(tcpFlagACK)
			if i == len(sizes)-1 {
				flags |= tcpFlagPSH
			}
			pkts[i] = buildTestIPv6TCP(src, dst, 443, 55555, 0, 64, seq, 111, flags, 64000, opts, p)
			seq += uint32(sz)
		}
		var frames [][]byte
		var counts []int
		gro.ProcessBatch(pkts, func(frame []byte, count int) {
			frames = append(frames, append([]byte(nil), frame...))
			counts = append(counts, count)
		})
		if len(frames) != 1 || counts[0] != 3 {
			t.Fatalf("expected 1 coalesced IPv6 frame of 3 segments, got %d counts=%v", len(frames), counts)
		}
		hdr := DecodeVirtioNetHdr(frames[0][:VirtioNetHdrSize])
		if hdr.Flags != VirtioNetHdrFNeedsCsum || hdr.GSOType != VirtioNetHdrGSOTCPv6 || hdr.GSOSize != 1180 || hdr.HdrLen != 72 || hdr.CsumStart != 40 || hdr.CsumOffset != 16 {
			t.Fatalf("unexpected IPv6 VirtioNetHdr: %+v", hdr)
		}
		var recovered [][]byte
		emitted, dropped, _ := SplitTUNOffload(frames[0], wire.MaxPacket, pool, wire.ProtectedPayloadOffset, func(b buffer.Buffer) bool {
			recovered = append(recovered, append([]byte(nil), b.Bytes()...))
			b.Release()
			return true
		})
		if emitted != len(pkts) || dropped != 0 {
			t.Fatalf("IPv6 round-trip split emitted=%d dropped=%d", emitted, dropped)
		}
		for i := range pkts {
			if !bytes.Equal(recovered[i], pkts[i]) {
				t.Fatalf("IPv6 round-trip segment %d mismatch", i)
			}
		}
	})

	if pool.InUse() != 0 {
		t.Fatalf("leaked %d pool buffers", pool.InUse())
	}
}

func TestTUNGROSafetyAndOrderingRules(t *testing.T) {
	src := netip.MustParseAddr("10.77.0.1")
	dst := netip.MustParseAddr("10.77.0.2")
	var gro TUNGRO
	pay := bytes.Repeat([]byte{'a'}, 1000)

	t.Run("bad checksum is never coalesced into CHECKSUM_PARTIAL", func(t *testing.T) {
		p1 := buildTestIPv4TCP(src, dst, 1000, 80, 1, true, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		p2 := buildTestIPv4TCP(src, dst, 1000, 80, 2, true, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		// Corrupt p2's TCP checksum.
		p2[36] ^= 0xff

		var hdrs []VirtioNetHdr
		var counts []int
		gro.ProcessBatch([][]byte{p1, p2}, func(frame []byte, count int) {
			hdrs = append(hdrs, DecodeVirtioNetHdr(frame[:VirtioNetHdrSize]))
			counts = append(counts, count)
		})
		if len(hdrs) != 2 || counts[0] != 1 || counts[1] != 1 || hdrs[0].Flags != 0 || hdrs[1].Flags != 0 {
			t.Fatalf("corrupted segment was coalesced or flagged NEEDS_CSUM: hdrs=%+v counts=%v", hdrs, counts)
		}

		// Corrupt head (p1) while p2 and p3 are valid: p1 emits untouched CHECKSUM_NONE,
		// p2+p3 coalesce cleanly!
		p1Bad := buildTestIPv4TCP(src, dst, 1000, 80, 1, true, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		p1Bad[36] ^= 0x01
		p2Ok := buildTestIPv4TCP(src, dst, 1000, 80, 2, true, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		p3Ok := buildTestIPv4TCP(src, dst, 1000, 80, 3, true, 0, 64, 3000, 1, tcpFlagACK, 65535, nil, pay)
		hdrs, counts = nil, nil
		gro.ProcessBatch([][]byte{p1Bad, p2Ok, p3Ok}, func(frame []byte, count int) {
			hdrs = append(hdrs, DecodeVirtioNetHdr(frame[:VirtioNetHdrSize]))
			counts = append(counts, count)
		})
		if len(hdrs) != 2 || counts[0] != 1 || hdrs[0].Flags != 0 || counts[1] != 2 || hdrs[1].GSOType != VirtioNetHdrGSOTCPv4 {
			t.Fatalf("bad head handling wrong: hdrs=%+v counts=%v", hdrs, counts)
		}
	})

	t.Run("ECN CE mismatch and control packet ordering", func(t *testing.T) {
		p1 := buildTestIPv4TCP(src, dst, 2000, 80, 10, true, 0x02, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		p2 := buildTestIPv4TCP(src, dst, 2000, 80, 11, true, 0x02, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		p3CE := buildTestIPv4TCP(src, dst, 2000, 80, 12, true, 0x03, 64, 3000, 1, tcpFlagACK, 65535, nil, pay) // ECN CE!
		p4FIN := buildTestIPv4TCP(src, dst, 2000, 80, 13, true, 0x03, 64, 4000, 1, tcpFlagACK|tcpFlagFIN, 65535, nil, pay)

		var seqs []uint32
		var counts []int
		gro.ProcessBatch([][]byte{p1, p2, p3CE, p4FIN}, func(frame []byte, count int) {
			seqs = append(seqs, binary.BigEndian.Uint32(frame[VirtioNetHdrSize+24:VirtioNetHdrSize+28]))
			counts = append(counts, count)
		})
		wantCounts := []int{2, 1, 1}
		wantSeqs := []uint32{1000, 3000, 4000}
		if len(counts) != len(wantCounts) {
			t.Fatalf("counts=%v want %v", counts, wantCounts)
		}
		for i := range wantCounts {
			if counts[i] != wantCounts[i] || seqs[i] != wantSeqs[i] {
				t.Fatalf("frame %d: got count=%d seq=%d, want count=%d seq=%d", i, counts[i], seqs[i], wantCounts[i], wantSeqs[i])
			}
		}
	})

	t.Run("DF=1 arbitrary IDs coalesce, DF=0 non-sequential IDs do not", func(t *testing.T) {
		// DF=1 with random IDs must coalesce (RFC 6864).
		a1 := buildTestIPv4TCP(src, dst, 3000, 80, 0x1234, true, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		a2 := buildTestIPv4TCP(src, dst, 3000, 80, 0x9999, true, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		var countDF1 []int
		gro.ProcessBatch([][]byte{a1, a2}, func(_ []byte, c int) { countDF1 = append(countDF1, c) })
		if len(countDF1) != 1 || countDF1[0] != 2 {
			t.Fatalf("DF=1 arbitrary IDs did not coalesce: %v", countDF1)
		}
		// DF=0 with non-sequential IDs must NOT coalesce.
		b1 := buildTestIPv4TCP(src, dst, 3001, 80, 10, false, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		b2 := buildTestIPv4TCP(src, dst, 3001, 80, 10, false, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		var countDF0 []int
		gro.ProcessBatch([][]byte{b1, b2}, func(_ []byte, c int) { countDF0 = append(countDF0, c) })
		if len(countDF0) != 2 {
			t.Fatalf("DF=0 non-sequential IDs coalesced: %v", countDF0)
		}
	})

	t.Run("IPv6 Destination Options TCP FIN and non-first TCP fragment never reorder", func(t *testing.T) {
		src6 := netip.MustParseAddr("fd00::1")
		dst6 := netip.MustParseAddr("fd00::2")
		a1 := buildTestIPv6TCP(src6, dst6, 5000, 443, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		a2 := buildTestIPv6TCP(src6, dst6, 5000, 443, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		b1 := buildTestIPv6TCP(src6, dst6, 6000, 443, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		b2 := buildTestIPv6TCP(src6, dst6, 6000, 443, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)

		// Build a valid IPv6 TCP FIN for flow A carrying an 8-byte Destination Options header (next=60).
		finPlain := buildTestIPv6TCP(src6, dst6, 5000, 443, 0, 64, 3000, 1, tcpFlagACK|tcpFlagFIN, 65535, nil, nil)
		finDstOpt := make([]byte, 40+8+20)
		copy(finDstOpt[:40], finPlain[:40])
		binary.BigEndian.PutUint16(finDstOpt[4:6], 8+20)
		finDstOpt[6] = unix.IPPROTO_DSTOPTS
		finDstOpt[40] = unix.IPPROTO_TCP
		finDstOpt[41] = 0 // 8 bytes total (PadN of 4 zero bytes)
		finDstOpt[42] = 1
		finDstOpt[43] = 4
		copy(finDstOpt[48:], finPlain[40:])

		// Interleaved UDP packet must NOT flush active TCP buckets.
		udp6 := make([]byte, 40+8)
		udp6[0] = 0x60
		binary.BigEndian.PutUint16(udp6[4:6], 8)
		udp6[6] = unix.IPPROTO_UDP
		udp6[7] = 64

		var order []string
		gro.ProcessBatch([][]byte{a1, b1, udp6, a2, finDstOpt, b2}, func(frame []byte, count int) {
			ip := frame[VirtioNetHdrSize:]
			switch ip[6] {
			case unix.IPPROTO_UDP:
				order = append(order, "udp")
			case unix.IPPROTO_DSTOPTS:
				order = append(order, "a-fin-dstopt")
			case unix.IPPROTO_TCP:
				sport := binary.BigEndian.Uint16(ip[40:42])
				if sport == 5000 && count == 2 {
					order = append(order, "a-data-2")
				} else if sport == 6000 && count == 2 {
					order = append(order, "b-data-2")
				} else {
					order = append(order, "unexpected")
				}
			}
		})
		want := []string{"udp", "a-data-2", "a-fin-dstopt", "b-data-2"}
		if len(order) != len(want) {
			t.Fatalf("order=%v want %v", order, want)
		}
		for i := range want {
			if order[i] != want[i] {
				t.Fatalf("order=%v want %v", order, want)
			}
		}

		// Non-first IPv4 TCP fragment (no ports present) must flush all active
		// buckets before emitting the fragment.
		v4a1 := buildTestIPv4TCP(src, dst, 7000, 80, 1, true, 0, 64, 1000, 1, tcpFlagACK, 65535, nil, pay)
		v4a2 := buildTestIPv4TCP(src, dst, 7000, 80, 2, true, 0, 64, 2000, 1, tcpFlagACK, 65535, nil, pay)
		nonFirstFrag := make([]byte, 28)
		nonFirstFrag[0] = 0x45
		binary.BigEndian.PutUint16(nonFirstFrag[2:4], 28)
		binary.BigEndian.PutUint16(nonFirstFrag[6:8], 10) // fragOffset = 80 bytes
		nonFirstFrag[8] = 64
		nonFirstFrag[9] = unix.IPPROTO_TCP

		var fragOrder []int
		gro.ProcessBatch([][]byte{v4a1, v4a2, nonFirstFrag}, func(frame []byte, count int) {
			fragOrder = append(fragOrder, count)
		})
		if len(fragOrder) != 2 || fragOrder[0] != 2 || fragOrder[1] != 1 {
			t.Fatalf("non-first TCP fragment reordered ahead of active bucket: counts=%v", fragOrder)
		}
	})

	t.Run("zero allocations in steady-state ProcessBatch", func(t *testing.T) {
		pkts := make([][]byte, 16)
		for i := range pkts {
			pkts[i] = buildTestIPv4TCP(src, dst, 4000, 80, uint16(i), true, 0, 64, uint32(1000+i*1000), 1, tcpFlagACK, 65535, nil, pay)
		}
		allocs := testing.AllocsPerRun(50, func() {
			gro.ProcessBatch(pkts, func(_ []byte, _ int) {})
		})
		if allocs != 0 {
			t.Fatalf("ProcessBatch allocated %.1f times per run, want 0", allocs)
		}
	})
}
