package testnet

import (
	"encoding/binary"
	"net/netip"
)

// UDPPacket builds an IP datagram with valid IP/UDP lengths and checksums.
// Invalid fixture arguments panic; special addresses are allowed for drop tests.
func UDPPacket(source, destination netip.Addr, size int) []byte {
	header := 20
	if source.Is6() {
		header = 40
	}
	if !source.IsValid() || !destination.IsValid() || source.Is4() != destination.Is4() || size < header+8 || size > 65535 {
		panic("testnet: invalid UDP packet arguments")
	}
	raw := make([]byte, size)
	var pseudo [8]byte
	pseudoHeader := pseudo[:]
	if source.Is4() {
		raw[0], raw[8], raw[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(raw[2:4], uint16(size))
		a, b := source.As4(), destination.As4()
		copy(raw[12:16], a[:])
		copy(raw[16:20], b[:])
		binary.BigEndian.PutUint16(raw[10:12], PacketChecksum(raw[:20]))
		pseudo[1] = 17
		binary.BigEndian.PutUint16(pseudo[2:4], uint16(size-header))
		pseudoHeader = pseudo[:4]
	} else {
		raw[0], raw[6], raw[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(raw[4:6], uint16(size-header))
		a, b := source.As16(), destination.As16()
		copy(raw[8:24], a[:])
		copy(raw[24:40], b[:])
		binary.BigEndian.PutUint32(pseudo[:4], uint32(size-header))
		pseudo[7] = 17
	}
	udp := raw[header:]
	binary.BigEndian.PutUint16(udp[:2], 12345)
	binary.BigEndian.PutUint16(udp[2:4], 54321)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	addresses := raw[12:20]
	if source.Is6() {
		addresses = raw[8:40]
	}
	checksum := PacketChecksum(addresses, pseudoHeader, udp)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	return raw
}

// PacketChecksum calculates an Internet checksum. Only the last part may
// have odd length.
func PacketChecksum(parts ...[]byte) uint16 {
	var sum uint32
	for _, part := range parts {
		for len(part) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(part))
			part = part[2:]
		}
		if len(part) != 0 {
			sum += uint32(part[0]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
