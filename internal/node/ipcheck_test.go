package node

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

type dataIPCase struct {
	name  string
	raw   []byte
	valid bool
}

func dataIPCases(t *testing.T, pins roster.Service, ipv6, incoming bool) []dataIPCase {
	t.Helper()
	address := func(id uint8, service bool) netip.Addr {
		t.Helper()
		a, err := pins.Address(id, ipv6, service)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	from, to := uint8(1), uint8(2)
	if incoming {
		from, to = to, from
	}
	source, destination, third := address(from, false), address(to, false), address(3, false)
	physical := netip.MustParseAddr("192.0.2.1")
	if ipv6 {
		physical = netip.MustParseAddr("2001:db8::1")
	}
	packet := func(source, destination netip.Addr) []byte { return testnet.UDPPacket(source, destination, 64) }
	unsupported := packet(source, destination)
	if ipv6 {
		unsupported[6] = 59
	} else {
		unsupported[9] = 47
	}
	cases := []dataIPCase{
		{"udp", packet(source, destination), true},
		{"source-node", packet(third, destination), false},
		{"destination-node", packet(source, third), false},
		{"source-physical", packet(physical, destination), false},
		{"destination-physical", packet(source, physical), false},
		{"protocol", unsupported, false},
		{"icmp-error", dataICMPError(source, destination, destination, source), true},
		{"icmp-foreign-quote", dataICMPError(source, destination, destination, third), false},
	}
	if ipv6 {
		cases = append(cases,
			dataIPCase{"source-service", packet(address(from, true), destination), false},
			dataIPCase{"destination-service", packet(source, address(to, true)), false},
			dataIPCase{"source-other-host", packet(source.Next().Next(), destination), false},
			dataIPCase{"destination-other-host", packet(source, destination.Next().Next()), false},
		)
	}
	return cases
}

func dataICMPError(source, destination, quotedSource, quotedDestination netip.Addr) []byte {
	header, protocol, typ := 20, 9, byte(3)
	if source.Is6() {
		header, protocol, typ = 40, 6, 1
	}
	raw := testnet.UDPPacket(source, destination, header+8)
	clear(raw[header:])
	raw[header] = typ
	if source.Is6() {
		raw[protocol] = 58
	} else {
		raw[protocol] = 1
	}
	quote := testnet.UDPPacket(quotedSource, quotedDestination, 64)
	raw = append(raw, quote[:header+8]...)
	if source.Is6() {
		binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)-40))
	} else {
		binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
	}
	return raw
}

func TestDataIPValidation(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		for _, incoming := range []bool{false, true} {
			t.Run(fmt.Sprintf("ipv6=%v/incoming=%v", ipv6, incoming), func(t *testing.T) {
				n, link, remote, l, p := unitE2E(t)
				for _, c := range dataIPCases(t, n.sessions.pins, ipv6, incoming) {
					t.Run(c.name, func(t *testing.T) {
						before := n.Status().Counters
						var out []Action
						if incoming {
							frame := remoteE2EFrame(t, remote, p.e2e.current.index, wire.TypeData, c.raw)
							injectE2E(t, n, link, l, frame, &out)
						} else {
							b, ok := n.env.Pool.Acquire()
							if !ok {
								t.Fatal("missing packet buffer")
							}
							b = b.Window(0, len(c.raw))
							copy(b.Bytes(), c.raw)
							n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
						}
						writes := 0
						for _, action := range out {
							if action.Kind == WriteTun {
								writes++
								if !bytes.Equal(action.Packet.Buffer.Bytes(), c.raw) {
									t.Error("TUN payload changed")
								}
							}
						}
						releaseActions(out)
						after := n.Status().Counters
						if c.valid {
							if incoming && (writes != 1 || after.DataReceived != before.DataReceived+1) || !incoming && (writes != 0 || after.DataSent != before.DataSent+1) {
								t.Fatal("valid DATA did not pass", after)
							}
						} else if writes != 0 || after.DataReceived != before.DataReceived || after.DataSent != before.DataSent ||
							after.InvalidIP+after.Denied != before.InvalidIP+before.Denied+1 {
							t.Fatal("invalid DATA was not dropped", after)
						}
						if n.env.Pool.InUse() != 0 || p.e2e.queue.count != 0 {
							t.Fatal("DATA retained a buffer or entered the handshake queue")
						}
					})
				}
			})
		}
	}
}

func TestInvalidIPDoesNotStartE2E(t *testing.T) {
	n, _, l := confirmedUnitLink(t)
	raw := unitOutboundIP(t, n)
	raw[9] = 47
	b, ok := n.env.Pool.Acquire()
	if !ok {
		t.Fatal("missing packet buffer")
	}
	b = b.Window(0, len(raw))
	copy(b.Bytes(), raw)
	var out []Action
	n.Handle(n.now, Event{Kind: ReceiveTun, Packet: Packet{Buffer: b}}, &out)
	releaseActions(out)
	if l.peer.e2e != nil || n.env.Pool.InUse() != 0 || n.Status().Counters.InvalidIP != 1 {
		t.Fatal("invalid IP started E2E or retained a packet")
	}
}
