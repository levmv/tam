package ipcheck_test

import (
	"bytes"
	"testing"

	"tam/internal/ipcheck"
)

func TestFlowUsesPortsForWholePacketsAndIDForFragments(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		name := "IPv4"
		header, idByte := 20, 5
		if ipv6 {
			name, header, idByte = "IPv6", 40, 47
		}
		t.Run(name, func(t *testing.T) {
			key := func(raw []byte) ipcheck.FlowKey {
				t.Helper()
				_, flow, ok := ipcheck.CheckFlow(raw)
				if !ok {
					t.Fatal("flow fixture is not a valid IP packet")
				}
				return flow
			}
			whole := udpPacket(ipv6)
			whole[header+1] = 7
			other := bytes.Clone(whole)
			other[header+3] = 42
			if key(whole) == key(other) {
				t.Fatal("different ports produced the same flow key")
			}
			first := fragment(bytes.Clone(whole), 0, true)
			later := fragment(ipPacket(ipv6, 17, []byte{42}), 24, false)
			first[idByte], later[idByte] = 11, 11
			if key(first) != key(later) || key(first) == key(whole) {
				t.Fatal("fragment grouping depended on the transport header")
			}
			later[idByte]++
			if key(first) == key(later) {
				t.Fatal("fragment ID did not distinguish datagrams")
			}
			if ipv6 && key(fragment(whole, 0, false)) != key(whole) {
				t.Fatal("an atomic IPv6 fragment should use its ports")
			}
		})
	}
}
