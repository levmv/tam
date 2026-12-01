package proxy

import (
	"bytes"
	"io"
	"net/netip"
	"testing"
)

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte("CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"), true)
	f.Add([]byte("CONNECT [2001:db8::1]:8080 HTTP/1.0\r\nProxy-Authorization: Basic ZXhpdDpwYXNz\r\n\r\nearly"), true)
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"), true)
	f.Add([]byte{5, 1, 0, 5, 1, 0, 1, 1, 1, 1, 1, 0, 80}, true)
	f.Add([]byte{5, 1, 0, 5, 1, 0, 1, 1, 1, 1, 1, 0, 80}, false)
	f.Add([]byte{5, 2, 0, 2, 1, 4, 'e', 'x', 'i', 't', 1, 'x', 5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g', 1, 187}, true)
	f.Add([]byte{5, 1, 0, 5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53}, false)
	f.Add([]byte{}, true)
	f.Add([]byte{}, false)

	f.Fuzz(func(t *testing.T, input []byte, local bool) {
		if len(input) > maxHTTPHeader+512 {
			return
		}
		conn := struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(input), io.Discard}
		req, err := ReadRequest(conn, local)
		if err != nil {
			return
		}
		if req.Target.Port == 0 {
			t.Fatal("accepted request with port 0")
		}
		if req.Target.Address.IsValid() == (req.Target.Name != "") {
			t.Fatalf("accepted ambiguous target: %+v", req.Target)
		}
		if req.Target.Name != "" {
			if norm, err := DNSName(req.Target.Name); err != nil || norm != req.Target.Name {
				t.Fatalf("accepted non-canonical DNS name %q (%v)", req.Target.Name, err)
			}
		} else if req.Target.Address.Is4In6() || req.Target.Address.Zone() != "" {
			t.Fatalf("accepted non-canonical target address %v", req.Target.Address)
		}
		if err := req.Reply(io.Discard, Success, netip.AddrPort{}, io.Discard); err != nil {
			t.Fatalf("Reply failed on accepted request: %v", err)
		}
	})
}

func FuzzTrojan(f *testing.F) {
	password := append(bytes.Repeat([]byte{'a'}, 56), '\r', '\n')
	connectReq := append(append([]byte{TrojanConnect}, appendTarget(nil, Target{Name: "example.org", Port: 443})...), '\r', '\n')
	dnsReq := append(append([]byte{TrojanDNS}, appendTarget(nil, Target{Address: netip.MustParseAddr("1.1.1.1"), Port: 53})...), '\r', '\n')
	var dgram bytes.Buffer
	if err := WriteTrojanDatagram(&dgram, Target{Address: netip.MustParseAddr("2001:db8::53"), Port: 53}, []byte("query")); err != nil {
		f.Fatal(err)
	}
	f.Add(append(bytes.Clone(password), connectReq...))
	f.Add(append(append(bytes.Clone(password), dnsReq...), dgram.Bytes()...))
	f.Add(connectReq)
	f.Add(dgram.Bytes())
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4096 {
			return
		}
		var buf [4096]byte
		r := bytes.NewReader(input)
		if _, err := ReadTrojanPassword(r); err == nil {
			if cmd, _, err := ReadTrojanRequest(r); err == nil && cmd == TrojanDNS {
				_, _, _ = ReadTrojanDatagram(r, buf[:])
			}
		}
		if cmd, target, err := ReadTrojanRequest(bytes.NewReader(input)); err == nil {
			if cmd != TrojanConnect && cmd != TrojanDNS {
				t.Fatalf("unexpected Trojan command %d", cmd)
			}
			if target.Address.IsValid() == (target.Name != "") {
				t.Fatalf("ambiguous Trojan request target: %+v", target)
			}
		}
		if target, pkt, err := ReadTrojanDatagram(bytes.NewReader(input), buf[:]); err == nil {
			var encoded bytes.Buffer
			if err := WriteTrojanDatagram(&encoded, target, pkt); err != nil {
				t.Fatalf("WriteTrojanDatagram failed after ReadTrojanDatagram: %v", err)
			}
			var roundTrip [4096]byte
			gotTarget, gotPkt, err := ReadTrojanDatagram(&encoded, roundTrip[:])
			if err != nil || gotTarget != target || !bytes.Equal(gotPkt, pkt) {
				t.Fatalf("Trojan datagram round-trip mismatch: target=%+v/%+v err=%v", gotTarget, target, err)
			}
		}
	})
}
