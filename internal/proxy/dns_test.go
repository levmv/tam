package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsRR(name string, typ dnsmessage.Type, body dnsmessage.ResourceBody) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET, TTL: 60}, Body: body}
}

func dnsCNAME(src, dst string) dnsmessage.Resource {
	return dnsRR(src, dnsmessage.TypeCNAME, &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(dst)})
}

func dnsReply(t *testing.T, h dnsmessage.Header, q []dnsmessage.Question, answers ...dnsmessage.Resource) []byte {
	raw, err := (&dnsmessage.Message{Header: h, Questions: q, Answers: answers}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDNSRecordsFilteringAndLimits(t *testing.T) {
	many := make([]dnsmessage.Resource, maxDNSAddressesPerAnswer+4)
	for i := range many {
		many[i] = dnsRR("ExAmPlE.org.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{93, 184, 216, byte(i + 1)}})
	}
	many = append(many, dnsRR("other.org.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{1, 1, 1, 1}}), dnsRR("example.org.", dnsmessage.TypeAAAA, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()}))
	if addrs, alias, err := dnsRecords(many, "example.org", dnsmessage.TypeA, nil); err != nil || alias != "" || len(addrs) != maxDNSAddressesPerAnswer {
		t.Fatalf("got addrs=%d alias=%q err=%v", len(addrs), alias, err)
	}
	if v6, alias, err := dnsRecords([]dnsmessage.Resource{dnsRR("v6.example.org.", dnsmessage.TypeAAAA, &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("::ffff:93.184.216.34").As16()})}, "v6.example.org", dnsmessage.TypeAAAA, nil); err != nil || alias != "" || !slices.Equal(v6, []netip.Addr{netip.MustParseAddr("93.184.216.34")}) {
		t.Fatalf("unexpected AAAA unmap: addrs=%v alias=%q err=%v", v6, alias, err)
	}
	blocked := []string{"0.77.10.in-addr.arpa.", "9.8.7.6.5.4.3.2.1.0.d.f.ip6.arpa."}
	for _, tc := range []struct {
		records []dnsmessage.Resource
		wantErr error
	}{
		{[]dnsmessage.Resource{dnsCNAME("evil.example.org.", "home.tam.")}, ErrDNSPolicy},
		{[]dnsmessage.Resource{dnsCNAME("rev4.example.org.", "2.0.77.10.in-addr.arpa.")}, ErrDNSPolicy},
		{[]dnsmessage.Resource{dnsCNAME("rev6.example.org.", "1.0.0.0.9.8.7.6.5.4.3.2.1.0.d.f.ip6.arpa.")}, ErrDNSPolicy},
		{[]dnsmessage.Resource{dnsCNAME("a.example.org.", "b.example.org."), dnsCNAME("a.example.org.", "c.example.org.")}, errDNS},
		{[]dnsmessage.Resource{dnsCNAME("a.example.org.", "b.example.org."), dnsRR("a.example.org.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})}, errDNS},
	} {
		if _, _, err := dnsRecords(tc.records, strings.TrimSuffix(tc.records[0].Header.Name.String(), "."), dnsmessage.TypeA, blocked); !errors.Is(err, tc.wantErr) {
			t.Fatalf("err = %v, want %v", err, tc.wantErr)
		}
	}
}

func startMockDNS(t *testing.T, fn func(tcp bool, q dnsmessage.Message) []byte) netip.AddrPort {
	t.Helper()
	var ln *net.TCPListener
	var pc *net.UDPConn
	var err error
	for range 8 {
		if ln, err = net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		if pc, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ln.Addr().(*net.TCPAddr).Port}); err == nil {
			break
		}
		_ = ln.Close()
	}
	if err != nil {
		t.Fatalf("bind matching UDP/TCP loopback port: %v", err)
	}
	handle := func(tcp bool, raw []byte) []byte {
		var q dnsmessage.Message
		if q.Unpack(raw) != nil {
			return nil
		}
		return fn(tcp, q)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		var buf [4096]byte
		for {
			n, addr, err := pc.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			if resp := handle(false, buf[:n]); len(resp) != 0 {
				_, _ = pc.WriteToUDP(resp, addr)
			}
		}
	})
	wg.Go(func() {
		for {
			c, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			var hdr [2]byte
			if _, err := io.ReadFull(c, hdr[:]); err == nil {
				raw := make([]byte, binary.BigEndian.Uint16(hdr[:]))
				if _, err := io.ReadFull(c, raw); err == nil {
					if resp := handle(true, raw); len(resp) != 0 {
						_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
					}
				}
			}
			_ = c.Close()
		}
	})
	t.Cleanup(func() { _ = pc.Close(); _ = ln.Close(); wg.Wait() })
	return pc.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestLookupCNAMEChainPolicyAndTCPFallback(t *testing.T) {
	dial := &net.Dialer{}
	bad := startMockDNS(t, func(_ bool, q dnsmessage.Message) []byte {
		return dnsReply(t, dnsmessage.Header{ID: q.ID ^ 1, Response: true}, q.Questions)
	})
	good := startMockDNS(t, func(tcp bool, q dnsmessage.Message) []byte {
		h, name := dnsmessage.Header{ID: q.ID, Response: true}, strings.ToLower(q.Questions[0].Name.String())
		if tcp {
			return dnsReply(t, h, q.Questions, dnsRR("final.example.org.", dnsmessage.TypeA, &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}}))
		}
		switch name {
		case "chain.example.org.":
			return dnsReply(t, h, q.Questions, dnsCNAME("chain.example.org.", "hop.example.org."), dnsCNAME("hop.example.org.", "final.example.org."))
		case "final.example.org.":
			return dnsReply(t, dnsmessage.Header{ID: q.ID, Response: true, Truncated: true}, q.Questions)
		case "evil.example.org.":
			return dnsReply(t, h, q.Questions, dnsCNAME("evil.example.org.", "node.tam."))
		case "rev.example.org.":
			return dnsReply(t, h, q.Questions, dnsCNAME("rev.example.org.", "2.0.77.10.in-addr.arpa."))
		case "loop.example.org.":
			return dnsReply(t, h, q.Questions, dnsCNAME("loop.example.org.", "loop.example.org."))
		case "missing.example.org.":
			return dnsReply(t, dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeNameError}, q.Questions)
		default:
			var n int
			if _, err := fmt.Sscanf(name, "h%d.example.org.", &n); err == nil {
				return dnsReply(t, h, q.Questions, dnsCNAME(name, fmt.Sprintf("h%d.example.org.", n+1)))
			}
			return nil
		}
	})
	servers := []netip.AddrPort{bad, good}
	if addrs, err := Lookup(t.Context(), dial, servers, "chain.example.org", false); err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("93.184.216.34")}) {
		t.Fatalf("chain lookup failed: addrs=%v err=%v", addrs, err)
	}
	blocked := []string{"0.77.10.in-addr.arpa.", "9.8.7.6.5.4.3.2.1.0.d.f.ip6.arpa."}
	for name, wantErr := range map[string]error{
		"home.tam": ErrDNSPolicy, "evil.example.org": ErrDNSPolicy,
		"2.0.77.10.in-addr.arpa": ErrDNSPolicy, "rev.example.org": ErrDNSPolicy,
		"1.0.0.0.9.8.7.6.5.4.3.2.1.0.d.f.ip6.arpa": ErrDNSPolicy,
		"loop.example.org":                         errDNS, "h0.example.org": errDNS, "missing.example.org": errDNS,
	} {
		if _, err := Lookup(t.Context(), dial, servers, name, false, blocked...); !errors.Is(err, wantErr) {
			t.Fatalf("%s returned %v, want %v", name, err, wantErr)
		}
	}

	if _, _, err := ForwardDNS(t.Context(), dial, []netip.AddrPort{good}, dnsmessage.Message{}); !errors.Is(err, errDNS) {
		t.Fatalf("empty ForwardDNS query returned %v, want errDNS", err)
	}
	q := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("missing.example.org."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	if raw, reply, err := ForwardDNS(t.Context(), dial, []netip.AddrPort{good}, q); err != nil || len(raw) == 0 || reply.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("ForwardDNS NXDOMAIN failed: len=%d rcode=%v err=%v", len(raw), reply.RCode, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Lookup(ctx, dial, []netip.AddrPort{good}, "chain.example.org", false); err == nil {
		t.Fatal("cancelled lookup unexpectedly succeeded")
	}
}
