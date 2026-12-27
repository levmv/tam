package proxy

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Limit the work in the dial loop when a DNS answer contains many addresses.
const maxDNSAddressesPerAnswer = 16
const MaxDNSAliases = 8

var (
	ErrDNSPolicy    = errors.New("DNS name belongs to the mesh")
	errDNS          = errors.New("external DNS lookup failed")
	errDNSOwnership = errors.New("external DNS socket was rejected")
)

// Lookup queries configured upstreams directly. Follow the checked CNAME chain
// and accept only addresses of the requested record type on that chain. Any
// name inside .tam or blockedZones (such as mesh reverse DNS zones) is rejected
// before querying upstreams and at every CNAME hop.
func Lookup(ctx context.Context, dial *net.Dialer, servers []netip.AddrPort, name string, ipv6 bool, blockedZones ...string) ([]netip.Addr, error) {
	recordType := dnsmessage.TypeA
	if ipv6 {
		recordType = dnsmessage.TypeAAAA
	}
	for hops := 0; ; {
		if InMeshDNSZone(name, blockedZones) {
			return nil, ErrDNSPolicy
		}
		queried := name
		fqdn, err := dnsmessage.NewName(name + ".")
		if err != nil {
			return nil, errDNS
		}
		q := dnsmessage.Question{Name: fqdn, Type: recordType, Class: dnsmessage.ClassINET}
		in, err := dnsAnswer(ctx, dial, servers, q)
		if err != nil {
			return nil, err
		}
		for {
			addrs, next, err := dnsRecords(in.Answers, name, recordType, blockedZones)
			if err != nil || len(addrs) != 0 {
				return addrs, err
			}
			if next == "" {
				if name == queried {
					return nil, errDNS
				}
				break // Ask the upstream for the last alias target.
			}
			if next == name || hops == MaxDNSAliases {
				return nil, errDNS
			}
			name = next
			hops++
		}
	}
}

// InDNSZone matches a zone apex or a descendant without regard to ASCII case.
// DNS messages include the final root dot, while proxy targets and resolver
// routes omit it. Either spelling is valid for both arguments.
func InDNSZone(name, zone string) bool {
	name = strings.TrimSuffix(name, ".")
	zone = strings.TrimSuffix(zone, ".")
	if zone == "" || len(name) < len(zone) {
		return false
	}
	start := len(name) - len(zone)
	return (start == 0 || name[start-1] == '.') && strings.EqualFold(name[start:], zone)
}

// InMeshDNSZone checks .tam and the mesh reverse zones. Custom aliases are
// exact catalog entries and do not claim their descendants.
func InMeshDNSZone(name string, reverse []string) bool {
	if InDNSZone(name, "tam") {
		return true
	}
	for _, zone := range reverse {
		if InDNSZone(name, zone) {
			return true
		}
	}
	return false
}

func dnsRecords(records []dnsmessage.Resource, name string, recordType dnsmessage.Type, blockedZones []string) (addresses []netip.Addr, alias string, err error) {
	for _, rr := range records {
		if rr.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(rr.Header.Name.String(), name+".") {
			continue
		}
		switch body := rr.Body.(type) {
		case *dnsmessage.AResource:
			if recordType == dnsmessage.TypeA && len(addresses) < maxDNSAddressesPerAnswer {
				addresses = append(addresses, netip.AddrFrom4(body.A))
			}
		case *dnsmessage.AAAAResource:
			if recordType == dnsmessage.TypeAAAA && len(addresses) < maxDNSAddressesPerAnswer {
				addresses = append(addresses, netip.AddrFrom16(body.AAAA).Unmap())
			}
		case *dnsmessage.CNAMEResource:
			next, err := DNSName(body.CNAME.String())
			if err != nil || alias != "" && alias != next {
				return nil, "", errDNS
			}
			if InMeshDNSZone(next, blockedZones) {
				return nil, "", ErrDNSPolicy
			}
			alias = next
		}
	}
	if len(addresses) != 0 && alias != "" {
		return nil, "", errDNS
	}
	return addresses, alias, nil
}

func dnsAnswer(ctx context.Context, dial *net.Dialer, servers []netip.AddrPort, q dnsmessage.Question) (dnsmessage.Message, error) {
	_, in, err := queryDNS(ctx, dial, servers, dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{q}}, false)
	return in, err
}

// ForwardDNS also accepts negative replies. It returns the checked wire
// message so the caller can preserve records with opaque RDATA.
func ForwardDNS(ctx context.Context, dial *net.Dialer, servers []netip.AddrPort, query dnsmessage.Message) ([]byte, dnsmessage.Message, error) {
	if len(query.Questions) != 1 {
		return nil, dnsmessage.Message{}, errDNS
	}
	return queryDNS(ctx, dial, servers, query, true)
}

func queryDNS(ctx context.Context, dial *net.Dialer, servers []netip.AddrPort, query dnsmessage.Message, negative bool) ([]byte, dnsmessage.Message, error) {
	var id [2]byte
	rand.Read(id[:])
	query.ID = binary.BigEndian.Uint16(id[:])
	raw, err := query.Pack()
	if err != nil {
		return nil, dnsmessage.Message{}, errDNS
	}
	q := query.Questions[0]
	for _, upstream := range servers {
		req, cancel := context.WithTimeout(ctx, 2*time.Second)
		body, in, err := exchangeDNS(req, dial, upstream, raw, false, query.ID, q)
		if err == errDNSOwnership && req.Err() == nil {
			// Try a fresh ephemeral port within the same lookup deadline.
			body, in, err = exchangeDNS(req, dial, upstream, raw, false, query.ID, q)
		}
		if err == nil && in.Truncated {
			body, in, err = exchangeDNS(req, dial, upstream, raw, true, query.ID, q)
		}
		cancel()
		if err == nil && !in.Truncated && (in.RCode == dnsmessage.RCodeSuccess || negative && in.RCode == dnsmessage.RCodeNameError) {
			return body, in, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, dnsmessage.Message{}, errDNS
}

func exchangeDNS(ctx context.Context, dial *net.Dialer, server netip.AddrPort, query []byte, tcp bool, id uint16, question dnsmessage.Question) ([]byte, dnsmessage.Message, error) {
	var in dnsmessage.Message
	network := "udp4"
	if tcp {
		network = "tcp4"
	}
	conn, err := dial.DialContext(ctx, network, server.String())
	if err != nil {
		return nil, in, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, in, err
		}
	}
	if tcp {
		query = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
	}
	if _, err := conn.Write(query); err != nil {
		if !tcp && errors.Is(err, syscall.EPERM) {
			return nil, in, errDNSOwnership
		}
		return nil, in, err
	}
	var udp [4096]byte
	var body []byte
	if tcp {
		if _, err := io.ReadFull(conn, udp[:2]); err != nil {
			return nil, in, err
		}
		body = make([]byte, int(binary.BigEndian.Uint16(udp[:2])))
		_, err = io.ReadFull(conn, body)
	} else {
		n, readErr := conn.Read(udp[:])
		body, err = udp[:n], readErr
	}
	if err != nil {
		return nil, in, err
	}
	// Parse the question before decoding answers. A truncated UDP packet
	// can end partway through an answer and still request a TCP retry.
	var parser dnsmessage.Parser
	h, err := parser.Start(body)
	if err != nil || !h.Response || h.ID != id || h.OpCode != 0 {
		return nil, in, errDNS
	}
	got, err := parser.Question()
	if err != nil || got.Type != question.Type || got.Class != question.Class ||
		!strings.EqualFold(got.Name.String(), question.Name.String()) {
		return nil, in, errDNS
	}
	if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
		return nil, in, errDNS
	}
	if h.Truncated && !tcp {
		in.Header = h
		return nil, in, nil
	}
	err = in.Unpack(body)
	return body, in, err
}
