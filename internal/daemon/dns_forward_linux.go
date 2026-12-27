package daemon

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/proxy"
)

const (
	maxPendingDNS = 64
	maxDNSWait    = 4 * time.Second
	meshDNSUDP    = 1232 // The IPv6 payload in a 1280-byte mesh packet.
)

var errDNSAnswer = errors.New("unsafe answer from the DNS upstream")

type dnsQueryKey struct {
	policy   context.Context
	servers  *proxyDNSServers
	remote   netip.AddrPort // The VPN DNS listener. Its lifetime is tied to policy.
	catalog  *dnsCatalog    // Set for local callers, whose answers may use this catalog.
	reverse  [2]string      // Fully qualified mesh reverse zones, enforced even on exit nodes.
	caller   uint8
	question dnsmessage.Question
	rd, cd   bool
	edns, do bool
}

type dnsFlight struct {
	done chan struct{}
	wire []byte
}

type dnsForwarder struct {
	slots chan struct{}
	mu    sync.Mutex
	live  map[dnsQueryKey]*dnsFlight
}

func newDNSForwarder() dnsForwarder {
	return dnsForwarder{slots: make(chan struct{}, maxPendingDNS), live: make(map[dnsQueryKey]*dnsFlight)}
}

func dnsName(n dnsmessage.Name) string { return strings.ToLower(n.String()) }

func (d *dnsRuntime) forwardDNS(key dnsQueryKey, raw []byte,
	response *dnsmessage.Message, tcp bool, write dnsWriter) error {
	response.RecursionAvailable = true
	limit := 512
	if !recursiveDNSQuestion(key.question) {
		return d.sendForwarded(key, response, nil, tcp, limit, write)
	}
	limit, valid := dnsForwardOptions(&key, raw)
	if !valid {
		response.RCode = dnsmessage.RCodeFormatError
		return d.sendForwarded(key, response, nil, tcp, limit, write)
	}
	response.RCode = dnsmessage.RCodeServerFailure
	if key.servers == nil && !key.remote.IsValid() {
		return d.sendForwarded(key, response, nil, tcp, limit, write)
	}
	select {
	case d.external.slots <- struct{}{}:
	default:
		return d.sendForwarded(key, response, nil, tcp, limit, write)
	}
	work := func() error {
		defer func() { <-d.external.slots }()
		wire := d.external.lookup(key, d.queryUpstreamDNS)
		return d.sendForwarded(key, response, wire, tcp, limit, write)
	}
	if tcp {
		return work()
	}
	// One slow upstream must not hold the UDP listener or the local catalog.
	d.wg.Go(func() { _ = work() })
	return nil
}

func recursiveDNSQuestion(q dnsmessage.Question) bool {
	const typeIXFR dnsmessage.Type = 251
	return q.Class == dnsmessage.ClassINET && q.Type != typeIXFR && q.Type != dnsmessage.TypeAXFR
}

func dnsForwardOptions(key *dnsQueryKey, raw []byte) (int, bool) {
	var request dnsmessage.Message
	if err := request.Unpack(raw); err != nil || len(request.Additionals) > 1 {
		return 512, false
	}
	key.rd, key.cd = request.RecursionDesired, request.CheckingDisabled
	if len(request.Additionals) == 0 {
		return 512, true
	}
	opt := request.Additionals[0].Header
	if opt.Type != dnsmessage.TypeOPT || opt.Name.String() != "." {
		return 512, false
	}
	key.edns, key.do = true, opt.DNSSECAllowed()
	return min(meshDNSUDP, max(512, int(opt.Class))), true
}

func (d *dnsRuntime) sendForwarded(key dnsQueryKey, response *dnsmessage.Message, wire []byte, tcp bool,
	limit int, write dnsWriter) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	policy := key.policy
	if d.queryContext != policy || policy.Err() != nil || (!d.vpn.On || key.caller != 0) && key.servers != d.upstreams.active.Load() ||
		key.servers != nil && key.servers.ctx.Err() != nil {
		return nil
	}
	if tcp && key.servers != nil {
		// A stalled TCP write must also stop when its upstream is replaced.
		ctx, cancel := context.WithCancel(policy)
		defer cancel()
		stop := context.AfterFunc(key.servers.ctx, cancel)
		defer stop()
		if key.servers.ctx.Err() != nil {
			return nil
		}
		policy = ctx
	}
	return writeForwardedDNS(policy, response, wire, tcp, limit, write)
}

func writeForwardedDNS(policy context.Context, response *dnsmessage.Message, wire []byte, tcp bool, limit int, write dnsWriter) error {
	if len(wire) == 0 || len(wire) > 65535 {
		return sendDNS(policy, response, tcp, write)
	}
	if !tcp && len(wire) > limit {
		response.RCode = dnsmessage.RCode(wire[3] & 0xf)
		response.Truncated = true
		return sendDNS(policy, response, false, write)
	}
	out := bytes.Clone(wire)
	binary.BigEndian.PutUint16(out[:2], response.ID)
	out[3] &^= 0x20 // A relay does not validate the answer's DNSSEC signatures.
	return sendDNSWire(policy, out, tcp, write)
}

func (f *dnsForwarder) lookup(key dnsQueryKey, query func(dnsQueryKey) []byte) []byte {
	f.mu.Lock()
	if flight := f.live[key]; flight != nil {
		f.mu.Unlock()
		select {
		case <-key.policy.Done():
			return nil
		case <-flight.done:
			return flight.wire
		}
	}
	flight := &dnsFlight{done: make(chan struct{})}
	f.live[key] = flight
	f.mu.Unlock()
	flight.wire = query(key)
	f.mu.Lock()
	delete(f.live, key)
	close(flight.done)
	f.mu.Unlock()
	return flight.wire
}

func (d *dnsRuntime) queryUpstreamDNS(key dnsQueryKey) []byte {
	query := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: key.rd, CheckingDisabled: key.cd},
		Questions: []dnsmessage.Question{key.question}}
	if key.edns {
		var header dnsmessage.ResourceHeader
		_ = header.SetEDNS0(meshDNSUDP, 0, key.do)
		query.Additionals = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.OPTResource{}}}
	}
	ctx, cancel := context.WithTimeout(key.policy, maxDNSWait)
	defer cancel()
	if key.servers != nil {
		stop := context.AfterFunc(key.servers.ctx, cancel)
		defer stop()
		if key.servers.ctx.Err() != nil {
			return nil
		}
	}
	dial, servers := d.dnsUpstream(key)
	wire, answer, err := proxy.ForwardDNS(ctx, &dial, servers, query)
	if err != nil {
		return nil
	}
	filtered, err := filterDNSAnswer(answer, wire, key.catalog, key.reverse)
	if err != nil {
		return nil
	}
	return filtered
}

func (d *dnsRuntime) dnsUpstream(key dnsQueryKey) (net.Dialer, []netip.AddrPort) {
	var dial net.Dialer
	switch {
	case key.remote.IsValid():
		dial.Control = func(_, _ string, raw syscall.RawConn) error {
			return linuxio.BindOutput(raw, d.resolved.index)
		}
		return dial, []netip.AddrPort{key.remote}
	case key.caller != 0:
		dial.Control = func(_, _ string, raw syscall.RawConn) error {
			return markSocket(raw, linuxio.ProxyMark|int(key.caller))
		}
	default:
		dial.ControlContext = d.directDNS
	}
	return dial, key.servers.addresses
}

func (d *dnsRuntime) directDNS(ctx context.Context, _, endpoint string, raw syscall.RawConn) error {
	server, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return err
	}
	index, err := netpolicy.OutputInterface(ctx, server.Addr(), netip.Addr{})
	if err != nil {
		return err
	}
	if index == d.resolved.index {
		return unix.ENETUNREACH
	}
	// Pin the socket to the external interface found by the ordinary route
	// lookup. If routing changes mid-query, it cannot fall back to tam0.
	return linuxio.BindOutput(raw, index)
}

func filterDNSAnswer(answer dnsmessage.Message, wire []byte, catalog *dnsCatalog, reverse [2]string) ([]byte, error) {
	// Only the requested name's chain can enter the local catalog (.tam or mesh
	// reverse zones). An exit returns the external CNAMEs so its client can
	// finish the lookup against its own view without disclosing exit data.
	var chain []dnsmessage.Resource
	name := dnsName(answer.Questions[0].Name)
	seen := map[string]bool{name: true}
	for {
		var alias dnsmessage.Resource
		var next string
		for _, rr := range answer.Answers {
			cname, ok := rr.Body.(*dnsmessage.CNAMEResource)
			if !ok || rr.Header.Class != dnsmessage.ClassINET || dnsName(rr.Header.Name) != name {
				continue
			}
			target := dnsName(cname.CNAME)
			if next != "" && next != target {
				return nil, errDNSAnswer
			}
			alias, next = rr, target
		}
		if next == "" {
			break
		}
		if len(chain) == proxy.MaxDNSAliases || seen[next] {
			return nil, errDNSAnswer
		}
		chain = append(chain, alias)
		if proxy.InMeshDNSZone(next, reverse[:]) {
			answer.RCode = dnsmessage.RCodeSuccess
			answer.Authoritative = false
			answer.Answers, answer.Authorities, answer.Additionals = keepCNAMESignatures(chain, answer.Answers), nil, nil
			if catalog != nil {
				q := answer.Questions[0]
				q.Name = alias.Body.(*dnsmessage.CNAMEResource).CNAME
				var local dnsmessage.Message
				catalog.answerZone(&local, q, next)
				answer.RCode = local.RCode
				answer.Answers = append(answer.Answers, local.Answers...)
				answer.Authorities = local.Authorities
			}
			return answer.Pack()
		}
		seen[next] = true
		name = next
	}
	for _, records := range [3][]dnsmessage.Resource{answer.Answers, answer.Authorities, answer.Additionals} {
		for _, rr := range records {
			if proxy.InMeshDNSZone(rr.Header.Name.String(), reverse[:]) {
				return nil, errDNSAnswer
			}
		}
	}
	// Keeping the original packet also preserves unknown record types and
	// compression pointers in their RDATA.
	return wire, nil
}

func keepCNAMESignatures(chain, answers []dnsmessage.Resource) []dnsmessage.Resource {
	const rrSig dnsmessage.Type = 46
	aliases := chain
	for _, rr := range answers {
		sig, ok := rr.Body.(*dnsmessage.UnknownResource)
		if !ok || rr.Header.Type != rrSig || rr.Header.Class != dnsmessage.ClassINET ||
			len(sig.Data) < 20 || dnsmessage.Type(binary.BigEndian.Uint16(sig.Data)) != dnsmessage.TypeCNAME ||
			!uncompressedSigner(sig.Data[18:]) {
			continue
		}
		owner := dnsName(rr.Header.Name)
		if slices.ContainsFunc(aliases, func(alias dnsmessage.Resource) bool { return dnsName(alias.Header.Name) == owner }) {
			chain = append(chain, rr)
		}
	}
	return chain
}

// RRSIG stores its signer name without compression. This lets the signature
// move to a rebuilt DNS message without carrying a pointer to the old one.
func uncompressedSigner(name []byte) bool {
	for len(name) != 0 {
		label := int(name[0])
		if label == 0 {
			return len(name) > 1 // Signature bytes follow the name.
		}
		if label > 63 || label >= len(name) {
			return false
		}
		name = name[1+label:]
	}
	return false
}
