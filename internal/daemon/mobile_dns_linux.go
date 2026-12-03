package daemon

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/proxy"
	"tam/internal/roster"
)

func (p *mobilePolicy) dnsTarget(target proxy.Target) bool {
	return target.Port == roster.DNSPort && (target.Address == p.dns4 || target.Address == p.dns6)
}

// The selected exit belongs to the profile's signed verifier. The local
// desktop VPN's current exit and its DNS settings do not choose this path.
func (r *mobileRuntime) dnsRoute(ctx context.Context, state *mobilePolicy, cred roster.MobileVerifier) dnsQueryKey {
	catalog := state.catalogFor(cred)
	key := dnsQueryKey{policy: ctx, catalog: catalog, reverse: catalog.reverseZoneNames()}
	p := state.policy
	exit := cred.Exit
	if r.dns == nil || proxyGranted(p, exit, false)&proxyInternet == 0 {
		return key
	}
	if exit == p.View.Self.Identity.Ref() {
		key.caller = exit.NodeID
		key.servers = r.dns.upstreams.active.Load()
	} else {
		addr, _ := p.Service.Address(exit.NodeID, false, false)
		key.remote = netip.AddrPortFrom(addr, roster.DNSPort)
	}
	return key
}

func (r *mobileRuntime) lookupInternet(ctx context.Context, key dnsQueryKey, name string, ipv6 bool) ([]netip.Addr, error) {
	dial, servers := r.dns.dnsUpstream(key)
	return proxy.Lookup(ctx, &dial, servers, name, ipv6, key.reverse[:]...)
}

func (r *mobileRuntime) serveDNS(ctx context.Context, conn net.Conn, state *mobilePolicy, cred roster.MobileVerifier, command byte) {
	var data [maxCatalogQuery]byte
	for {
		if conn.SetReadDeadline(time.Now().Add(catalogReadWait)) != nil {
			return
		}
		if command == proxy.TrojanDNS {
			target, packet, err := proxy.ReadTrojanDatagram(conn, data[:])
			if err != nil || !state.dnsTarget(target) {
				return
			}
			if err := r.replyMobileDNS(ctx, state, cred, packet, false, func(ctx context.Context, out []byte) error {
				if err := ctx.Err(); err != nil {
					return err
				}
				if err := conn.SetWriteDeadline(time.Now().Add(catalogWriteWait)); err != nil {
					return err
				}
				return proxy.WriteTrojanDatagram(conn, target, out)
			}); err != nil {
				return
			}
			continue
		}
		if _, err := io.ReadFull(conn, data[:2]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(data[:2]))
		if n == 0 || n > len(data) {
			return
		}
		if _, err := io.ReadFull(conn, data[:n]); err != nil {
			return
		}
		if err := r.replyMobileDNS(ctx, state, cred, data[:n], true, func(ctx context.Context, out []byte) error {
			return writeTCPDNS(ctx, conn, out)
		}); err != nil {
			return
		}
	}
}

func (r *mobileRuntime) replyMobileDNS(ctx context.Context, state *mobilePolicy, cred roster.MobileVerifier, raw []byte, tcp bool, write dnsWriter) error {
	response := state.catalogFor(cred).response(raw, true)
	if response == nil {
		return nil
	}
	if response.RCode != dnsmessage.RCodeRefused || len(response.Questions) != 1 || !recursiveDNSQuestion(response.Questions[0]) {
		return sendDNS(ctx, response, tcp, write)
	}

	key := r.dnsRoute(ctx, state, cred)
	key.question = response.Questions[0]
	limit, valid := dnsForwardOptions(&key, raw)
	if !valid {
		response.RCode = dnsmessage.RCodeFormatError
		return sendDNS(ctx, response, tcp, write)
	}
	response.RecursionAvailable = true
	response.RCode = dnsmessage.RCodeServerFailure
	var wire []byte
	if key.remote.IsValid() || key.servers != nil {
		select {
		case r.dns.external.slots <- struct{}{}:
			wire = r.dns.queryUpstreamDNS(key)
			<-r.dns.external.slots
		default:
		}
	}
	if key.servers != nil && key.servers.ctx.Err() != nil {
		wire = nil
	}
	return writeForwardedDNS(ctx, response, wire, tcp, limit, write)
}
