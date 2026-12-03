package cli

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"

	"tam/internal/admin"
	"tam/internal/ipcheck"
	"tam/internal/roster"
)

type mobileExportFlags struct {
	format string
	ip     string
}

func (o *mobileExportFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.format, "format", "sing-box", "output format: sing-box or uri")
	fs.StringVar(&o.ip, "server-ip", "", "connect to `IP` while verifying TLS against the entry domain")
}

func (c *cli) exportMobileProfile(ctx context.Context, args []string) int {
	flags := commandFlags("mobile profile export")
	var opts mobileExportFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 1 {
		return c.usage("Expected mobile profile export NAME [--format sing-box|uri] [--server-ip IP]")
	}
	switch opts.format {
	case "sing-box", "uri":
	default:
		return c.usage(fmt.Sprintf("Unsupported export format %q. Use sing-box or uri.", opts.format))
	}
	ip := &opts.ip
	name := pos[0]
	if !roster.ValidLabel(name) {
		return c.usage("Invalid profile name. Use a lowercase name like phone.")
	}
	var bootstrap netip.Addr
	if *ip != "" {
		addr, err := netip.ParseAddr(*ip)
		if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
			return c.usage("Server IP must be a unicast IP address")
		}
		bootstrap = addr.Unmap()
	}
	var profile []byte
	reply, err := c.readAdminSource(ctx, func(_ *admin.Key, service roster.Service, source *roster.Source) error {
		i, ok := mobileClientIndex(source, name)
		if !ok {
			return fmt.Errorf("unknown mobile profile %q", name)
		}
		client := source.MobileClients[i]
		e, ok := mobileEntryIndex(source, client.Entry.NodeID)
		if !ok {
			return roster.ErrValue
		}
		var err error
		if opts.format == "uri" {
			profile, err = trojanURIProfile(client, source.MobileEntries[e], bootstrap)
		} else {
			profile, err = singBoxProfile(service, client, source.MobileEntries[e], bootstrap)
		}
		return err
	})
	defer func() { clear(profile) }()
	if err != nil {
		return c.failure(err)
	}
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	profile = append(profile, '\n')
	return c.writeBinary(profile)
}

func parseMobileEntryURL(raw string) (*url.URL, uint16, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, 0, err
	}
	port := uint64(443)
	if u.Port() != "" {
		port, err = strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, 0, fmt.Errorf("invalid mobile entry port in %q", raw)
		}
	}
	return u, uint16(port), nil
}

// trojanURIProfile formats a standard Trojan-over-WSS share URI for generic
// Trojan/Xray clients. Unlike singBoxProfile, it omits mesh DNS and routing
// rules, so clients resolve external DNS through their own DoH/TCP DNS settings.
func trojanURIProfile(client roster.MobileClient, entry roster.MobileEntry, bootstrap netip.Addr) ([]byte, error) {
	u, port, err := parseMobileEntryURL(entry.URL)
	if err != nil {
		return nil, err
	}
	server := u.Hostname()
	if bootstrap.IsValid() {
		server = bootstrap.String()
	}
	query := url.Values{}
	query.Set("security", "tls")
	query.Set("type", "ws")
	query.Set("sni", u.Hostname())
	query.Set("host", u.Host)
	query.Set("path", u.EscapedPath())
	query.Set("alpn", "http/1.1")
	out := url.URL{
		Scheme:   "trojan",
		User:     url.User(base64.RawURLEncoding.EncodeToString(client.Secret[:])),
		Host:     net.JoinHostPort(server, strconv.Itoa(int(port))),
		RawQuery: query.Encode(),
		Fragment: client.Name,
	}
	return []byte(out.String()), nil
}

func singBoxProfile(service roster.Service, client roster.MobileClient, entry roster.MobileEntry, bootstrap netip.Addr) ([]byte, error) {
	u, port, err := parseMobileEntryURL(entry.URL)
	if err != nil {
		return nil, err
	}
	dns, err := service.Address(entry.Node.NodeID, false, false)
	if err != nil {
		return nil, err
	}
	outbound := map[string]any{
		"type": "trojan", "tag": "tam",
		"server": u.Hostname(), "server_port": uint64(port),
		"password":  base64.RawURLEncoding.EncodeToString(client.Secret[:]),
		"tls":       map[string]any{"enabled": true, "server_name": u.Hostname(), "alpn": []string{"http/1.1"}},
		"transport": map[string]any{"type": "ws", "path": u.EscapedPath(), "headers": map[string]string{"Host": u.Host}},
	}
	dnsServers := []map[string]any{{"type": "tcp", "tag": "tam-dns", "server": dns.String(), "detour": "tam"}}
	if bootstrap.IsValid() {
		outbound["server"] = bootstrap.String()
	} else {
		// Resolving the entry hostname through its own tunnel would deadlock.
		dnsServers = append(dnsServers, map[string]any{"type": "local", "tag": "bootstrap"})
		outbound["domain_resolver"] = "bootstrap"
	}

	v4 := "198.18.0.1/30"
	if service.IPv4.Contains(netip.MustParseAddr("198.18.0.1")) {
		v4 = "198.19.0.1/30"
	}
	v6 := "fd00:7461:6d00::1/126"
	if service.IPv6.Contains(netip.MustParseAddr("fd00:7461:6d00::1")) {
		v6 = "fd00:7461:6d01::1/126"
	}
	nonPublicIPv6 := make([]string, 0, len(ipcheck.NonPublicIPv6Prefixes()))
	for _, prefix := range ipcheck.NonPublicIPv6Prefixes() {
		nonPublicIPv6 = append(nonPublicIPv6, prefix.String())
	}
	config := map[string]any{
		"log": map[string]any{"level": "warn"},
		"inbounds": []map[string]any{{
			"type": "tun", "address": []string{v4, v6}, "auto_route": true,
		}},
		"outbounds": []map[string]any{outbound},
		"dns":       map[string]any{"servers": dnsServers, "final": "tam-dns"},
		"route": map[string]any{
			"auto_detect_interface": true,
			"rules": []map[string]any{
				{"port": 53, "action": "hijack-dns"},
				{"network": "udp", "action": "reject"},
				{"ip_cidr": []string{service.IPv6.String()}, "action": "route", "outbound": "tam"},
				{"ip_cidr": nonPublicIPv6, "action": "reject"},
			},
			"final": "tam",
		},
	}
	return json.Marshal(config, jsontext.WithIndent("  "), json.Deterministic(true))
}
