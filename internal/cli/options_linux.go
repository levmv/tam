package cli

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"tam/internal/roster"
	"tam/internal/session/envelope"
)

func commandFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func explicitFlags(flags *flag.FlagSet) map[string]bool {
	set := make(map[string]bool, flags.NFlag())
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

type nodeOptions struct {
	name, relays                       string
	allRelays, noRelays                bool
	addresses                          []string
	noAddr                             bool
	tcpAddresses                       []string
	noTCP                              bool
	wssSocket, wssURL, wssURLFile      string
	noWSS                              bool
	exit, exitIPv6, relay, lan, tcp    bool
	noRelay, noExit, noExitIPv6, noLan bool
	exitMaxMbps                        uint64
}

func (o *nodeOptions) register(flags *flag.FlagSet, allowRename, allowDisableRoles bool) {
	if allowRename {
		flags.StringVar(&o.name, "name", "", "node name")
	}
	flags.StringVar(&o.relays, "relays", "", "comma-separated background relay nodes")
	flags.BoolVar(&o.allRelays, "all-relays", false, "connect to all relays in the background")
	flags.BoolVar(&o.noRelays, "no-relays", false, "disable background relay connections")
	flags.BoolVar(&o.exit, "exit", false, "enable internet exit role")
	flags.BoolVar(&o.exitIPv6, "exit-ipv6", false, "enable full-tunnel L3 IPv6 VPN exit (requires --exit)")
	flags.Uint64Var(&o.exitMaxMbps, "exit-max-mbps", 0, "total internet exit rate in Mbps (0 removes the roster limit)")
	flags.BoolVar(&o.relay, "relay", false, "enable relay role")
	flags.BoolVar(&o.lan, "lan", false, "enable LAN proxy role")
	if allowDisableRoles {
		flags.BoolVar(&o.noRelay, "no-relay", false, "disable relay role")
		flags.BoolVar(&o.noExit, "no-exit", false, "disable internet exit role (also disables --exit-ipv6)")
		flags.BoolVar(&o.noExitIPv6, "no-exit-ipv6", false, "disable full-tunnel L3 IPv6 VPN exit")
		flags.BoolVar(&o.noLan, "no-lan", false, "disable LAN proxy role")
	}
	flags.Func("addr", "advertised UDP address (repeatable)", func(value string) error {
		o.addresses = append(o.addresses, value)
		return nil
	})
	flags.BoolVar(&o.noAddr, "no-addr", false, "remove advertised UDP addresses")
	flags.BoolVar(&o.tcp, "tcp", false, "enable TCP on the advertised UDP addresses and ports")
	flags.Func("tcp-addr", "advertised TCP address (repeatable)", func(value string) error {
		o.tcpAddresses = append(o.tcpAddresses, value)
		return nil
	})
	flags.BoolVar(&o.noTCP, "no-tcp", false, "disable TCP endpoints")
	flags.StringVar(&o.wssSocket, "wss-socket", "", "Unix socket for the WebSocket reverse proxy")
	flags.StringVar(&o.wssURL, "wss-url", "", "advertised WSS URL")
	flags.StringVar(&o.wssURLFile, "wss-url-file", "", "file containing the advertised WSS URL")
	flags.BoolVar(&o.noWSS, "no-wss", false, "remove the WSS endpoint")
}

func (o nodeOptions) apply(flags *flag.FlagSet, node *roster.SourceNode, source *roster.Source) error {
	set := explicitFlags(flags)

	relayModes := 0
	for _, name := range []string{"relays", "all-relays", "no-relays"} {
		if set[name] {
			relayModes++
		}
	}
	if relayModes > 1 {
		return errors.New("use at most one of --relays, --all-relays or --no-relays")
	}
	if set["all-relays"] && !o.allRelays || set["no-relays"] && !o.noRelays ||
		set["no-addr"] && !o.noAddr || set["no-tcp"] && !o.noTCP || set["no-wss"] && !o.noWSS ||
		set["no-relay"] && !o.noRelay || set["no-exit"] && !o.noExit ||
		set["no-exit-ipv6"] && !o.noExitIPv6 || set["no-lan"] && !o.noLan {
		return errors.New("boolean --all-* and --no-* flags cannot be set to false")
	}
	if set["relay"] && o.noRelay {
		return errors.New("use either --relay or --no-relay")
	}
	if set["exit"] && o.noExit {
		return errors.New("use either --exit or --no-exit")
	}
	if set["exit-ipv6"] && o.noExitIPv6 {
		return errors.New("use either --exit-ipv6 or --no-exit-ipv6")
	}
	if set["lan"] && o.noLan {
		return errors.New("use either --lan or --no-lan")
	}
	if set["addr"] && o.noAddr {
		return errors.New("use either --addr or --no-addr")
	}
	if (set["tcp"] && o.tcp && (set["tcp-addr"] || o.noTCP)) || (set["tcp-addr"] && (set["tcp"] || o.noTCP)) {
		return errors.New("use at most one of --tcp, --tcp-addr or --no-tcp")
	}
	if o.noWSS && (o.wssSocket != "" || o.wssURL != "" || o.wssURLFile != "") {
		return errors.New("cannot combine --no-wss with other WSS flags")
	}

	var err error
	flags.Visit(func(f *flag.Flag) {
		if err != nil {
			return
		}
		switch f.Name {
		case "name":
			node.Name = o.name
		case "relays":
			node.ConnectRelays, err = parseRelays(o.relays, source)
		case "all-relays":
			node.ConnectRelays = roster.RelaySelection{Mode: roster.RelayAll}
		case "no-relays":
			node.ConnectRelays = roster.RelaySelection{Mode: roster.RelayNone}
		case "addr":
			if len(o.addresses) == 1 && o.addresses[0] == "none" {
				err = errors.New("use --no-addr to remove UDP addresses")
				return
			}
			node.Endpoints, err = makeIPEndpoints(roster.UDP, o.addresses, node.Endpoints)
		case "no-addr":
			node.Endpoints, err = clearIPEndpoints(roster.UDP, node.Endpoints), nil
		case "tcp":
			if !o.tcp {
				node.Endpoints = clearIPEndpoints(roster.TCP, node.Endpoints)
			}
		case "no-tcp":
			node.Endpoints = clearIPEndpoints(roster.TCP, node.Endpoints)
		case "tcp-addr":
			if len(o.tcpAddresses) == 1 && o.tcpAddresses[0] == "none" {
				err = errors.New("use --no-tcp to disable TCP endpoints")
				return
			}
			node.Endpoints, err = makeIPEndpoints(roster.TCP, o.tcpAddresses, node.Endpoints)
		case "exit":
			node.Functions.Exit = o.exit
		case "no-exit":
			node.Functions.Exit = false
		case "exit-ipv6":
			node.Functions.ExitIPv6 = o.exitIPv6
		case "no-exit-ipv6":
			node.Functions.ExitIPv6 = false
		case "exit-max-mbps":
			if o.exitMaxMbps > roster.MaxExitMbps {
				err = fmt.Errorf("exit-max-mbps must be at most %d", roster.MaxExitMbps)
				return
			}
			node.ExitMaxMbps = uint32(o.exitMaxMbps)
		case "relay":
			node.Functions.Relay = o.relay
		case "no-relay":
			node.Functions.Relay = false
		case "lan":
			node.Functions.Lan = o.lan
		case "no-lan":
			node.Functions.Lan = false
		}
	})
	if err == nil && (set["exit"] && !o.exit || o.noExit) && !set["exit-ipv6"] {
		node.Functions.ExitIPv6 = false
	}
	if err == nil && node.Functions.ExitIPv6 && !node.Functions.Exit {
		err = errors.New("--exit-ipv6 requires --exit")
	}
	if err == nil && (o.noWSS || o.wssSocket != "" || o.wssURL != "" || o.wssURLFile != "") {
		node.Endpoints, err = o.editWSSEndpoint(node.Endpoints)
	}
	return err
}

// applySharedTCP runs after UDP addresses have been set or inferred.
func (o nodeOptions) applySharedTCP(node *roster.SourceNode) error {
	if !o.tcp {
		return nil
	}
	endpoints := slices.DeleteFunc(slices.Clone(node.Endpoints), func(ep roster.Endpoint) bool {
		return ep.Profile == roster.TCP
	})
	count := len(endpoints)
	for _, udp := range node.Endpoints {
		if udp.Profile != roster.UDP || len(udp.Addresses) == 0 {
			continue
		}
		name := "tcp4"
		ipv4 := udp.Listen.Addr().Is4()
		if !ipv4 {
			name = "tcp6"
		}
		tcp := roster.Endpoint{Name: name, Profile: roster.TCP, Listen: udp.Listen, Addresses: slices.Clone(udp.Addresses)}
		if i := slices.IndexFunc(node.Endpoints, func(ep roster.Endpoint) bool {
			return ep.Profile == roster.TCP && ep.Listen.Addr().Is4() == ipv4
		}); i >= 0 {
			tcp.Name, tcp.Envelope = node.Endpoints[i].Name, node.Endpoints[i].Envelope
		} else if err := newEnvelopeSecret(&tcp.Envelope.Current); err != nil {
			return err
		}
		endpoints = append(endpoints, tcp)
	}
	if len(endpoints) == count {
		return errors.New("--tcp needs an advertised UDP address. Use --addr IP[:PORT] or set a separate TCP address with --tcp-addr")
	}
	slices.SortFunc(endpoints, func(a, b roster.Endpoint) int { return strings.Compare(a.Name, b.Name) })
	node.Endpoints = endpoints
	return nil
}

func (o nodeOptions) editWSSEndpoint(previous []roster.Endpoint) ([]roster.Endpoint, error) {
	if o.wssURL != "" && o.wssURLFile != "" {
		return nil, errors.New("use either --wss-url or --wss-url-file")
	}
	endpoints := slices.Clone(previous)
	index := slices.IndexFunc(endpoints, func(ep roster.Endpoint) bool { return ep.Profile == roster.WSS })
	if o.noWSS {
		if index >= 0 {
			endpoints = slices.Delete(endpoints, index, index+1)
		}
		return endpoints, nil
	}
	if o.wssSocket == "none" {
		return nil, errors.New("use --no-wss to remove the WSS endpoint")
	}
	ep := roster.Endpoint{Name: "wss", Profile: roster.WSS}
	if index >= 0 {
		ep = endpoints[index]
	}
	switch {
	case o.wssURL != "":
		ep.WSSURL = o.wssURL
	case o.wssURLFile != "":
		raw, err := readInput(nil, o.wssURLFile, roster.MaxWSSURL+2, false)
		if err != nil {
			return nil, err
		}
		ep.WSSURL = strings.TrimSpace(string(raw))
		clear(raw)
	}
	if o.wssSocket != "" {
		ep.WSSSocket = o.wssSocket
	}
	if !roster.ValidWSSSocket(ep.WSSSocket) || !roster.ValidWSSURL(ep.WSSURL) {
		return nil, errors.New("WSS requires a valid URL and an absolute Unix socket path")
	}
	if index >= 0 {
		endpoints[index] = ep
	} else {
		endpoints = append(endpoints, ep)
		slices.SortFunc(endpoints, func(a, b roster.Endpoint) int { return strings.Compare(a.Name, b.Name) })
	}
	return endpoints, nil
}

func defaultNode(id roster.Identity, name string) roster.SourceNode {
	return roster.SourceNode{Identity: id, Name: name,
		ConnectRelays: roster.RelaySelection{Mode: roster.RelayAll}}
}

func findNode(source *roster.Source, target string) int {
	if id, err := strconv.ParseUint(strings.TrimPrefix(target, "node-"), 10, 8); err == nil {
		return nodeIndexByID(source, uint8(id))
	}
	return slices.IndexFunc(source.Nodes, func(n roster.SourceNode) bool { return n.Name == target })
}

func nodeIndexByID(source *roster.Source, id uint8) int {
	i, ok := slices.BinarySearchFunc(source.Nodes, id, func(n roster.SourceNode, id uint8) int {
		return int(n.Identity.NodeID) - int(id)
	})
	if !ok {
		return -1
	}
	return i
}

func groupIndex(source *roster.Source, name string) int {
	return slices.IndexFunc(source.Groups, func(g roster.Group) bool { return g.Name == name })
}

func parseRelays(value string, source *roster.Source) (roster.RelaySelection, error) {
	if value == "" {
		return roster.RelaySelection{}, errors.New("--relays needs a comma-separated list of relay nodes (use --all-relays or --no-relays)")
	}
	var refs []roster.NodeRef
	for name := range strings.SplitSeq(value, ",") {
		name = strings.TrimSpace(name)
		idx := findNode(source, name)
		if idx < 0 {
			if name == "all" || name == "none" {
				return roster.RelaySelection{}, fmt.Errorf("unknown relay %q (use --all-relays or --no-relays)", name)
			}
			return roster.RelaySelection{}, fmt.Errorf("unknown relay %q", name)
		}
		refs = append(refs, source.Nodes[idx].Identity.Ref())
	}
	return roster.RelaySelection{Mode: roster.RelayList, Nodes: sortedRefs(refs)}, nil
}

func clearIPEndpoints(profile roster.Profile, previous []roster.Endpoint) []roster.Endpoint {
	return slices.DeleteFunc(slices.Clone(previous), func(ep roster.Endpoint) bool { return ep.Profile == profile })
}

func sortedRefs(refs []roster.NodeRef) []roster.NodeRef {
	slices.SortFunc(refs, func(a, b roster.NodeRef) int { return int(a.NodeID) - int(b.NodeID) })
	return slices.Compact(refs)
}

// makeEndpoints updates UDP endpoints from the advertised addresses. UDP always
// keeps both udp4 and udp6 listeners (with distinct envelope secrets) so a
// UDP-enabled node can dial both IPv4 and IPv6 peers regardless of which
// families it advertises. Passing an empty slice leaves both unadvertised; use
// clearIPEndpoints (--no-addr) to remove UDP completely. When an address omits
// its port, retain the previous port for that family. Changing addresses does
// not rotate an existing listener's envelope.
func makeEndpoints(addresses []string, previous []roster.Endpoint) ([]roster.Endpoint, error) {
	return makeIPEndpoints(roster.UDP, addresses, previous)
}

func makeIPEndpoints(profile roster.Profile, addresses []string, previous []roster.Endpoint) ([]roster.Endpoint, error) {
	var entries [2]roster.Endpoint
	var ports [2]uint16
	var existing [2]bool
	for _, before := range previous {
		if before.Profile != profile {
			continue
		}
		family := 0
		if before.Listen.Addr().Is6() {
			family = 1
		}
		ports[family] = before.Listen.Port()
		existing[family] = true
		entries[family].Envelope = before.Envelope
	}
	out := slices.DeleteFunc(slices.Clone(previous), func(ep roster.Endpoint) bool { return ep.Profile == profile })
	if len(addresses) == 0 && profile != roster.UDP {
		return nil, errors.New("expected an IP address or IP:port")
	}
	if len(addresses) > 32 {
		return nil, errors.New("too many addresses for one transport profile")
	}
	parsed := make([]netip.AddrPort, 0, len(addresses))
	for _, text := range addresses {
		pair, err := netip.ParseAddrPort(text)
		if err != nil {
			ip, err := netip.ParseAddr(text)
			if err != nil {
				return nil, errors.New("expected an IP address or IP:port")
			}
			pair = netip.AddrPortFrom(ip, 0)
		} else if pair.Port() == 0 {
			return nil, errors.New("port must be nonzero")
		}
		ip := pair.Addr()
		if ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.Is4In6() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, errors.New("expected a concrete unicast IP address")
		}
		parsed = append(parsed, pair)
	}
	var explicit [2]uint16
	var advertised [2][]netip.Addr
	for _, pair := range parsed {
		family := 0
		if pair.Addr().Is6() {
			family = 1
		}
		if port := pair.Port(); port != 0 {
			if explicit[family] != 0 && explicit[family] != port {
				return nil, errors.New("addresses for one IP family must use one port")
			}
			explicit[family] = port
			ports[family] = port
		}
		advertised[family] = append(advertised[family], pair.Addr())
	}
	wildcards := [2]netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
	suffixes := [2]string{"4", "6"}
	for family := range 2 {
		if len(advertised[family]) == 0 && profile != roster.UDP {
			continue
		}
		if ports[family] == 0 {
			port, err := randomPort()
			if err != nil {
				return nil, err
			}
			ports[family] = port
		}
		ep := entries[family]
		ep.Name = string(profile) + suffixes[family]
		ep.Profile = profile
		ep.Listen = netip.AddrPortFrom(wildcards[family], ports[family])
		if len(advertised[family]) != 0 {
			ep.Addresses = make([]netip.AddrPort, 0, len(advertised[family]))
			for _, ip := range advertised[family] {
				ep.Addresses = append(ep.Addresses, netip.AddrPortFrom(ip, ports[family]))
			}
			slices.SortFunc(ep.Addresses, netip.AddrPort.Compare)
			ep.Addresses = slices.Compact(ep.Addresses)
		}
		if !existing[family] {
			if err := newEnvelopeSecret(&ep.Envelope.Current); err != nil {
				return nil, err
			}
		}
		out = append(out, ep)
	}
	slices.SortFunc(out, func(a, b roster.Endpoint) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

const envelopeOverlap = 10 * time.Minute

func newEnvelopeSecret(secret *envelope.Secret) error {
	if _, err := io.ReadFull(rand.Reader, secret[:]); err != nil {
		return err
	}
	if *secret == (envelope.Secret{}) {
		return errors.New("could not generate an endpoint secret")
	}
	return nil
}

func rotateEndpointEnvelope(endpoints []roster.Endpoint, name string, now time.Time) ([]roster.Endpoint, error) {
	i := slices.IndexFunc(endpoints, func(ep roster.Endpoint) bool { return ep.Name == name })
	if i < 0 {
		return nil, errors.New("unknown endpoint for envelope rotation")
	}
	if endpoints[i].Profile == roster.WSS {
		return nil, errors.New("WSS uses TLS and has no envelope secret")
	}
	before := endpoints[i].Envelope.Current
	var keys envelope.KeySet
	if err := newEnvelopeSecret(&keys.Current); err != nil {
		return nil, err
	}
	// Keep the previous secret while peers receive the new roster. A previously
	// unwrapped endpoint has no overlap, so peers may need an out-of-band update.
	if before != (envelope.Secret{}) {
		keys.Previous, keys.PreviousUntil = before, now.Add(envelopeOverlap).Unix()
	}
	next := slices.Clone(endpoints)
	next[i].Envelope = keys
	return next, nil
}

func randomPort() (uint16, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(40001))
	if err != nil {
		return 0, err
	}
	return uint16(n.Int64() + 20000), nil
}
