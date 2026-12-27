package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/routing"
	"tam/internal/wire"
)

// relaySummary preserves the distinction between automatic relay selection
// (--all-relays) and an explicit list that happens to contain a node named "all".
type relaySummary struct {
	Mode  string   `json:"mode"`
	Nodes []string `json:"nodes,omitempty"`
}

func summarizeRelays(source *roster.Source, relays roster.RelaySelection) relaySummary {
	switch relays.Mode {
	case roster.RelayAll:
		return relaySummary{Mode: "all"}
	case roster.RelayNone:
		return relaySummary{Mode: "none"}
	}
	names := make([]string, 0, len(relays.Nodes))
	for _, ref := range relays.Nodes {
		names = append(names, memberName(source, ref))
	}
	return relaySummary{Mode: "list", Nodes: names}
}

func (r relaySummary) String() string {
	switch r.Mode {
	case "all":
		return "all relays"
	case "none":
		return "none"
	case "list":
		if len(r.Nodes) == 0 {
			return "none"
		}
		return "only: " + strings.Join(r.Nodes, ", ")
	default:
		return "none"
	}
}

// endpointSummary omits private WSS upgrade paths (keeping only host[:port])
// so diagnostic JSON dumps and command output do not disclose secret paths.
type endpointSummary struct {
	Name         string           `json:"name"`
	Profile      roster.Profile   `json:"profile"`
	Listen       netip.AddrPort   `json:"listen,omitzero"`
	Addresses    []netip.AddrPort `json:"addresses,omitempty"`
	WSSSocket    string           `json:"wss_socket,omitempty"`
	WSSHost      string           `json:"wss_host,omitempty"`
	OverlapUntil int64            `json:"envelope_overlap_until,omitempty"`
}

type mobileEntryProfile struct {
	Name string `json:"name"`
	Exit string `json:"exit,omitempty"`
	Mesh bool   `json:"mesh"`
}

type mobileEntryDetail struct {
	Socket         string               `json:"socket"`
	Host           string               `json:"host"`
	Profiles       []string             `json:"profiles,omitempty"`
	ProfileDetails []mobileEntryProfile `json:"profile_details,omitempty"`
}

type liveLink struct {
	NodeID uint8  `json:"node_id"`
	Name   string `json:"name,omitempty"`
	Relay  bool   `json:"relay,omitzero"`
	CostMS uint16 `json:"cost_ms"`
}

// relayHealth compares a node's mutual relay links in the accepted LSA graph
// against its configured ConnectRelays set. Missing lists expected relays that
// have a live LSA elsewhere in the mesh; Pending lists expected relays that
// are reachable locally but have not yet supplied an LSA; Offline lists
// expected relays with no local route.
type relayHealth struct {
	Connected int      `json:"connected"`
	Expected  int      `json:"expected"`
	Missing   []string `json:"missing,omitempty"`
	Pending   []string `json:"pending,omitempty"`
	Offline   []string `json:"offline,omitempty"`
}

type networkNode struct {
	ID              uint8                   `json:"node_id"`
	Name            string                  `json:"name"`
	Self            bool                    `json:"self,omitempty"`
	IPv4            netip.Addr              `json:"ipv4,omitzero"`
	IPv6            netip.Addr              `json:"ipv6,omitzero"`
	Functions       roster.Functions        `json:"functions,omitzero"`
	ExitMaxMbps     uint32                  `json:"exit_max_mbps,omitzero"`
	Groups          []string                `json:"groups,omitempty"`
	Relays          relaySummary            `json:"relays"`
	Transports      []string                `json:"transports,omitempty"`
	Endpoints       []endpointSummary       `json:"endpoints,omitempty"`
	MobileEntry     *mobileEntryDetail      `json:"mobile_entry,omitempty"`
	Observed        bool                    `json:"observed"`
	NextHop         uint8                   `json:"next_hop,omitzero"`
	Transport       string                  `json:"transport,omitempty"`
	EstimatedVia    []string                `json:"estimated_via,omitempty"` // LSA-estimated relay hops beyond the confirmed NextHop.
	UsableLinks     int                     `json:"usable_links"`
	E2EReady        bool                    `json:"e2e_ready"`
	LastSeenMS      *int64                  `json:"last_seen_ms,omitempty"`
	RelayHealth     *relayHealth            `json:"relay_health,omitempty"`
	HasLSA          bool                    `json:"has_lsa,omitzero"`
	LSARevision     *ctl.Revision           `json:"lsa_revision,omitempty"`
	DifferentRoster bool                    `json:"different_roster,omitzero"`
	LiveLinks       []liveLink              `json:"live_links,omitempty"`
	Candidates      []node.CandidateStatus  `json:"candidates,omitempty"`
	Issues          []string                `json:"reported_issues,omitempty"`
	Traffic         []wire.InterfaceTraffic `json:"interface_traffic,omitempty"`
	HealthTimedOut  bool                    `json:"health_timed_out,omitempty"`
}

func (n networkNode) hasRoute() bool {
	return n.NextHop != 0 || n.UsableLinks != 0
}

func (n networkNode) relayDegraded() bool {
	return n.RelayHealth != nil && len(n.RelayHealth.Missing) != 0
}

func (n networkNode) degraded() bool {
	return n.HealthTimedOut || n.relayDegraded() || n.DifferentRoster
}

func peerTransportName(id uint8) string {
	if id == 0 {
		return ""
	}
	return transport(id)
}

type groupSummaryRow struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

type dnsSummaryRow struct {
	Name string `json:"name"`
	Node string `json:"node"`
}

type mobileEntrySummaryRow struct {
	Node     string `json:"node"`
	Profiles int    `json:"profiles"`
}

type mobileProfileSummaryRow struct {
	Name  string `json:"name"`
	Entry string `json:"entry"`
	Exit  string `json:"exit,omitempty"`
	Mesh  bool   `json:"mesh"`
}

type networkDashboard struct {
	Version         int                       `json:"schema_version"`
	Revision        ctl.Revision              `json:"revision"`
	LiveUnavailable bool                      `json:"live_unavailable,omitzero"`
	IPv4Subnet      netip.Prefix              `json:"ipv4_subnet,omitzero"`
	IPv6Subnet      netip.Prefix              `json:"ipv6_subnet,omitzero"`
	Status          *ctl.Status               `json:"status"`
	Nodes           []networkNode             `json:"nodes"`
	Groups          []groupSummaryRow         `json:"groups"`
	DNSAliases      []dnsSummaryRow           `json:"dns_aliases,omitempty"`
	MobileEntries   []mobileEntrySummaryRow   `json:"mobile_entries,omitempty"`
	MobileProfiles  []mobileProfileSummaryRow `json:"mobile_profiles,omitempty"`
	RuleCount       int                       `json:"rule_count"`
}

type adminSnapshot struct {
	live         ctl.Response
	revision     ctl.Revision
	liveMatched  bool
	service      roster.Service
	source       *roster.Source
	nodes        []networkNode
	healthPermit *wire.HealthPermit
}

func (c *cli) loadAdminSnapshot(ctx context.Context, withHealth, detailed bool) (adminSnapshot, *ctl.Problem) {
	live, problem := c.readLocalStatus(ctx)
	if problem != nil {
		return adminSnapshot{}, problem
	}
	var service roster.Service
	var source *roster.Source
	var permit *wire.HealthPermit
	var permitErr error
	reply, err := c.readAdminSource(ctx, func(key *admin.Key, svc roster.Service, accepted *roster.Source) error {
		service, source = svc, accepted
		if withHealth && live.Status.DataReady && len(live.Status.Peers) > 1 {
			permit, permitErr = statusHealthPermit(key, live.Status.NodeID, source)
		}
		return nil
	})
	if err != nil {
		return adminSnapshot{}, cliProblem(err)
	}
	if reply.Error != nil {
		return adminSnapshot{}, reply.Error
	}
	if source == nil {
		return adminSnapshot{}, cliProblem(errors.New("daemon did not return a roster source"))
	}
	revision := live.Status.Accepted
	if reply.Revision != nil {
		revision = *reply.Revision
		if *reply.Revision != live.Status.Accepted {
			if refreshed, prob := c.readLocalStatus(ctx); prob == nil {
				live = refreshed
			}
		}
	}
	liveMatched := reply.Revision == nil || *reply.Revision == live.Status.Accepted
	if !liveMatched {
		// Never combine peers from a different roster revision by numeric NodeID:
		// a replaced node keeps the old NodeID with different keys.
		permit = nil
	} else if permitErr != nil {
		p := cliProblem(permitErr)
		live.Status.Issues = append(live.Status.Issues, ctl.Issue{Component: "peer_reports", Code: p.Code, Message: p.Message})
	}
	return adminSnapshot{
		live:         live,
		revision:     revision,
		liveMatched:  liveMatched,
		service:      service,
		source:       source,
		nodes:        buildNetworkNodes(live.Status, service, source, liveMatched, detailed),
		healthPermit: permit,
	}, nil
}

func buildNetworkNodes(status *ctl.Status, service roster.Service, source *roster.Source, liveMatched, detailed bool) []networkNode {
	var peers [256]*ctl.Peer
	if liveMatched && status != nil {
		for i := range status.Peers {
			peer := &status.Peers[i]
			peers[peer.ID] = peer
		}
	}
	groups := make(map[roster.NodeRef][]string)
	for _, group := range source.Groups {
		for _, member := range group.Members {
			groups[member] = append(groups[member], group.Name)
		}
	}
	nodes := make([]networkNode, 0, len(source.Nodes))
	for _, entry := range source.Nodes {
		id := entry.Identity.NodeID
		ref := entry.Identity.Ref()
		v4, _ := service.Address(id, false, false)
		v6, _ := service.Address(id, true, false)
		row := networkNode{
			ID:          id,
			Name:        entry.Name,
			Self:        liveMatched && status != nil && id == status.NodeID,
			IPv4:        v4,
			IPv6:        v6,
			Functions:   entry.Functions,
			ExitMaxMbps: entry.ExitMaxMbps,
			Groups:      groups[ref],
			Relays:      summarizeRelays(source, entry.ConnectRelays),
			Transports:  advertisedTransports(entry.Endpoints),
			Endpoints:   summarizeEndpoints(entry.Endpoints, detailed),
		}
		if peer := peers[id]; peer != nil {
			row.Observed = true
			row.NextHop = peer.NextHop
			row.UsableLinks = peer.UsableLinks
			row.E2EReady = peer.E2EReady
			row.LastSeenMS = peer.LastSeenMS
		}
		if detailed {
			if idx, ok := mobileEntryIndex(source, id); ok {
				me := source.MobileEntries[idx]
				detail := &mobileEntryDetail{Socket: me.Socket, Host: wssHost(me.URL)}
				for _, client := range source.MobileClients {
					if client.Entry == ref {
						profile := mobileEntryProfile{Name: client.Name, Mesh: client.Mesh}
						if client.Exit != (roster.NodeRef{}) {
							profile.Exit = mobileNodeName(source, client.Exit)
						}
						detail.Profiles = append(detail.Profiles, client.Name)
						detail.ProfileDetails = append(detail.ProfileDetails, profile)
					}
				}
				row.MobileEntry = detail
			}
		}
		nodes = append(nodes, row)
	}
	return nodes
}

func advertisedTransports(endpoints []roster.Endpoint) []string {
	var hasUDP, hasTCP, hasWSS bool
	for _, ep := range endpoints {
		switch ep.Profile {
		case roster.UDP:
			if len(ep.Addresses) != 0 {
				hasUDP = true
			}
		case roster.TCP:
			if len(ep.Addresses) != 0 {
				hasTCP = true
			}
		case roster.WSS:
			hasWSS = true
		}
	}
	var out []string
	if hasUDP {
		out = append(out, "udp")
	}
	if hasTCP {
		out = append(out, "tcp")
	}
	if hasWSS {
		out = append(out, "wss")
	}
	return out
}

func summarizeEndpoints(endpoints []roster.Endpoint, detailed bool) []endpointSummary {
	out := make([]endpointSummary, 0, len(endpoints))
	for _, ep := range endpoints {
		item := endpointSummary{
			Name:         ep.Name,
			Profile:      ep.Profile,
			Addresses:    slices.Clone(ep.Addresses),
			OverlapUntil: ep.Envelope.PreviousUntil,
		}
		if ep.Profile == roster.WSS {
			item.WSSHost = wssHost(ep.WSSURL)
			if detailed {
				item.WSSSocket = ep.WSSSocket
			}
		} else if detailed {
			item.Listen = ep.Listen
		}
		out = append(out, item)
	}
	return out
}

func wssHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func (c *cli) networkCommand(ctx context.Context, args []string) int {
	if len(args) != 0 {
		return c.usage("network takes no arguments (use tam node show NODE for a single node)")
	}
	snap, problem := c.loadAdminSnapshot(ctx, true, false)
	if problem != nil {
		return c.report(problem)
	}
	if snap.liveMatched {
		c.collectNetworkHealth(ctx, snap.nodes, snap.live.Status.Accepted, snap.healthPermit)
		snap.refreshPaths(ctx, 0, c.readLocalStatus)
		c.collectNetworkTopology(ctx, &snap, 0)
	}
	c.addBootGuardIssue(ctx, snap.live.Status)

	groups := make([]groupSummaryRow, 0, len(snap.source.Groups))
	for _, g := range snap.source.Groups {
		members := make([]string, 0, len(g.Members))
		for _, ref := range g.Members {
			members = append(members, memberName(snap.source, ref))
		}
		groups = append(groups, groupSummaryRow{Name: g.Name, Members: members})
	}
	aliases := make([]dnsSummaryRow, 0, len(snap.source.DNSAliases))
	for _, a := range snap.source.DNSAliases {
		aliases = append(aliases, dnsSummaryRow{Name: a.Name, Node: memberName(snap.source, a.Node)})
	}
	profileCounts := make(map[roster.NodeRef]int, len(snap.source.MobileEntries))
	profiles := make([]mobileProfileSummaryRow, 0, len(snap.source.MobileClients))
	for _, cl := range snap.source.MobileClients {
		profileCounts[cl.Entry]++
		row := mobileProfileSummaryRow{Name: cl.Name, Entry: mobileNodeName(snap.source, cl.Entry), Mesh: cl.Mesh}
		if cl.Exit != (roster.NodeRef{}) {
			row.Exit = mobileNodeName(snap.source, cl.Exit)
		}
		profiles = append(profiles, row)
	}
	entries := make([]mobileEntrySummaryRow, 0, len(snap.source.MobileEntries))
	for _, e := range snap.source.MobileEntries {
		entries = append(entries, mobileEntrySummaryRow{
			Node:     mobileNodeName(snap.source, e.Node),
			Profiles: profileCounts[e.Node],
		})
	}

	dash := networkDashboard{
		Version:         ctl.Version,
		Revision:        snap.revision,
		LiveUnavailable: !snap.liveMatched,
		IPv4Subnet:      snap.service.IPv4,
		IPv6Subnet:      snap.service.IPv6,
		Status:          snap.live.Status,
		Nodes:           snap.nodes,
		Groups:          groups,
		DNSAliases:      aliases,
		MobileEntries:   entries,
		MobileProfiles:  profiles,
		RuleCount:       len(snap.source.Rules),
	}
	if c.json {
		return c.emit(dash, ctl.ExitOK)
	}
	return c.print("%s", renderNetworkDashboard(dash, terminalColor(c.out)))
}

func renderNetworkDashboard(dash networkDashboard, color bool) string {
	heading := func(text string) string { return styleHeading(text, color) }
	var names, notes, rxText, txText [256]string
	var localName string
	var relays, exits int
	var showTraffic, multiTraffic, showNotes bool
	rxWidth, txWidth := len("RX (GB)"), len("TX (GB)")
	for _, n := range dash.Nodes {
		names[n.ID] = n.Name
		if n.Self {
			localName = n.Name
		}
		if n.Functions.Relay {
			relays++
		}
		if n.Functions.Exit {
			exits++
		}
		if !dash.LiveUnavailable {
			notes[n.ID] = networkNodeNote(n)
			showNotes = showNotes || notes[n.ID] != ""
		}
		if len(n.Traffic) > 1 {
			multiTraffic = true
		} else if len(n.Traffic) == 1 {
			rxText[n.ID] = trafficGB(n.Traffic[0].RXBytes)
			txText[n.ID] = trafficGB(n.Traffic[0].TXBytes)
			rxWidth = max(rxWidth, len(rxText[n.ID]))
			txWidth = max(txWidth, len(txText[n.ID]))
		}
		showTraffic = showTraffic || len(n.Traffic) != 0
	}
	name := func(id uint8) string { return cmp.Or(names[id], fmt.Sprintf("node-%d", id)) }

	var out strings.Builder
	fmt.Fprintf(&out, "%s  ·  Roster %s  ·  %d %s (%d %s, %d %s)\n",
		heading("Network"), shortRevision(dash.Revision),
		len(dash.Nodes), plural(len(dash.Nodes), "node", "nodes"),
		relays, plural(relays, "relay", "relays"),
		exits, plural(exits, "exit", "exits"))
	details := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	if dash.IPv4Subnet.IsValid() && dash.IPv6Subnet.IsValid() {
		fmt.Fprintf(details, "  Subnets\t%s  ·  %s\n", dash.IPv4Subnet, dash.IPv6Subnet)
	}
	if dash.LiveUnavailable {
		fmt.Fprintln(details, "  Live\tunavailable (roster changed while reading; run again for live paths and health)")
	} else {
		meshLine := meshState(dash.Status)
		if localName != "" {
			meshLine += " (local: " + localName + ")"
		}
		fmt.Fprintln(details, "  Mesh\t"+meshLine)
	}
	_ = details.Flush()

	if len(dash.Nodes) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("Nodes"))
		table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		fmt.Fprint(table, "    NODE\tIPv4\tPATH\tROLES\tTRANSPORTS\tGROUPS")
		if showTraffic {
			if multiTraffic {
				fmt.Fprint(table, "\tTRAFFIC")
			} else {
				fmt.Fprintf(table, "\t%*s\t%*s", rxWidth, "RX (GB)", txWidth, "TX (GB)")
			}
		}
		if showNotes {
			fmt.Fprint(table, "\tSTATUS")
		}
		fmt.Fprintln(table)
		for _, n := range dash.Nodes {
			ipv4 := "—"
			if n.IPv4.IsValid() {
				ipv4 = n.IPv4.String()
			}
			mark, path := networkNodeMark(n), networkNodePath(n, name)
			if dash.LiveUnavailable {
				mark, path = " ", "—"
			}
			fmt.Fprintf(table, "  %s %s\t%s\t%s\t%s\t%s\t%s",
				mark, n.Name, ipv4, path,
				cmp.Or(formatNodeRoles(n.Functions, n.ExitMaxMbps), "—"),
				cmp.Or(strings.Join(n.Transports, ", "), "—"),
				cmp.Or(groupNames(n.Groups), "—"))
			if showTraffic {
				if multiTraffic {
					fmt.Fprintf(table, "\t%s", formatNodeTrafficSummary(n.Traffic))
				} else if rxText[n.ID] != "" {
					fmt.Fprintf(table, "\t%*s\t%*s", rxWidth, rxText[n.ID], txWidth, txText[n.ID])
				} else {
					fmt.Fprint(table, "\t\t")
				}
			}
			if showNotes {
				fmt.Fprintf(table, "\t%s", notes[n.ID])
			}
			fmt.Fprintln(table)
		}
		_ = table.Flush()
	}

	fmt.Fprintf(&out, "\n%s\n", heading("Summary"))
	summary := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	var emptyGroups []string
	for _, g := range dash.Groups {
		if len(g.Members) == 0 {
			emptyGroups = append(emptyGroups, "@"+g.Name)
		}
	}
	if len(emptyGroups) != 0 {
		fmt.Fprintf(summary, "  Empty groups\t%s\n", strings.Join(emptyGroups, ", "))
	}
	if len(dash.MobileEntries) != 0 || len(dash.MobileProfiles) != 0 {
		var entryDesc []string
		for _, e := range dash.MobileEntries {
			entryDesc = append(entryDesc, e.Node)
		}
		fmt.Fprintf(summary, "  Mobile\t%d %s (%s), %d %s\n",
			len(dash.MobileEntries), plural(len(dash.MobileEntries), "entry", "entries"), strings.Join(entryDesc, ", "),
			len(dash.MobileProfiles), plural(len(dash.MobileProfiles), "profile", "profiles"))
	}
	if len(dash.DNSAliases) != 0 {
		var preview []string
		for i, a := range dash.DNSAliases {
			if i == 3 {
				preview = append(preview, fmt.Sprintf("+%d more", len(dash.DNSAliases)-3))
				break
			}
			preview = append(preview, a.Name+" -> "+a.Node)
		}
		fmt.Fprintf(summary, "  DNS aliases\t%d (%s)\n", len(dash.DNSAliases), strings.Join(preview, ", "))
	}
	fmt.Fprintf(summary, "  Access rules\t%d %s\n", dash.RuleCount, plural(dash.RuleCount, "rule", "rules"))
	_ = summary.Flush()

	if dash.Status != nil {
		writeAttentionSection(&out, dash.Status, name, color)
	}
	return out.String()
}

func (c *cli) nodeShow(ctx context.Context, target string) int {
	snap, problem := c.loadAdminSnapshot(ctx, true, true)
	if problem != nil {
		return c.report(problem)
	}
	idx := findNetworkNode(snap.nodes, target)
	if idx < 0 {
		return c.failure(node.ErrUnknownPeer)
	}
	if snap.liveMatched {
		c.collectSinglePeerHealth(ctx, &snap.nodes[idx], snap.live.Status.Accepted, snap.healthPermit)
		snap.refreshPaths(ctx, snap.nodes[idx].ID, c.readLocalStatus)
		c.collectNetworkTopology(ctx, &snap, snap.nodes[idx].ID)
	}
	if c.json {
		return c.emit(struct {
			Version         int          `json:"schema_version"`
			Revision        ctl.Revision `json:"revision"`
			LiveUnavailable bool         `json:"live_unavailable,omitzero"`
			Node            networkNode  `json:"node"`
		}{ctl.Version, snap.revision, !snap.liveMatched, snap.nodes[idx]}, ctl.ExitOK)
	}
	var names [256]string
	for _, n := range snap.nodes {
		names[n.ID] = n.Name
	}
	name := func(id uint8) string { return cmp.Or(names[id], fmt.Sprintf("node-%d", id)) }
	return c.print("%s", renderNodeCard(snap.nodes[idx], name, !snap.liveMatched, time.Now(), terminalColor(c.out)))
}

func findNetworkNode(nodes []networkNode, target string) int {
	number, _ := strconv.ParseUint(strings.TrimPrefix(target, "node-"), 10, 8)
	return slices.IndexFunc(nodes, func(n networkNode) bool {
		return n.Name == target || (number != 0 && uint64(n.ID) == number)
	})
}

func renderNodeCard(n networkNode, name func(uint8) string, liveUnavailable bool, now time.Time, color bool) string {
	heading := func(text string) string { return styleHeading(text, color) }
	var out strings.Builder
	state := networkNodePath(n, name)
	if liveUnavailable {
		state = "Live status unavailable"
	}
	fmt.Fprintf(&out, "%s  ·  Node %d  ·  %s\n", heading(n.Name), n.ID, state)
	details := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	if n.IPv4.IsValid() && n.IPv6.IsValid() {
		fmt.Fprintf(details, "  Addresses\t%s  ·  %s\n", n.IPv4, n.IPv6)
	}
	fmt.Fprintf(details, "  Roles\t%s\n", cmp.Or(formatNodeRoles(n.Functions, n.ExitMaxMbps), "—"))
	if n.Functions.Exit {
		vpn := "IPv4"
		if n.Functions.ExitIPv6 {
			vpn = "IPv4 + IPv6"
		}
		fmt.Fprintf(details, "  VPN\t%s\n", vpn)
	}
	fmt.Fprintf(details, "  Groups\t%s\n", cmp.Or(groupNames(n.Groups), "—"))
	relaysLine := n.Relays.String()
	if !liveUnavailable && n.RelayHealth != nil {
		relaysLine += fmt.Sprintf(" (%d/%d connected)", n.RelayHealth.Connected, n.RelayHealth.Expected)
	}
	fmt.Fprintf(details, "  Relays\t%s\n", relaysLine)
	if !liveUnavailable && n.DifferentRoster && n.LSARevision != nil {
		fmt.Fprintf(details, "  Roster\t%s · different\n", shortRevision(*n.LSARevision))
	}
	if liveUnavailable {
		fmt.Fprintln(details, "  Live\tunavailable (roster changed while reading; run again for live path and health)")
	} else if note := networkNodeNote(n); note != "" {
		fmt.Fprintf(details, "  Status\t%s\n", note)
	}
	_ = details.Flush()

	if len(n.Endpoints) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("Endpoints"))
		table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, "  NAME\tPROFILE\tLISTEN/SOCKET\tADVERTISED")
		for _, ep := range n.Endpoints {
			listen := "—"
			advertised := "—"
			if ep.Profile == roster.WSS {
				listen = cmp.Or(ep.WSSSocket, "—")
				if ep.WSSHost != "" {
					advertised = "wss://" + ep.WSSHost + " (path hidden)"
				}
			} else {
				if ep.Listen.IsValid() {
					listen = ep.Listen.String()
				}
				if len(ep.Addresses) != 0 {
					addrs := make([]string, 0, len(ep.Addresses))
					for _, a := range ep.Addresses {
						addrs = append(addrs, a.String())
					}
					advertised = strings.Join(addrs, ", ")
				}
				if ep.OverlapUntil > now.Unix() {
					advertised += " (envelope overlap)"
				}
			}
			fmt.Fprintf(table, "  %s\t%s\t%s\t%s\n", ep.Name, strings.ToUpper(string(ep.Profile)), listen, advertised)
		}
		_ = table.Flush()
	}

	if me := n.MobileEntry; me != nil {
		fmt.Fprintf(&out, "\n%s\n", heading("Mobile entry"))
		mt := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		fmt.Fprintf(mt, "  Socket\t%s\n", me.Socket)
		if me.Host != "" {
			fmt.Fprintf(mt, "  Host\t%s (path hidden)\n", me.Host)
		}
		if len(me.ProfileDetails) != 0 {
			profiles := make([]string, 0, len(me.ProfileDetails))
			for _, p := range me.ProfileDetails {
				profiles = append(profiles, fmt.Sprintf("%s (%s)", p.Name, formatMobileRights(p.Exit, p.Mesh)))
			}
			fmt.Fprintf(mt, "  Profiles\t%s\n", strings.Join(profiles, ", "))
		} else {
			fmt.Fprintf(mt, "  Profiles\t%s\n", cmp.Or(strings.Join(me.Profiles, ", "), "—"))
		}
		_ = mt.Flush()
	}

	if !liveUnavailable && (len(n.LiveLinks) != 0 || n.RelayHealth != nil && (len(n.RelayHealth.Missing) != 0 || len(n.RelayHealth.Pending) != 0 || len(n.RelayHealth.Offline) != 0)) {
		fmt.Fprintf(&out, "\n%s\n", heading("Live links"))
		links := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(links, "  PEER\tROLE\tLINK")
		for _, link := range n.LiveLinks {
			role := "—"
			if link.Relay {
				role = "relay"
			}
			fmt.Fprintf(links, "  %s\t%s\t%d ms\n", cmp.Or(link.Name, name(link.NodeID)), role, link.CostMS)
		}
		if n.RelayHealth != nil {
			for _, missing := range n.RelayHealth.Missing {
				fmt.Fprintf(links, "  %s\trelay\tmissing\n", missing)
			}
			for _, pending := range n.RelayHealth.Pending {
				fmt.Fprintf(links, "  %s\trelay\tawaiting LSA\n", pending)
			}
			for _, offline := range n.RelayHealth.Offline {
				fmt.Fprintf(links, "  %s\trelay\toffline\n", offline)
			}
		}
		_ = links.Flush()
	}

	if !liveUnavailable && len(n.Candidates) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("Local transport candidates"))
		for _, candidate := range n.Candidates {
			printCandidate(&out, candidate)
		}
	}

	if len(n.Traffic) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("Default-route traffic"))
		traffic := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		for _, counter := range n.Traffic {
			fmt.Fprintf(traffic, "  %s\t↓ %s\t↑ %s\n", counter.Name, trafficVolume(counter.RXBytes), trafficVolume(counter.TXBytes))
		}
		_ = traffic.Flush()
	}

	if len(n.Issues) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("Reported issues"))
		for _, issue := range n.Issues {
			fmt.Fprintf(&out, "  %s\n", issue)
		}
	}
	return out.String()
}

func (c *cli) nodeListAll(ctx context.Context) int {
	snap, problem := c.loadAdminSnapshot(ctx, false, false)
	if problem != nil {
		return c.report(problem)
	}
	type row struct {
		NodeID      uint8            `json:"node_id"`
		Name        string           `json:"name"`
		Local       bool             `json:"local,omitempty"`
		IPv4        netip.Addr       `json:"ipv4"`
		IPv6        netip.Addr       `json:"ipv6"`
		Functions   roster.Functions `json:"functions,omitzero"`
		ExitMaxMbps uint32           `json:"exit_max_mbps,omitzero"`
		Groups      []string         `json:"groups,omitempty"`
	}
	rows := make([]row, 0, len(snap.nodes))
	for _, n := range snap.nodes {
		rows = append(rows, row{
			NodeID:      n.ID,
			Name:        n.Name,
			Local:       n.Self,
			IPv4:        n.IPv4,
			IPv6:        n.IPv6,
			Functions:   n.Functions,
			ExitMaxMbps: n.ExitMaxMbps,
			Groups:      n.Groups,
		})
	}
	if c.json {
		return c.emit(struct {
			Version  int          `json:"schema_version"`
			Revision ctl.Revision `json:"revision"`
			Nodes    []row        `json:"nodes"`
		}{ctl.Version, snap.revision, rows}, ctl.ExitOK)
	}
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tID\tIPv4\tIPv6\tROLES\tGROUPS")
	for _, r := range rows {
		label := r.Name
		if r.Local {
			label += " (local)"
		}
		fmt.Fprintf(table, "%s\t%d\t%s\t%s\t%s\t%s\n",
			label, r.NodeID, r.IPv4, r.IPv6,
			cmp.Or(formatNodeRoles(r.Functions, r.ExitMaxMbps), "—"),
			cmp.Or(groupNames(r.Groups), "—"))
	}
	_ = table.Flush()
	return c.print("%s", out.String())
}

func formatNodeRoles(functions roster.Functions, exitMaxMbps uint32) string {
	var roles []string
	if functions.Relay {
		roles = append(roles, "relay")
	}
	if functions.Exit {
		if exitMaxMbps != 0 {
			roles = append(roles, fmt.Sprintf("exit (%d Mbps)", exitMaxMbps))
		} else {
			roles = append(roles, "exit")
		}
	}
	if functions.Lan {
		roles = append(roles, "lan")
	}
	return strings.Join(roles, ", ")
}

func formatNodeTrafficSummary(counters []wire.InterfaceTraffic) string {
	switch len(counters) {
	case 0:
		return ""
	case 1:
		return fmt.Sprintf("↓ %s ↑ %s", trafficVolume(counters[0].RXBytes), trafficVolume(counters[0].TXBytes))
	}
	parts := make([]string, 0, len(counters))
	for _, c := range counters {
		parts = append(parts, fmt.Sprintf("%s ↓ %s ↑ %s", c.Name, trafficVolume(c.RXBytes), trafficVolume(c.TXBytes)))
	}
	return strings.Join(parts, "; ")
}

func networkNodeMark(entry networkNode) string {
	switch {
	case len(entry.Issues) != 0:
		return "!"
	case entry.degraded():
		return "◐"
	case entry.Self:
		return " "
	case entry.hasRoute():
		return "●"
	default:
		return "○"
	}
}

func networkNodePath(entry networkNode, name func(uint8) string) string {
	switch {
	case entry.Self:
		return "This machine"
	case !entry.Observed:
		return "Unknown"
	case entry.NextHop != 0 && entry.NextHop != entry.ID:
		if len(entry.EstimatedVia) != 0 {
			return "via " + name(entry.NextHop) + " -> " + strings.Join(entry.EstimatedVia, " -> ") + " (est.)"
		}
		return "via " + name(entry.NextHop)
	case entry.hasRoute():
		if entry.Transport != "" && entry.Transport != "udp" {
			return "Direct (" + entry.Transport + ")"
		}
		return "Direct"
	default:
		return "No route"
	}
}

func plural(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

const networkPathSettleTimeout = 400 * time.Millisecond

// refreshPaths takes a fresh status after health polling, then waits
// briefly for direct handshakes and LSAs from peers still using a relay.
// The optional reads share a deadline and keep the last matching snapshot
// if the daemon stops responding.
func (snap *adminSnapshot) refreshPaths(ctx context.Context, target uint8, readStatus func(context.Context) (ctl.Response, *ctl.Problem)) {
	if !snap.liveMatched || snap.healthPermit == nil || !hasPolledPeer(snap.nodes, target) {
		return
	}
	refresh := func(ctx context.Context) bool {
		live, prob := readStatus(ctx)
		if prob != nil || live.Status == nil {
			return false
		}
		if live.Status.Accepted != snap.revision {
			// Never mix live peers from a different roster revision by NodeID.
			snap.liveMatched = false
			return false
		}
		snap.live = live
		applyLivePeers(snap.nodes, live.Status.Peers)
		return needsPathSettle(snap.nodes, target)
	}
	if !refresh(ctx) {
		return
	}
	settleCtx, cancel := context.WithTimeout(ctx, networkPathSettleTimeout)
	defer cancel()
	// Each read also collects local issues and kernel counters. Space them
	// out when a direct link takes longer to open or stays unavailable.
	for _, delay := range [...]time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond} {
		select {
		case <-settleCtx.Done():
			return
		case <-time.After(delay):
		}
		if settleCtx.Err() != nil || !refresh(settleCtx) {
			return
		}
	}
}

func hasPolledPeer(nodes []networkNode, target uint8) bool {
	for _, n := range nodes {
		if !n.Self && (target == 0 || n.ID == target) && n.hasRoute() {
			return true
		}
	}
	return false
}

func applyLivePeers(nodes []networkNode, livePeers []ctl.Peer) {
	var peers [256]*ctl.Peer
	for i := range livePeers {
		peers[livePeers[i].ID] = &livePeers[i]
	}
	for i := range nodes {
		if peer := peers[nodes[i].ID]; peer != nil {
			nodes[i].Observed = true
			nodes[i].NextHop = peer.NextHop
			nodes[i].UsableLinks = peer.UsableLinks
			nodes[i].E2EReady = peer.E2EReady
			if nodes[i].LastSeenMS == nil || *nodes[i].LastSeenMS != 0 {
				nodes[i].LastSeenMS = peer.LastSeenMS
			}
		} else {
			nodes[i].Observed = false
			nodes[i].NextHop = 0
			nodes[i].UsableLinks = 0
			nodes[i].E2EReady = false
		}
	}
}

func needsPathSettle(nodes []networkNode, target uint8) bool {
	selfDirect := false
	for _, n := range nodes {
		if n.Self {
			selfDirect = len(n.Transports) != 0
			break
		}
	}
	for _, n := range nodes {
		if n.Self || target != 0 && n.ID != target || !n.Observed || !n.hasRoute() || n.HealthTimedOut {
			continue
		}
		if len(n.Transports) == 0 && !selfDirect {
			continue
		}
		if n.NextHop != 0 && n.NextHop != n.ID {
			return true
		}
	}
	return false
}

// collectNetworkTopology reads the daemon's accepted LSA graph after health
// probing and path settling so relay connectivity, multi-hop chains, and
// (for node show) local transport candidates match the settled snapshot.
func (c *cli) collectNetworkTopology(ctx context.Context, snap *adminSnapshot, target uint8) {
	if !snap.liveMatched || snap.live.Status == nil || !snap.live.Status.DataReady {
		return
	}
	topoCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req := ctl.Request{Op: ctl.TopologyOp}
	if target != 0 {
		req.Target = strconv.Itoa(int(target))
	}
	reply, err := ctl.Call(topoCtx, c.socket, req, nil)
	if err != nil || reply.Error != nil || reply.Topology == nil {
		return
	}
	if reply.Topology.Revision != snap.revision {
		// Never combine topology from a different roster revision by numeric NodeID.
		snap.liveMatched = false
		return
	}
	applyNetworkTopology(snap.live.Status, snap.nodes, snap.source, snap.revision, reply.Topology, target)
}

func applyNetworkTopology(status *ctl.Status, nodes []networkNode, source *roster.Source, revision ctl.Revision, topo *ctl.Topology, target uint8) {
	if topo == nil || source == nil {
		return
	}
	var names [256]string
	var isRelay [256]bool
	var allRelays []uint8
	for _, entry := range source.Nodes {
		id := entry.Identity.NodeID
		names[id] = entry.Name
		if entry.Functions.Relay {
			isRelay[id] = true
			allRelays = append(allRelays, id)
		}
	}
	nameOf := func(id uint8) string { return cmp.Or(names[id], fmt.Sprintf("node-%d", id)) }

	var expected [256][]uint8
	for _, entry := range source.Nodes {
		id := entry.Identity.NodeID
		switch entry.ConnectRelays.Mode {
		case roster.RelayAll:
			for _, r := range allRelays {
				if r != id {
					expected[id] = append(expected[id], r)
				}
			}
		case roster.RelayList:
			for _, ref := range entry.ConnectRelays.Nodes {
				if ref.NodeID != id && isRelay[ref.NodeID] {
					expected[id] = append(expected[id], ref.NodeID)
				}
			}
		}
	}

	var byID [256]*networkNode
	for i := range nodes {
		byID[nodes[i].ID] = &nodes[i]
	}
	var topoByID [256]*ctl.TopologyNode
	for i := range topo.Nodes {
		topoByID[topo.Nodes[i].ID] = &topo.Nodes[i]
	}
	var routeByID [256]*node.TopologyRoute
	for i := range topo.Routes {
		routeByID[topo.Routes[i].Peer] = &topo.Routes[i]
	}

	// Reconcile admitted peers' route choices in both nodes and status from the
	// same atomic topology snapshot so PATH, active transport, status.peers, and
	// LSA relay status cannot disagree when a link changes between StatusOp and
	// TopologyOp.
	for i := range nodes {
		n := &nodes[i]
		if n.Self || !n.Observed {
			continue
		}
		if tr := routeByID[n.ID]; tr != nil && tr.Admitted {
			n.NextHop = tr.NextHop
			n.UsableLinks = tr.UsableLinks
			if tr.NextHop == n.ID {
				n.Transport = peerTransportName(tr.Transport)
			} else {
				n.Transport = ""
			}
		} else {
			n.NextHop = 0
			n.UsableLinks = 0
			n.Transport = ""
		}
		n.EstimatedVia = nil
	}
	if status != nil {
		totalUsable := 0
		for i := range status.Peers {
			p := &status.Peers[i]
			if p.Self {
				continue
			}
			if tr := routeByID[p.ID]; tr != nil && tr.Admitted {
				p.NextHop = tr.NextHop
				p.UsableLinks = tr.UsableLinks
				totalUsable += tr.UsableLinks
			} else {
				p.NextHop = 0
				p.UsableLinks = 0
			}
		}
		status.UsableLinks = totalUsable
	}

	// A node is reachable in this snapshot if it is Self, has a reconciled
	// admitted route, or has a live transit mesh route in topo.Routes (such as
	// an unadmitted transit relay reachable through another relay).
	isReachable := func(id uint8) bool {
		n := byID[id]
		return n != nil && (n.Self || n.hasRoute()) || routeByID[id] != nil
	}
	directUsable := func(id uint8) bool {
		tr := routeByID[id]
		return tr != nil && tr.UsableLinks > 0
	}

	// A relay is online once it is reachable and has an accepted LSA. A
	// reachable relay whose LSA has not arrived yet is tracked as pending
	// ("awaiting LSA") rather than offline or missing.
	var onlineRelay, pendingRelay [256]bool
	for _, r := range allRelays {
		if !isReachable(r) {
			continue
		}
		if tn := topoByID[r]; tn != nil && tn.HasLSA {
			onlineRelay[r] = true
		} else {
			pendingRelay[r] = true
		}
	}

	// Estimate multi-hop relay continuations beyond the confirmed NextHop
	// outside the daemon's packet loop, and for node show (target != 0) compute
	// only the requested node's chain.
	var diagGraph *routing.Graph
	graphBuilt := false
	for i := range nodes {
		n := &nodes[i]
		if target != 0 && n.ID != target {
			continue
		}
		if n.Self || n.NextHop == 0 || n.NextHop == n.ID {
			continue
		}
		if !graphBuilt {
			diagGraph = buildDiagnosticGraph(topo)
			graphBuilt = true
		}
		hops := relayChain(diagGraph, topo.Self, n.NextHop, n.ID)
		if len(hops) > 1 {
			est := make([]string, len(hops)-1)
			for j, hop := range hops[1:] {
				est[j] = nameOf(hop)
			}
			n.EstimatedVia = est
		}
	}

	for i := range nodes {
		n := &nodes[i]
		// Ignore cached LSAs for unreachable peers; they may remain in memory
		// until lsaLifetime expires after a peer or local link goes down.
		if !isReachable(n.ID) {
			continue
		}
		tn := topoByID[n.ID]
		if tn == nil || !n.Self && !tn.HasLSA {
			continue
		}
		n.HasLSA = tn.HasLSA
		if tn.HasLSA && tn.Revision.Version != 0 {
			rev := tn.Revision
			n.LSARevision = &rev
			n.DifferentRoster = !n.Self && tn.Revision != revision
		}
		var connected [256]bool
		if len(tn.Links) != 0 {
			n.LiveLinks = make([]liveLink, 0, len(tn.Links))
			for _, link := range tn.Links {
				connected[link.Peer] = true
				n.LiveLinks = append(n.LiveLinks, liveLink{
					NodeID: link.Peer,
					Name:   nameOf(link.Peer),
					Relay:  isRelay[link.Peer],
					CostMS: link.CostMS,
				})
			}
		}
		if exp := expected[n.ID]; len(exp) != 0 {
			rh := &relayHealth{Expected: len(exp)}
			for _, r := range exp {
				// While a newly established direct link with Self is already
				// usable but the mutual edge has not settled into both LSAs
				// yet, show "awaiting LSA" instead of a false "missing" alarm.
				directPending := n.Self && directUsable(r) || r == topo.Self && directUsable(n.ID)
				switch {
				case connected[r]:
					rh.Connected++
				case directPending, pendingRelay[r]:
					rh.Pending = append(rh.Pending, nameOf(r))
				case onlineRelay[r]:
					rh.Missing = append(rh.Missing, nameOf(r))
				default:
					rh.Offline = append(rh.Offline, nameOf(r))
				}
			}
			n.RelayHealth = rh
		}
	}

	if target != 0 && len(topo.Candidates) != 0 {
		if n := byID[target]; n != nil && !n.Self {
			n.Candidates = topo.Candidates
		}
	}
}

func buildDiagnosticGraph(topo *ctl.Topology) *routing.Graph {
	if topo == nil || len(topo.Nodes) == 0 {
		return nil
	}
	vertices := make([]routing.Vertex, 0, len(topo.Nodes))
	for _, tn := range topo.Nodes {
		if tn.ID == 0 || tn.ID == 255 || !tn.HasLSA {
			continue
		}
		var neighbors []wire.LSANeighbor
		if len(tn.Links) != 0 {
			neighbors = make([]wire.LSANeighbor, 0, len(tn.Links))
			for _, link := range tn.Links {
				neighbors = append(neighbors, wire.LSANeighbor{NodeID: link.Peer, CostMS: link.CostMS})
			}
		}
		// Never expand outbound paths back through Self even when Self has the
		// relay role, so lost direct edges cannot produce "via r -> self".
		vertices = append(vertices, routing.Vertex{
			ID:        tn.ID,
			Relay:     tn.Relay && tn.ID != topo.Self,
			Neighbors: neighbors,
		})
	}
	if len(vertices) == 0 {
		return nil
	}
	g, err := routing.NewGraph(vertices)
	if err != nil {
		return nil
	}
	return g
}

// relayChain follows the diagnostic LSA graph from an already-selected first
// relay hop toward dest, returning the intermediate relay NodeIDs. A chain of k
// intermediate relays takes k+1 hops and therefore admits at most MaxTTL-1
// relays. It falls back to [firstHop] if no valid chain reaches dest without
// revisiting self.
func relayChain(g *routing.Graph, self, firstHop, dest uint8) []uint8 {
	if g == nil {
		return []uint8{firstHop}
	}
	toward := g.Toward(dest)
	const maxRelays = wire.MaxTTL - 1
	chain := make([]uint8, 0, 2)
	var seen [256]bool
	seen[self] = true
	cur := firstHop
	for cur != 0 && cur != dest && len(chain) < maxRelays && !seen[cur] {
		seen[cur] = true
		chain = append(chain, cur)
		cur = toward[cur]
	}
	if cur == dest && len(chain) != 0 {
		return chain
	}
	return []uint8{firstHop}
}
