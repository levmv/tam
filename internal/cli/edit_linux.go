package cli

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"tam/internal/acl"
	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
)

// A successful edit returns its confirmation message, or an empty string for a no-op.
func (c *cli) change(ctx context.Context, edit func(*roster.Service, *roster.Source) (string, error)) int {
	vault, err := openAdmin(false)
	if err != nil {
		return c.failure(err)
	}
	defer vault.Close()
	var message string
	reply, err := c.editRoster(ctx, vault, c.passwordFD, func(service *roster.Service, source *roster.Source) (bool, error) {
		var err error
		message, err = edit(service, source)
		return message != "", err
	})
	if err != nil {
		return c.failure(err)
	}
	return c.printRosterEdit(reply, message)
}

func (c *cli) printRosterEdit(reply ctl.Response, message string) int {
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	if reply.Revision == nil {
		return c.failure(errors.New("daemon did not return a roster revision"))
	}
	if c.json {
		return c.emit(reply, ctl.ExitOK)
	}
	c.reportOffline(reply.Offline)
	if message == "" {
		message = "No changes."
	}
	return c.print("%s\n", message)
}

func (c *cli) reportOffline(offline bool) {
	if offline {
		fmt.Fprintln(c.errOut, "No peer answered the roster check. Using the local revision.")
	}
}

func (c *cli) nodeCommand(ctx context.Context, args []string) int {
	const expected = "Expected node list, show, set, replace, rotate-envelope or rm"
	if len(args) == 0 {
		return c.usage(expected)
	}
	switch args[0] {
	case "list":
		return c.nodeList(ctx, args[1:])
	case "show":
		if len(args) != 2 || !validTarget(args[1]) {
			return c.usage("Expected node show NODE")
		}
		return c.nodeShow(ctx, args[1])
	case "replace":
		return c.replaceNode(ctx, args[1:])
	case "rotate-envelope":
		if len(args) != 3 || !validTarget(args[1]) || args[2] == "" || strings.HasPrefix(args[2], "-") {
			return c.usage("Expected node rotate-envelope NODE ENDPOINT")
		}
		target, endpoint := args[1], args[2]
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			idx := findNode(source, target)
			if idx < 0 {
				return "", node.ErrUnknownPeer
			}
			endpoints, err := rotateEndpointEnvelope(source.Nodes[idx].Endpoints, endpoint, time.Now())
			if err != nil {
				return "", err
			}
			source.Nodes[idx].Endpoints = endpoints
			return fmt.Sprintf("Rotated envelope secret for %s (%s).", source.Nodes[idx].Name, endpoint), nil
		})
	case "set":
		for _, arg := range args[1:] {
			if arg == "--" {
				break
			}
			if arg == "--rotate-envelope" || strings.HasPrefix(arg, "--rotate-envelope=") {
				return c.usage(`Use "tam node rotate-envelope NODE ENDPOINT" to rotate an endpoint secret`)
			}
		}
		flags := commandFlags("node set")
		var options nodeOptions
		options.register(flags, true, true)
		pos, err := parseFlags(flags, args[1:])
		if err != nil {
			return c.flagUsage(flags, err)
		}
		if len(pos) != 1 || !validTarget(pos[0]) || flags.NFlag() == 0 {
			return c.usage("Invalid node set arguments")
		}
		target := pos[0]
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			idx := findNode(source, target)
			if idx < 0 {
				return "", node.ErrUnknownPeer
			}
			before := source.Nodes[idx]
			if err := options.apply(flags, &source.Nodes[idx], source); err != nil {
				return "", err
			}
			if err := options.applySharedTCP(&source.Nodes[idx]); err != nil {
				return "", err
			}
			after := source.Nodes[idx]
			if sameSourceNode(before, after) {
				return "", nil
			}
			return fmt.Sprintf("Updated settings for %s.", after.Name), nil
		})
	case "rm":
		if len(args) != 2 || !validTarget(args[1]) {
			return c.usage("Expected node rm NODE")
		}
		target := args[1]
		return c.change(ctx, func(service *roster.Service, source *roster.Source) (string, error) {
			idx := findNode(source, target)
			if idx < 0 {
				return "", node.ErrUnknownPeer
			}
			name := source.Nodes[idx].Name
			removeNode(service, source, idx)
			return fmt.Sprintf("Removed %s from the network.", name), nil
		})
	default:
		return c.usage(expected)
	}
}

type nodeListFlags struct {
	all bool
}

func (o *nodeListFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&o.all, "all", false, "show all nodes in the signed roster with roles and groups (admin)")
}

func (c *cli) nodeList(ctx context.Context, args []string) int {
	flags := commandFlags("node list")
	var opts nodeListFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 {
		return c.usage("Expected node list [--all]")
	}
	if opts.all {
		return c.nodeListAll(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := ctl.Call(ctx, c.socket, ctl.Request{Op: ctl.NodeListOp}, nil)
	if err != nil {
		return c.failure(err)
	}
	if r.Error != nil {
		return c.report(r.Error)
	}
	if r.Nodes == nil {
		return c.failure(errors.New("daemon did not return visible nodes"))
	}
	if c.json {
		return c.emit(r, ctl.ExitOK)
	}
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tID\tIPv4\tIPv6")
	for _, entry := range r.Nodes {
		name := entry.Name
		if entry.Local {
			name += " (local)"
		}
		fmt.Fprintf(table, "%s\t%d\t%s\t%s\n", name, entry.NodeID, entry.IPv4, entry.IPv6)
	}
	_ = table.Flush()
	return c.print("%s", out.String())
}

func sameSourceNode(a, b roster.SourceNode) bool {
	return a.Identity == b.Identity &&
		a.Name == b.Name &&
		a.Functions == b.Functions &&
		a.ExitMaxMbps == b.ExitMaxMbps &&
		a.ConnectRelays.Mode == b.ConnectRelays.Mode &&
		slices.Equal(a.ConnectRelays.Nodes, b.ConnectRelays.Nodes) &&
		slices.EqualFunc(a.Endpoints, b.Endpoints, sameEndpoint)
}

func sameEndpoint(a, b roster.Endpoint) bool {
	return a.Name == b.Name &&
		a.Profile == b.Profile &&
		a.Listen == b.Listen &&
		a.Envelope == b.Envelope &&
		a.WSSSocket == b.WSSSocket &&
		a.WSSURL == b.WSSURL &&
		slices.Equal(a.Addresses, b.Addresses)
}

func removeNode(service *roster.Service, source *roster.Source, idx int) {
	ref := source.Nodes[idx].Identity.Ref()
	source.Nodes = slices.Delete(source.Nodes, idx, idx+1)
	service.Members = slices.DeleteFunc(service.Members, func(m roster.Member) bool { return m.NodeID == ref.NodeID })
	for idx := range source.Groups {
		source.Groups[idx].Members = withoutRef(source.Groups[idx].Members, ref)
	}
	for idx := range source.Nodes {
		relays := &source.Nodes[idx].ConnectRelays
		if relays.Mode == roster.RelayList {
			relays.Nodes = withoutRef(relays.Nodes, ref)
			if len(relays.Nodes) == 0 {
				*relays = roster.RelaySelection{Mode: roster.RelayNone}
			}
		}
	}
	source.Rules = slices.DeleteFunc(source.Rules, func(rule roster.Rule) bool {
		return rule.Source.Node != nil && *rule.Source.Node == ref || rule.Destination.Node != nil && *rule.Destination.Node == ref
	})
	source.DNSAliases = slices.DeleteFunc(source.DNSAliases, func(alias roster.DNSAlias) bool { return alias.Node == ref })
	removeMobileEntry(source, ref)
	for i := range source.MobileEntries {
		if source.MobileEntries[i].Exit == ref {
			source.MobileEntries[i].Exit = roster.NodeRef{}
		}
	}
}

func withoutRef(refs []roster.NodeRef, ref roster.NodeRef) []roster.NodeRef {
	return slices.DeleteFunc(refs, func(r roster.NodeRef) bool { return r == ref })
}

func (c *cli) group(ctx context.Context, args []string) int {
	const expected = "Expected group list, group create GROUP [NODE...], group rm GROUP or group member <add|rm> GROUP NODE..."
	if len(args) == 0 {
		return c.usage(expected)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return c.usage("Expected group list")
		}
		return c.listGroups(ctx)
	case "create":
		if len(args) < 2 {
			return c.usage("Expected group create GROUP [NODE...]")
		}
		name := strings.TrimPrefix(args[1], "@")
		if !roster.ValidLabel(name) || name == "members" {
			return c.usage("Expected an editable group name")
		}
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			if groupIndex(source, name) >= 0 {
				return "", fmt.Errorf("group @%s already exists", name)
			}
			var refs []roster.NodeRef
			for _, target := range args[2:] {
				idx := findNode(source, target)
				if idx < 0 {
					return "", node.ErrUnknownPeer
				}
				refs = append(refs, source.Nodes[idx].Identity.Ref())
			}
			source.Groups = append(source.Groups, roster.Group{Name: name, Members: sortedRefs(refs)})
			slices.SortFunc(source.Groups, func(a, b roster.Group) int { return strings.Compare(a.Name, b.Name) })
			return fmt.Sprintf("Created group @%s.", name), nil
		})
	case "rm":
		if len(args) != 2 {
			return c.usage("Expected group rm GROUP")
		}
		name := strings.TrimPrefix(args[1], "@")
		if !roster.ValidLabel(name) || name == "members" {
			return c.usage("Expected an editable group name")
		}
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			idx := groupIndex(source, name)
			if idx < 0 {
				return "", fmt.Errorf("unknown group %q", name)
			}
			for _, rule := range source.Rules {
				if rule.Source.Kind == "group" && rule.Source.Group == name ||
					rule.Destination.Kind == "group" && rule.Destination.Group == name {
					return "", fmt.Errorf("group @%s is still referenced by access rules (remove those rules first)", name)
				}
			}
			source.Groups = slices.Delete(source.Groups, idx, idx+1)
			return fmt.Sprintf("Removed group @%s.", name), nil
		})
	case "member":
		if len(args) < 4 || (args[1] != "add" && args[1] != "rm") {
			return c.usage("Expected group member add GROUP NODE... or group member rm GROUP NODE...")
		}
		name := strings.TrimPrefix(args[2], "@")
		if !roster.ValidLabel(name) || name == "members" {
			return c.usage("Expected an editable group name")
		}
		add := args[1] == "add"
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			idx := groupIndex(source, name)
			if idx < 0 {
				if add {
					return "", fmt.Errorf("unknown group %q (create it first with tam group create %s)", name, name)
				}
				return "", fmt.Errorf("unknown group %q", name)
			}
			var refs []roster.NodeRef
			for _, target := range args[3:] {
				ni := findNode(source, target)
				if ni < 0 {
					return "", node.ErrUnknownPeer
				}
				refs = append(refs, source.Nodes[ni].Identity.Ref())
			}
			group := &source.Groups[idx]
			updated := slices.Clone(group.Members)
			if add {
				updated = sortedRefs(append(updated, refs...))
			} else {
				updated = slices.DeleteFunc(updated, func(r roster.NodeRef) bool { return slices.Contains(refs, r) })
			}
			if slices.Equal(updated, group.Members) {
				return "", nil
			}
			group.Members = updated
			if add {
				return fmt.Sprintf("Added members to @%s.", name), nil
			}
			return fmt.Sprintf("Removed members from @%s.", name), nil
		})
	case "add":
		return c.usage(`Use "tam group create GROUP [NODE...]" or "tam group member add GROUP NODE..."`)
	case "del":
		return c.usage(`Use "tam group member rm GROUP NODE..." or "tam group rm GROUP"`)
	default:
		return c.usage(expected)
	}
}

func (c *cli) listGroups(ctx context.Context) int {
	rows := []groupSummaryRow{}
	reply, err := c.readAdminSource(ctx, func(_ *admin.Key, _ roster.Service, source *roster.Source) error {
		for _, g := range source.Groups {
			members := make([]string, 0, len(g.Members))
			for _, ref := range g.Members {
				members = append(members, memberName(source, ref))
			}
			rows = append(rows, groupSummaryRow{Name: g.Name, Members: members})
		}
		return nil
	})
	if err != nil {
		return c.failure(err)
	}
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	if c.json {
		return c.emit(struct {
			Version int               `json:"schema_version"`
			Groups  []groupSummaryRow `json:"groups"`
		}{ctl.Version, rows}, ctl.ExitOK)
	}
	if len(rows) == 0 {
		return c.print("No groups\n")
	}
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "GROUP\tMEMBERS")
	for _, r := range rows {
		fmt.Fprintf(table, "@%s\t%s\n", r.Name, cmp.Or(strings.Join(r.Members, ", "), "—"))
	}
	_ = table.Flush()
	return c.print("%s", out.String())
}

type allowFlags struct {
	tcp, udp        string
	icmp, exit, lan bool
	all             bool
}

func (o *allowFlags) register(fs *flag.FlagSet, allowAll bool) {
	fs.StringVar(&o.tcp, "tcp", "", "TCP ports: single port, list, ranges or all")
	fs.StringVar(&o.udp, "udp", "", "UDP ports: single port, list, ranges or all")
	fs.BoolVar(&o.icmp, "icmp", false, "allow IP echo (ping)")
	fs.BoolVar(&o.exit, "exit", false, "allow internet exit and external DNS")
	fs.BoolVar(&o.lan, "lan", false, "allow LAN proxy access")
	if allowAll {
		fs.BoolVar(&o.all, "all", false, "remove the entire rule (cannot be combined with individual rights)")
	}
}

func (c *cli) allow(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.usage("Expected allow add, rm, list or local")
	}
	switch args[0] {
	case "list":
		return c.allowList(ctx, args[1:])
	case "local":
		return c.allowLocal(ctx, args[1:])
	case "del":
		return c.usage(`Use "tam allow rm SRC to DST [RIGHTS | --all]"`)
	case "add", "rm":
	default:
		return c.usage("Expected allow add, rm, list or local")
	}
	add := args[0] == "add"
	for _, arg := range args[1:] {
		if arg == "--" {
			break
		}
		if arg == "--to" || strings.HasPrefix(arg, "--to=") {
			return c.usage(fmt.Sprintf(`Use "tam allow %s SRC to DST ..."`, args[0]))
		}
	}
	flags := commandFlags("allow " + args[0])
	var opts allowFlags
	opts.register(flags, !add)
	pos, err := parseFlags(flags, args[1:])
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 3 || pos[1] != "to" {
		if add {
			return c.usage("Expected allow add SRC to DST [RIGHTS]")
		}
		return c.usage("Expected allow rm SRC to DST [RIGHTS | --all]")
	}
	rights := roster.Rights{Echo: opts.icmp, Exit: opts.exit, Lan: opts.lan}
	rights.TCP, err = parsePorts(opts.tcp)
	if err != nil {
		return c.usage(err.Error())
	}
	rights.UDP, err = parsePorts(opts.udp)
	if err != nil {
		return c.usage(err.Error())
	}
	all := &opts.all
	if add {
		if rights.Empty() {
			return c.usage("Select at least one right")
		}
	} else {
		if *all && flags.NFlag() > 1 {
			return c.usage("Cannot combine --all with individual right flags")
		}
		if !*all && rights.Empty() {
			return c.usage("Specify at least one right to remove, or use --all to remove the entire rule")
		}
	}
	srcArg, dstArg := pos[0], pos[2]
	if add {
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			from, err := selector(source, srcArg)
			if err != nil {
				return "", err
			}
			to, err := selector(source, dstArg)
			if err != nil {
				return "", err
			}
			if !updateRule(source, roster.Rule{Source: from, Destination: to, Rights: rights}, true) {
				return "", nil
			}
			return accessChangeMessage(selectorName(source, from), selectorName(source, to), rights, true), nil
		})
	}
	vault, err := openAdmin(false)
	if err != nil {
		return c.failure(err)
	}
	defer vault.Close()
	var message string
	var actuallyRemoved roster.Rights
	var remaining *remainingAccess
	reply, err := c.editRoster(ctx, vault, c.passwordFD, func(service *roster.Service, source *roster.Source) (bool, error) {
		from, err := selector(source, srcArg)
		if err != nil {
			return false, err
		}
		to, err := selector(source, dstArg)
		if err != nil {
			return false, err
		}
		actuallyRemoved = roster.Rights{}
		if idx, exists := slices.BinarySearchFunc(source.Rules, roster.Rule{Source: from, Destination: to}, compareRules); exists {
			if *all {
				actuallyRemoved = source.Rules[idx].Rights
			} else {
				actuallyRemoved = intersectRights(source.Rules[idx].Rights, rights)
			}
		}
		changed := updateRule(source, roster.Rule{Source: from, Destination: to, Rights: rights}, false)
		// Check every requested right (not just those found in this single rule)
		// so the caller sees access that still remains through other rules or groups.
		checkRights := rights
		if *all {
			checkRights = actuallyRemoved
		}
		remaining = checkRemainingAccess(service, source, from, to, checkRights)
		if !changed {
			message = ""
			return false, nil
		}
		if *all {
			message = fmt.Sprintf("Removed the access rule from %s to %s.", selectorName(source, from), selectorName(source, to))
		} else {
			message = accessChangeMessage(selectorName(source, from), selectorName(source, to), actuallyRemoved, false)
		}
		return true, nil
	})
	if err != nil {
		return c.failure(err)
	}
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	if reply.Revision == nil {
		return c.failure(errors.New("daemon did not return a roster revision"))
	}
	if c.json {
		out := struct {
			ctl.Response `json:",inline"`
			Removed      *roster.Rights   `json:"removed,omitempty"`
			Remaining    *remainingAccess `json:"remaining_access,omitempty"`
		}{Response: reply, Remaining: remaining}
		if !actuallyRemoved.Empty() {
			out.Removed = &actuallyRemoved
		}
		return c.emit(out, ctl.ExitOK)
	}
	c.reportOffline(reply.Offline)
	if message == "" {
		message = "No changes."
	}
	if remaining != nil {
		message += "\n" + remaining.Message
	}
	return c.print("%s\n", message)
}

type remainingAccess struct {
	Pairs   int           `json:"pairs"`
	Rights  roster.Rights `json:"rights"`
	Message string        `json:"message"`
}

func intersectRights(a, b roster.Rights) roster.Rights {
	return roster.Rights{
		TCP:  intersectIntervals(a.TCP, b.TCP),
		UDP:  intersectIntervals(a.UDP, b.UDP),
		Echo: a.Echo && b.Echo,
		Exit: a.Exit && b.Exit,
		Lan:  a.Lan && b.Lan,
	}
}

func intersectIntervals(a, b []roster.Interval) []roster.Interval {
	var out []roster.Interval
	for i, j := 0, 0; i < len(a) && j < len(b); {
		lo := max(a[i][0], b[j][0])
		hi := min(a[i][1], b[j][1])
		if lo <= hi {
			out = append(out, roster.Interval{lo, hi})
		}
		if a[i][1] < b[j][1] {
			i++
		} else {
			j++
		}
	}
	return out
}

func checkRemainingAccess(service *roster.Service, source *roster.Source, from, to roster.Selector, requested roster.Rights) *remainingAccess {
	if requested.Empty() {
		return nil
	}
	policy, err := acl.Compile(*service, *source, roster.DefaultLimits())
	if err != nil {
		return nil
	}
	if from.Kind == "node" && to.Kind == "node" {
		a, b := *from.Node, *to.Node
		if a == b {
			return nil
		}
		view, ok := policy.View(a.NodeID)
		if !ok {
			return nil
		}
		for _, grant := range view.Outbound {
			if grant.Node == b {
				if still := intersectRights(grant.Rights, requested); !still.Empty() {
					aName, bName := memberName(source, a), memberName(source, b)
					return &remainingAccess{
						Pairs:  1,
						Rights: still,
						Message: fmt.Sprintf("Note: %s still has %s to %s via other rules (run \"tam allow list %s to %s\" to inspect).",
							aName, describeRights(still), bName, aName, bName),
					}
				}
				break
			}
		}
		return nil
	}
	var srcs, dsts []roster.SourceNode
	for _, n := range source.Nodes {
		ref := n.Identity.Ref()
		if covers(source, from, ref) {
			srcs = append(srcs, n)
		}
		if covers(source, to, ref) {
			dsts = append(dsts, n)
		}
	}
	var pairs int
	var stillUnion roster.Rights
	var exFrom, exTo string
	for _, s := range srcs {
		view, ok := policy.View(s.Identity.NodeID)
		if !ok {
			continue
		}
		for _, d := range dsts {
			if s.Identity.NodeID == d.Identity.NodeID {
				continue
			}
			dRef := d.Identity.Ref()
			for _, grant := range view.Outbound {
				if grant.Node != dRef {
					continue
				}
				still := intersectRights(grant.Rights, requested)
				if !still.Empty() {
					pairs++
					if exFrom == "" {
						exFrom, exTo = s.Name, d.Name
					}
					stillUnion.TCP = acl.UnionIntervals(append(stillUnion.TCP, still.TCP...))
					stillUnion.UDP = acl.UnionIntervals(append(stillUnion.UDP, still.UDP...))
					stillUnion.Echo = stillUnion.Echo || still.Echo
					stillUnion.Exit = stillUnion.Exit || still.Exit
					stillUnion.Lan = stillUnion.Lan || still.Lan
				}
				break
			}
		}
	}
	if pairs == 0 {
		return nil
	}
	return &remainingAccess{
		Pairs:  pairs,
		Rights: stillUnion,
		Message: fmt.Sprintf("Note: %d node %s still retain %s via other rules (e.g. run \"tam allow list %s to %s\" to inspect).",
			pairs, plural(pairs, "pair", "pairs"), describeRights(stillUnion), exFrom, exTo),
	}
}

func accessChangeMessage(from, to string, rights roster.Rights, add bool) string {
	if rights.Empty() {
		return fmt.Sprintf("Removed the access rule from %s to %s.", from, to)
	}
	if rights.Echo && len(rights.TCP) == 0 && len(rights.UDP) == 0 && !rights.Exit && !rights.Lan {
		if add {
			return fmt.Sprintf("Allowed %s to ping %s.", from, to)
		}
		return fmt.Sprintf("Removed ping permission from %s to %s.", from, to)
	}
	if add {
		return fmt.Sprintf("Added permissions from %s to %s (%s).", from, to, describeRights(rights))
	}
	return fmt.Sprintf("Removed permissions from %s to %s (%s).", from, to, describeRights(rights))
}

func selector(source *roster.Source, text string) (roster.Selector, error) {
	if name, ok := strings.CutPrefix(text, "@"); ok {
		if name == "members" {
			return roster.Selector{Kind: "members"}, nil
		}
		if groupIndex(source, name) == -1 {
			return roster.Selector{}, fmt.Errorf("unknown group %q", text)
		}
		return roster.Selector{Kind: "group", Group: name}, nil
	}
	idx := findNode(source, text)
	if idx < 0 {
		return roster.Selector{}, node.ErrUnknownPeer
	}
	ref := source.Nodes[idx].Identity.Ref()
	return roster.Selector{Kind: "node", Node: &ref}, nil
}

func compareRules(a, b roster.Rule) int {
	if order := roster.CompareSelector(a.Source, b.Source); order != 0 {
		return order
	}
	return roster.CompareSelector(a.Destination, b.Destination)
}

func updateRule(source *roster.Source, rule roster.Rule, add bool) bool {
	idx, exists := slices.BinarySearchFunc(source.Rules, rule, compareRules)
	if !exists {
		if add {
			source.Rules = slices.Insert(source.Rules, idx, rule)
		}
		return add
	}
	before, patch := source.Rules[idx].Rights, rule.Rights
	var after roster.Rights
	if add {
		after = roster.Rights{TCP: acl.UnionIntervals(append(slices.Clone(before.TCP), patch.TCP...)),
			UDP:  acl.UnionIntervals(append(slices.Clone(before.UDP), patch.UDP...)),
			Echo: before.Echo || patch.Echo, Exit: before.Exit || patch.Exit, Lan: before.Lan || patch.Lan}
	} else if !patch.Empty() {
		after = roster.Rights{TCP: subtractPorts(before.TCP, patch.TCP), UDP: subtractPorts(before.UDP, patch.UDP),
			Echo: before.Echo && !patch.Echo, Exit: before.Exit && !patch.Exit, Lan: before.Lan && !patch.Lan}
	}
	if after.Empty() {
		source.Rules = slices.Delete(source.Rules, idx, idx+1)
		return true
	}
	if slices.Equal(before.TCP, after.TCP) && slices.Equal(before.UDP, after.UDP) &&
		before.Echo == after.Echo && before.Exit == after.Exit && before.Lan == after.Lan {
		return false
	}
	source.Rules[idx].Rights = after
	return true
}

func parsePorts(value string) ([]roster.Interval, error) {
	if value == "" {
		return nil, nil
	}
	if value == "all" {
		return []roster.Interval{{1, 65535}}, nil
	}
	ports := strings.Split(value, ",")
	if len(ports) > roster.MaxRuleIntervals {
		return nil, errors.New("too many port intervals")
	}
	intervals := make([]roster.Interval, 0, len(ports))
	for _, port := range ports {
		lo, hi, ranged := strings.Cut(port, "-")
		if !ranged {
			hi = lo
		}
		start, err1 := strconv.ParseUint(lo, 10, 16)
		end, err2 := strconv.ParseUint(hi, 10, 16)
		if err1 != nil || err2 != nil || start == 0 || end < start {
			return nil, errors.New("ports must be numbers or inclusive ranges between 1 and 65535")
		}
		intervals = append(intervals, roster.Interval{uint16(start), uint16(end)})
	}
	return acl.UnionIntervals(intervals), nil
}

func subtractPorts(source, remove []roster.Interval) []roster.Interval {
	var kept []roster.Interval
	j := 0
	for _, interval := range source {
		lo, hi := int(interval[0]), int(interval[1])
		for ; j < len(remove) && int(remove[j][0]) <= hi; j++ {
			a, b := int(remove[j][0]), int(remove[j][1])
			if b < lo {
				continue
			}
			if lo < a {
				kept = append(kept, roster.Interval{uint16(lo), uint16(a - 1)})
			}
			lo = b + 1
			if b >= hi {
				break
			}
		}
		if lo <= hi {
			kept = append(kept, roster.Interval{uint16(lo), uint16(hi)})
		}
	}
	return kept
}
