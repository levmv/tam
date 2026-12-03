package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strings"

	"tam/internal/acl"
	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
)

type branchSummary struct {
	Revision ctl.Revision `json:"revision"`
	Changes  []string     `json:"changes"`
}

type resolveFlags struct {
	use    string
	expect string
}

func (o *resolveFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.use, "use", "", "publish the source of this branch revision hash")
	fs.StringVar(&o.expect, "expect", "", "conflict fingerprint from the preview")
}

func (c *cli) resolveConflict(ctx context.Context, args []string) int {
	flags := commandFlags("roster resolve")
	var opts resolveFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 || (opts.use == "") != (opts.expect == "") {
		return c.usage("Expected roster resolve [--use HASH --expect CONFLICT]")
	}
	use, expect := &opts.use, &opts.expect
	var selectedHash, expectedConflict roster.Key
	if *use != "" {
		var ok bool
		selectedHash, ok = parseResolveHash(*use)
		if !ok {
			return c.usage("Provide a full roster hash with --use")
		}
		expectedConflict, ok = parseResolveHash(*expect)
		if !ok {
			return c.usage("Provide the full conflict fingerprint with --expect")
		}
	}
	vault, err := openAdmin(false)
	if err != nil {
		return c.failure(err)
	}
	defer vault.Close()
	key, pins, err := unlockStore(ctx, vault, c.passwordFD)
	if err != nil {
		return c.failure(err)
	}
	defer key.Close()
	var installed, selected *roster.Source
	var chosen roster.Service
	var installedRev ctl.Revision
	var branches []branchSummary
	var conflict roster.Key
	reply, err := ctl.Resolve(ctx, c.socket, pins.NetPublic, func(rev roster.Revision, raw io.ReaderAt, size int64) error {
		service, source, err := admin.ReadSource(key, pins, rev, raw, size)
		if err != nil {
			return err
		}
		if rev.Hash == selectedHash {
			chosen, selected = service, source
		}
		if installed == nil {
			installed, installedRev = source, cliRevision(rev)
		} else if *use == "" {
			branches = append(branches, branchSummary{cliRevision(rev), sourceChanges(installed, source)})
		}
		return nil
	}, func(base roster.Revision, parents []roster.Revision) ([]byte, error) {
		conflict = conflictFingerprint(base, parents)
		if *use == "" {
			return nil, nil
		}
		if conflict != expectedConflict {
			return nil, node.ErrBaseChanged
		}
		if selected == nil {
			return nil, errors.New("the selected revision is not a current branch tip")
		}
		last := parents[len(parents)-1].Version
		if last == math.MaxUint64 {
			return nil, roster.ErrHistory
		}
		policy, err := acl.Compile(chosen, *selected, roster.DefaultLimits())
		if err != nil {
			return nil, err
		}
		return policy.Sign(key, last+1, parents, rand.Reader)
	})
	if errors.Is(err, node.ErrBaseChanged) || reply.Error != nil && reply.Error.Code == "base_changed" {
		return c.report(&ctl.Problem{Code: "base_changed", Message: "The roster conflict changed. Run tam roster resolve again.", Exit: ctl.ExitLocal})
	}
	if err != nil {
		return c.failure(err)
	}
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	if *use != "" {
		return c.printRosterEdit(reply, "Resolved the roster conflict.")
	}
	if c.json {
		return c.emit(struct {
			Version   int             `json:"schema_version"`
			Installed ctl.Revision    `json:"installed"`
			Branches  []branchSummary `json:"branches"`
			Conflict  string          `json:"conflict"`
			Offline   bool            `json:"offline,omitzero"`
		}{ctl.Version, installedRev, branches, hex.EncodeToString(conflict[:]), reply.Offline}, ctl.ExitOK)
	}
	c.reportOffline(reply.Offline)
	var out strings.Builder
	fmt.Fprintf(&out, "Installed revision %d %s\n", installedRev.Version, installedRev.Hash)
	for _, branch := range branches {
		fmt.Fprintf(&out, "\nRevision %d %s\n", branch.Revision.Version, branch.Revision.Hash)
		if len(branch.Changes) == 0 {
			out.WriteString("  Same source settings\n")
		}
		for _, change := range branch.Changes {
			fmt.Fprintf(&out, "  %s\n", change)
		}
	}
	fmt.Fprintf(&out, "\nUse tam roster resolve --use HASH --expect %x to publish the selected source.\n", conflict)
	return c.print("%s", out.String())
}

func parseResolveHash(text string) (roster.Key, bool) {
	var hash roster.Key
	if len(text) != hex.EncodedLen(len(hash)) {
		return hash, false
	}
	_, err := hex.Decode(hash[:], []byte(text))
	return hash, err == nil && hash != (roster.Key{})
}

// The revision hashes already commit to their version numbers. Include the
// installed revision separately because it is the basis of every comparison.
func conflictFingerprint(base roster.Revision, parents []roster.Revision) roster.Key {
	const domain = "tam/roster-resolution\x00"
	var data [len(domain) + 32*(roster.MaxBranchHeads+2)]byte
	input := append(data[:0], domain...)
	input = append(input, base.Hash[:]...)
	for _, parent := range parents {
		input = append(input, parent.Hash[:]...)
	}
	return sha256.Sum256(input)
}

func sourceChanges(base, other *roster.Source) []string {
	var changes []string
	for _, n := range base.Nodes {
		i := findNode(other, fmt.Sprint(n.Identity.NodeID))
		if i < 0 {
			changes = append(changes, fmt.Sprintf("Node %s removed and keys revoked", n.Name))
			continue
		}
		changes = append(changes, nodeChanges(n, other.Nodes[i], base, other)...)
	}
	for _, n := range other.Nodes {
		if findNode(base, fmt.Sprint(n.Identity.NodeID)) < 0 {
			changes = append(changes, fmt.Sprintf("Node %s added", n.Name))
		}
	}
	for _, g := range base.Groups {
		idx := groupIndex(other, g.Name)
		if idx < 0 {
			changes = append(changes, fmt.Sprintf("Group @%s removed", g.Name))
			continue
		}
		next := other.Groups[idx].Members
		for _, ref := range g.Members {
			if !slices.Contains(next, ref) {
				changes = append(changes, fmt.Sprintf("Group @%s no longer includes %s", g.Name, memberName(base, ref)))
			}
		}
		for _, ref := range next {
			if !slices.Contains(g.Members, ref) {
				changes = append(changes, fmt.Sprintf("Group @%s now includes %s", g.Name, memberName(other, ref)))
			}
		}
	}
	for _, g := range other.Groups {
		if groupIndex(base, g.Name) < 0 {
			members := make([]string, 0, len(g.Members))
			for _, ref := range g.Members {
				members = append(members, memberName(other, ref))
			}
			changes = append(changes, fmt.Sprintf("Group @%s added (%s)", g.Name, strings.Join(members, ", ")))
		}
	}
	for _, rule := range base.Rules {
		i, exists := slices.BinarySearchFunc(other.Rules, rule, compareRules)
		pair := fmt.Sprintf("%s -> %s", selectorName(base, rule.Source), selectorName(base, rule.Destination))
		if !exists {
			changes = append(changes, fmt.Sprintf("Rule %s removed (%s)", pair, describeRights(rule.Rights)))
		} else if !reflect.DeepEqual(rule.Rights, other.Rules[i].Rights) {
			changes = append(changes, fmt.Sprintf("Rule %s changed from %s to %s", pair, describeRights(rule.Rights), describeRights(other.Rules[i].Rights)))
		}
	}
	for _, rule := range other.Rules {
		if _, exists := slices.BinarySearchFunc(base.Rules, rule, compareRules); !exists {
			changes = append(changes, fmt.Sprintf("Rule %s -> %s added (%s)", selectorName(other, rule.Source), selectorName(other, rule.Destination), describeRights(rule.Rights)))
		}
	}
	changes = append(changes, mobileEntryChanges(base, other)...)
	changes = append(changes, mobileClientChanges(base, other)...)
	changes = append(changes, dnsAliasChanges(base, other)...)
	return changes
}

func describeMobileListener(listener roster.MobileListener) string {
	return fmt.Sprintf("socket %s, host %s", listener.Socket, wssHost(listener.URL))
}

func mobileEntryChanges(base, other *roster.Source) []string {
	var changes []string
	for _, entry := range base.MobileEntries {
		name := mobileNodeName(base, entry.Node)
		idx, ok := mobileEntryIndex(other, entry.Node.NodeID)
		if !ok {
			changes = append(changes, fmt.Sprintf("Mobile entry on %s removed", name))
			continue
		}
		next := other.MobileEntries[idx]
		if entry.MobileListener != next.MobileListener {
			before, after := describeMobileListener(entry.MobileListener), describeMobileListener(next.MobileListener)
			if before == after {
				changes = append(changes, fmt.Sprintf("Mobile entry on %s path changed", name))
			} else {
				changes = append(changes, fmt.Sprintf("Mobile entry on %s changed from (%s) to (%s)", name, before, after))
			}
		}
	}
	for _, entry := range other.MobileEntries {
		if _, ok := mobileEntryIndex(base, entry.Node.NodeID); !ok {
			changes = append(changes, fmt.Sprintf("Mobile entry on %s added (%s)", mobileNodeName(other, entry.Node), describeMobileListener(entry.MobileListener)))
		}
	}
	return changes
}

func mobileClientChanges(base, other *roster.Source) []string {
	var changes []string
	for _, client := range base.MobileClients {
		beforeEntry := mobileNodeName(base, client.Entry)
		beforeRights := describeMobileProfileRights(base, client)
		idx, ok := mobileClientIndex(other, client.Name)
		if !ok {
			changes = append(changes, fmt.Sprintf("Mobile profile %s on %s removed (%s)", client.Name, beforeEntry, beforeRights))
			continue
		}
		next := other.MobileClients[idx]
		afterEntry := mobileNodeName(other, next.Entry)
		afterRights := describeMobileProfileRights(other, next)
		switch {
		case client.Entry.NodeID != next.Entry.NodeID:
			changes = append(changes, fmt.Sprintf("Mobile profile %s changed from %s (%s) to %s (%s)", client.Name, beforeEntry, beforeRights, afterEntry, afterRights))
		case client.Exit.NodeID != next.Exit.NodeID || client.Mesh != next.Mesh:
			changes = append(changes, fmt.Sprintf("Mobile profile %s on %s changed from %s to %s", client.Name, afterEntry, beforeRights, afterRights))
		case client.Exit != next.Exit:
			changes = append(changes, fmt.Sprintf("Mobile profile %s on %s exit key updated (%s)", client.Name, afterEntry, afterRights))
		}
		if client.Secret != next.Secret || client.Salt != next.Salt {
			changes = append(changes, fmt.Sprintf("Mobile profile %s on %s credentials changed", client.Name, afterEntry))
		}
	}
	for _, client := range other.MobileClients {
		if _, ok := mobileClientIndex(base, client.Name); !ok {
			changes = append(changes, fmt.Sprintf("Mobile profile %s on %s added (%s)", client.Name, mobileNodeName(other, client.Entry), describeMobileProfileRights(other, client)))
		}
	}
	return changes
}

func dnsAliasChanges(base, other *roster.Source) []string {
	findAlias := func(aliases []roster.DNSAlias, name string) (int, bool) {
		return slices.BinarySearchFunc(aliases, name, func(a roster.DNSAlias, name string) int {
			return strings.Compare(a.Name, name)
		})
	}
	var changes []string
	for _, alias := range base.DNSAliases {
		idx, ok := findAlias(other.DNSAliases, alias.Name)
		if !ok {
			changes = append(changes, fmt.Sprintf("DNS alias %s -> %s removed", alias.Name, memberName(base, alias.Node)))
			continue
		}
		if next := other.DNSAliases[idx]; alias.Node != next.Node {
			changes = append(changes, fmt.Sprintf("DNS alias %s changed from %s to %s", alias.Name, memberName(base, alias.Node), memberName(other, next.Node)))
		}
	}
	for _, alias := range other.DNSAliases {
		if _, ok := findAlias(base.DNSAliases, alias.Name); !ok {
			changes = append(changes, fmt.Sprintf("DNS alias %s -> %s added", alias.Name, memberName(other, alias.Node)))
		}
	}
	return changes
}

func nodeChanges(before, after roster.SourceNode, base, other *roster.Source) []string {
	var changes []string
	name := before.Name
	if before.Identity != after.Identity {
		changes = append(changes, fmt.Sprintf("Node %s keys replaced", name))
	}
	if name != after.Name {
		changes = append(changes, fmt.Sprintf("Node %s renamed to %s", name, after.Name))
	}
	if before.Functions != after.Functions {
		f := after.Functions
		changes = append(changes, fmt.Sprintf("Node %s functions changed to relay=%t exit=%t exit_ipv6=%t lan=%t", name, f.Relay, f.Exit, f.ExitIPv6, f.Lan))
	}
	if before.ExitMaxMbps != after.ExitMaxMbps {
		changes = append(changes, fmt.Sprintf("Node %s exit bandwidth changed from %d to %d Mbps (0 leaves the local ceiling)", name,
			before.ExitMaxMbps, after.ExitMaxMbps))
	}
	if !reflect.DeepEqual(before.Endpoints, after.Endpoints) {
		oldEndpoints, newEndpoints := describeEndpoints(before.Endpoints), describeEndpoints(after.Endpoints)
		if oldEndpoints == newEndpoints {
			changes = append(changes, fmt.Sprintf("Node %s endpoint credentials changed", name))
		} else {
			changes = append(changes, fmt.Sprintf("Node %s endpoints changed from %s to %s", name, oldEndpoints, newEndpoints))
		}
	}
	if !reflect.DeepEqual(before.ConnectRelays, after.ConnectRelays) {
		changes = append(changes, fmt.Sprintf("Node %s background relays changed from %s to %s", name,
			describeRelays(base, before.ConnectRelays), describeRelays(other, after.ConnectRelays)))
	}
	return changes
}

func describeEndpoints(endpoints []roster.Endpoint) string {
	var values []string
	for _, ep := range endpoints {
		if ep.Profile == roster.WSS {
			values = append(values, fmt.Sprintf("%s %s (socket %s)", ep.Name, ep.Profile, ep.WSSSocket))
			continue
		}
		values = append(values, fmt.Sprintf("%s %s (listen %s, advertised %v)", ep.Name, ep.Profile, ep.Listen, ep.Addresses))
	}
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, ", ")
}

func describeRelays(source *roster.Source, relays roster.RelaySelection) string {
	return summarizeRelays(source, relays).String()
}

func memberName(source *roster.Source, ref roster.NodeRef) string {
	return selectorName(source, roster.Selector{Kind: "node", Node: &ref})
}
