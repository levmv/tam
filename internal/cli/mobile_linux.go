package cli

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
)

const (
	mobileUsage      = "Expected mobile list, mobile entry <set|rm> or mobile profile <add|export|rm>"
	mobileEntryUsage = "Expected mobile entry set NODE [--wss-socket PATH] [--wss-url URL] [--exit NODE | --no-exit] or mobile entry rm NODE"
)

func (c *cli) mobile(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.usage(mobileUsage)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return c.usage("Expected mobile list")
		}
		return c.listMobile(ctx)
	case "entry":
		return c.mobileEntryCommand(ctx, args[1:])
	case "profile":
		return c.mobileProfileCommand(ctx, args[1:])
	case "add", "export", "rm":
		return c.usage(fmt.Sprintf(`Use "tam mobile profile %s ..."`, args[0]))
	default:
		return c.usage(mobileUsage)
	}
}

func (c *cli) mobileEntryCommand(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.usage(mobileEntryUsage)
	}
	switch args[0] {
	case "set":
		return c.mobileEntrySet(ctx, args[1:])
	case "rm":
		if len(args) != 2 || !validTarget(args[1]) {
			return c.usage("Expected mobile entry rm NODE")
		}
		target := args[1]
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			i := findNode(source, target)
			if i < 0 {
				return "", node.ErrUnknownPeer
			}
			n := source.Nodes[i]
			ref := n.Identity.Ref()
			if _, exists := mobileEntryIndex(source, ref.NodeID); !exists {
				return "", nil
			}
			removed := removeMobileEntry(source, ref)
			if len(removed) == 0 {
				return fmt.Sprintf("Removed the mobile entry on %s.", n.Name), nil
			}
			return fmt.Sprintf("Removed the mobile entry on %s and %d %s (%s).",
				n.Name, len(removed), plural(len(removed), "profile", "profiles"), strings.Join(removed, ", ")), nil
		})
	default:
		return c.usage(`Use "tam mobile entry set NODE ..." or "tam mobile entry rm NODE"`)
	}
}

type mobileEntryFlags struct {
	socket string
	url    string
	exit   string
	noExit bool
}

func (o *mobileEntryFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.socket, "wss-socket", "", "Unix socket for the mobile WebSocket reverse proxy (required on create)")
	fs.StringVar(&o.url, "wss-url", "", "public wss:// URL for the mobile entry (required on create)")
	fs.StringVar(&o.exit, "exit", "", "exit node for mobile internet traffic and external DNS")
	fs.BoolVar(&o.noExit, "no-exit", false, "disable internet forwarding (mesh services only)")
}

func (c *cli) mobileEntrySet(ctx context.Context, args []string) int {
	flags := commandFlags("mobile entry set")
	var opts mobileEntryFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 1 || !validTarget(pos[0]) {
		return c.usage(mobileEntryUsage)
	}
	socket, url, exit, noExit := &opts.socket, &opts.url, &opts.exit, &opts.noExit
	target := pos[0]
	set := make(map[string]bool)
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *socket == "none" {
		return c.usage(`Use "tam mobile entry rm NODE" to remove a mobile entry`)
	}
	if set["no-exit"] && !*noExit {
		return c.usage("--no-exit cannot be set to false")
	}
	if set["exit"] && *noExit {
		return c.usage("Use either --exit or --no-exit")
	}
	if set["exit"] && !validTarget(*exit) {
		return c.usage("--exit needs an exit node name or ID")
	}
	if *socket == "" && *url == "" && !set["exit"] && !*noExit {
		return c.usage(mobileEntryUsage)
	}
	if *url != "" && !roster.ValidWSSURL(*url) {
		return c.usage("Use a wss:// URL with a hostname and a path")
	}
	if *socket != "" && !roster.ValidWSSSocket(*socket) {
		return c.usage("Use an absolute Unix socket path")
	}
	return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
		i := findNode(source, target)
		if i < 0 {
			return "", node.ErrUnknownPeer
		}
		n := source.Nodes[i]
		ref := n.Identity.Ref()
		pos, exists := mobileEntryIndex(source, ref.NodeID)
		entry := roster.MobileEntry{Node: ref}
		if exists {
			entry = source.MobileEntries[pos]
		} else if *socket == "" || *url == "" {
			return "", fmt.Errorf("use --wss-socket and --wss-url to set up the mobile entry on %s", n.Name)
		}
		if *socket != "" {
			entry.Socket = *socket
		}
		if *url != "" {
			entry.URL = *url
		}
		if entry.MobileListener.Conflicts(n.Endpoints) {
			return "", errors.New("the mobile entry needs its own socket and URL")
		}
		switch {
		case *noExit:
			entry.Exit = roster.NodeRef{}
		case set["exit"]:
			j := findNode(source, *exit)
			if j < 0 {
				if *exit == "none" {
					return "", errors.New(`unknown exit node "none" (use --no-exit to disable internet forwarding)`)
				}
				return "", fmt.Errorf("unknown exit node %q", *exit)
			}
			if !source.Nodes[j].Functions.Exit {
				return "", fmt.Errorf("%s is not an exit node", source.Nodes[j].Name)
			}
			entry.Exit = source.Nodes[j].Identity.Ref()
		}
		if exists {
			if source.MobileEntries[pos] == entry {
				return "", nil
			}
			source.MobileEntries[pos] = entry
		} else {
			source.MobileEntries = slices.Insert(source.MobileEntries, pos, entry)
		}
		if *noExit {
			return fmt.Sprintf("Disabled internet forwarding for the mobile entry on %s.", n.Name), nil
		}
		if set["exit"] {
			return fmt.Sprintf("Selected %s as the exit for the mobile entry on %s.", mobileNodeName(source, entry.Exit), n.Name), nil
		}
		return fmt.Sprintf("Saved the mobile entry on %s.", n.Name), nil
	})
}

func (c *cli) mobileProfileCommand(ctx context.Context, args []string) int {
	const expected = "Expected mobile profile add NAME --entry NODE, mobile profile export NAME [--server-ip IP] or mobile profile rm NAME"
	if len(args) == 0 {
		return c.usage(expected)
	}
	switch args[0] {
	case "add":
		return c.addMobileProfile(ctx, args[1:])
	case "export":
		return c.exportMobileProfile(ctx, args[1:])
	case "rm":
		if len(args) != 2 {
			return c.usage("Expected mobile profile rm NAME")
		}
		name := args[1]
		if !roster.ValidLabel(name) {
			return c.usage("Invalid profile name. Use a lowercase name like phone.")
		}
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			i, ok := mobileClientIndex(source, name)
			if !ok {
				return "", fmt.Errorf("unknown mobile profile %q", name)
			}
			source.MobileClients = slices.Delete(source.MobileClients, i, i+1)
			return fmt.Sprintf("Removed mobile profile %s.", name), nil
		})
	default:
		return c.usage(expected)
	}
}

type mobileProfileAddFlags struct {
	entry string
}

func (o *mobileProfileAddFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.entry, "entry", "", "node hosting the mobile entry (required)")
}

func (c *cli) addMobileProfile(ctx context.Context, args []string) int {
	flags := commandFlags("mobile profile add")
	var opts mobileProfileAddFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 1 || !validTarget(opts.entry) || flags.NFlag() != 1 {
		return c.usage("Expected mobile profile add NAME --entry NODE")
	}
	entry := &opts.entry
	name := pos[0]
	if !roster.ValidLabel(name) {
		return c.usage("Invalid profile name. Use a lowercase name like phone.")
	}
	return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
		pos, exists := mobileClientIndex(source, name)
		if exists {
			return "", fmt.Errorf("mobile profile %q already exists", name)
		}
		if len(source.MobileClients) >= roster.MaxMobileClients {
			return "", fmt.Errorf("the network already has %d mobile profiles", roster.MaxMobileClients)
		}
		i := findNode(source, *entry)
		if i < 0 {
			return "", fmt.Errorf("unknown entry node %q", *entry)
		}
		n := source.Nodes[i]
		if _, ok := mobileEntryIndex(source, n.Identity.NodeID); !ok {
			return "", fmt.Errorf("configure the mobile entry on %s first", n.Name)
		}
		source.MobileClients = slices.Insert(source.MobileClients, pos, newMobileClient(name, n.Identity.Ref()))
		return fmt.Sprintf("Added mobile profile %s on %s.", name, n.Name), nil
	})
}

func newMobileClient(name string, entry roster.NodeRef) roster.MobileClient {
	client := roster.MobileClient{Name: name, Entry: entry}
	rand.Read(client.Secret[:])
	rand.Read(client.Salt[:])
	return client
}

func mobileClientIndex(s *roster.Source, name string) (int, bool) {
	return slices.BinarySearchFunc(s.MobileClients, name, func(client roster.MobileClient, name string) int {
		return strings.Compare(client.Name, name)
	})
}

func mobileEntryIndex(s *roster.Source, id uint8) (int, bool) {
	return slices.BinarySearchFunc(s.MobileEntries, id, func(entry roster.MobileEntry, id uint8) int {
		return cmp.Compare(entry.Node.NodeID, id)
	})
}

func removeMobileEntry(source *roster.Source, ref roster.NodeRef) []string {
	var removed []string
	if i, ok := mobileEntryIndex(source, ref.NodeID); ok {
		source.MobileEntries = slices.Delete(source.MobileEntries, i, i+1)
		source.MobileClients = slices.DeleteFunc(source.MobileClients, func(client roster.MobileClient) bool {
			if client.Entry == ref {
				removed = append(removed, client.Name)
				return true
			}
			return false
		})
	}
	return removed
}

func mobileNodeName(source *roster.Source, ref roster.NodeRef) string {
	return selectorName(source, roster.Selector{Kind: "node", Node: &ref})
}

func (c *cli) listMobile(ctx context.Context) int {
	entries := []mobileEntrySummaryRow{}
	clients := []mobileProfileSummaryRow{}
	reply, err := c.readAdminSource(ctx, func(_ *admin.Key, _ roster.Service, source *roster.Source) error {
		for _, entry := range source.MobileEntries {
			row := mobileEntrySummaryRow{Node: mobileNodeName(source, entry.Node)}
			if entry.Exit != (roster.NodeRef{}) {
				row.Exit = mobileNodeName(source, entry.Exit)
			}
			entries = append(entries, row)
		}
		for _, client := range source.MobileClients {
			clients = append(clients, mobileProfileSummaryRow{Name: client.Name, Entry: mobileNodeName(source, client.Entry)})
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
			Version  int                       `json:"schema_version"`
			Entries  []mobileEntrySummaryRow   `json:"entries"`
			Profiles []mobileProfileSummaryRow `json:"profiles"`
		}{ctl.Version, entries, clients}, ctl.ExitOK)
	}
	if len(entries) == 0 {
		return c.print("No mobile entries\n")
	}
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "ENTRY\tEXIT")
	for _, row := range entries {
		exit := row.Exit
		if exit == "" {
			exit = "—"
		}
		fmt.Fprintf(table, "%s\t%s\n", row.Node, exit)
	}
	_ = table.Flush()
	if len(clients) != 0 {
		fmt.Fprintln(&out)
		fmt.Fprintln(table, "PROFILE\tENTRY")
		for _, row := range clients {
			fmt.Fprintf(table, "%s\t%s\n", row.Name, row.Entry)
		}
		_ = table.Flush()
	}
	return c.print("%s", out.String())
}
