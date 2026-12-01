package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
)

const dnsUsage = "Expected dns list, dns set NAME NODE or dns rm NAME"

func (c *cli) dns(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.usage(dnsUsage)
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return c.usage("Expected dns list")
		}
		return c.listDNS(ctx)
	case "add":
		return c.usage(`Use "tam dns set NAME NODE"`)
	case "del":
		return c.usage(`Use "tam dns rm NAME"`)
	case "set":
		for _, arg := range args[1:] {
			if arg == "--to" || strings.HasPrefix(arg, "--to=") {
				return c.usage(`Use "tam dns set NAME NODE"`)
			}
		}
		if len(args) != 3 || !validTarget(args[2]) {
			return c.usage("Expected dns set NAME NODE")
		}
		name := strings.TrimSuffix(strings.ToLower(args[1]), ".")
		if !roster.ValidDNSAliasName(name) {
			return c.usage("Use a full DNS name like app.example.net")
		}
		target := args[2]
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			i := findNode(source, target)
			if i < 0 {
				return "", node.ErrUnknownPeer
			}
			n := source.Nodes[i]
			pos, exists := dnsAliasIndex(source, name)
			alias := roster.DNSAlias{Name: name, Node: n.Identity.Ref()}
			if exists {
				if source.DNSAliases[pos] == alias {
					return "", nil
				}
				source.DNSAliases[pos] = alias
			} else {
				if len(source.DNSAliases) >= roster.MaxDNSAliases {
					return "", fmt.Errorf("the network already has %d DNS aliases", roster.MaxDNSAliases)
				}
				source.DNSAliases = slices.Insert(source.DNSAliases, pos, alias)
			}
			return fmt.Sprintf("%s now points to %s.", name, n.Name), nil
		})
	case "rm":
		if len(args) != 2 {
			return c.usage("Expected dns rm NAME")
		}
		name := strings.TrimSuffix(strings.ToLower(args[1]), ".")
		if !roster.ValidDNSAliasName(name) {
			return c.usage("Use a full DNS name like app.example.net")
		}
		return c.change(ctx, func(_ *roster.Service, source *roster.Source) (string, error) {
			i, exists := dnsAliasIndex(source, name)
			if !exists {
				return "", nil
			}
			source.DNSAliases = slices.Delete(source.DNSAliases, i, i+1)
			return fmt.Sprintf("Removed the DNS alias for %s.", name), nil
		})
	default:
		return c.usage(dnsUsage)
	}
}

func dnsAliasIndex(source *roster.Source, name string) (int, bool) {
	return slices.BinarySearchFunc(source.DNSAliases, name, func(alias roster.DNSAlias, name string) int {
		return strings.Compare(alias.Name, name)
	})
}

func (c *cli) listDNS(ctx context.Context) int {
	type row struct {
		Name string `json:"name"`
		Node string `json:"node"`
	}
	rows := []row{}
	reply, err := c.readAdminSource(ctx, func(_ *admin.Key, _ roster.Service, source *roster.Source) error {
		for _, alias := range source.DNSAliases {
			sel := roster.Selector{Kind: "node", Node: &alias.Node}
			rows = append(rows, row{Name: alias.Name, Node: selectorName(source, sel)})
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
			Version int   `json:"schema_version"`
			Aliases []row `json:"aliases"`
		}{ctl.Version, rows}, ctl.ExitOK)
	}
	if len(rows) == 0 {
		return c.print("No DNS aliases\n")
	}
	var out strings.Builder
	table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "NAME\tNODE")
	for _, r := range rows {
		fmt.Fprintf(table, "%s\t%s\n", r.Name, r.Node)
	}
	_ = table.Flush()
	return c.print("%s", out.String())
}
