package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"tam/internal/acl"
	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
)

func (c *cli) allowList(ctx context.Context, args []string) int {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "--admin" || strings.HasPrefix(arg, "--admin=") {
			return c.usage(`"tam allow list" always reads the full policy; use "tam allow local" for local daemon grants`)
		}
		if arg == "--to" || strings.HasPrefix(arg, "--to=") {
			return c.usage(`Use "tam allow list SRC to DST"`)
		}
	}
	switch {
	case len(args) == 0:
		return c.listSource(ctx, "", "")
	case len(args) == 3 && args[1] == "to" && validTarget(args[0]) && validTarget(args[2]):
		return c.listSource(ctx, args[0], args[2])
	default:
		return c.usage("Expected allow list or allow list SRC to DST")
	}
}

func (c *cli) allowLocal(ctx context.Context, args []string) int {
	if len(args) != 0 {
		return c.usage("Expected allow local without arguments")
	}
	response, err := ctl.Call(ctx, c.socket, ctl.Request{Op: ctl.AccessOp}, nil)
	if err != nil {
		return c.failure(err)
	}
	if response.Error != nil {
		return c.report(response.Error)
	}
	if response.Access == nil {
		return c.failure(errors.New("daemon did not return local rights"))
	}
	if c.json {
		return c.emit(response, ctl.ExitOK)
	}
	view := response.Access
	var out strings.Builder
	type grantGroup struct {
		rights roster.Rights
		peers  []string
	}
	for _, direction := range []struct {
		format string
		grants []roster.AccessGrant
	}{{"%s -> local  %s\n", view.Inbound}, {"local -> %s  %s\n", view.Outbound}} {
		byRights := make(map[uint16]int)
		var groups []grantGroup
		for _, grant := range direction.grants {
			group, ok := byRights[grant.Rights]
			if !ok {
				rights, ok := view.GrantRights(grant.Rights)
				if !ok {
					return c.failure(errors.New("daemon returned an invalid grant reference"))
				}
				group = len(groups)
				byRights[grant.Rights] = group
				groups = append(groups, grantGroup{rights: rights})
			}
			groups[group].peers = append(groups[group].peers, peerName(view.Names, grant.NodeID))
		}
		for _, group := range groups {
			fmt.Fprintf(&out, direction.format, strings.Join(group.peers, ", "), describeRights(group.rights))
		}
	}
	if out.Len() == 0 {
		return c.print("No effective local grants\n")
	}
	return c.print("%s", out.String())
}

func peerName(names []roster.Name, id uint8) string {
	for _, name := range names {
		if name.NodeID == id {
			return name.Name
		}
	}
	return fmt.Sprintf("node-%d", id)
}

type sourceRights struct {
	Version   int            `json:"schema_version"`
	Rules     []sourceRule   `json:"rules"`
	Effective *roster.Rights `json:"effective,omitempty"`
}

type sourceRule struct {
	From   string        `json:"from"`
	To     string        `json:"to"`
	Rights roster.Rights `json:"rights"`
}

func (c *cli) listSource(ctx context.Context, from, to string) int {
	result := sourceRights{Version: ctl.Version}
	reply, err := c.readAdminSource(ctx, func(_ *admin.Key, service roster.Service, source *roster.Source) error {
		rules := source.Rules
		if from != "" {
			left, right := findNode(source, from), findNode(source, to)
			if left < 0 || right < 0 {
				return node.ErrUnknownPeer
			}
			a, b := source.Nodes[left].Identity.Ref(), source.Nodes[right].Identity.Ref()
			rules = nil
			for _, rule := range source.Rules {
				if covers(source, rule.Source, a) && covers(source, rule.Destination, b) {
					rules = append(rules, rule)
				}
			}
			policy, err := acl.Compile(service, *source, roster.DefaultLimits())
			if err != nil {
				return err
			}
			view, _ := policy.View(a.NodeID)
			result.Effective = &roster.Rights{}
			for _, grant := range view.Outbound {
				if grant.Node == b {
					*result.Effective = grant.Rights
					break
				}
			}
		}
		for _, rule := range rules {
			result.Rules = append(result.Rules, sourceRule{selectorName(source, rule.Source), selectorName(source, rule.Destination), rule.Rights})
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errNoAdminKey) {
			return c.report(&ctl.Problem{
				Code:    "no_admin_key",
				Message: `No network key is installed on this machine. Run "tam allow local" to view effective local grants.`,
				Exit:    ctl.ExitDenied,
			})
		}
		return c.failure(err)
	}
	if reply.Error != nil {
		return c.report(reply.Error)
	}
	if c.json {
		return c.emit(result, ctl.ExitOK)
	}
	var out strings.Builder
	if result.Effective != nil {
		fmt.Fprintf(&out, "Effective rights: %s\n", describeRights(*result.Effective))
	}
	for _, rule := range result.Rules {
		fmt.Fprintf(&out, "%s -> %s  %s\n", rule.From, rule.To, describeRights(rule.Rights))
	}
	if out.Len() == 0 {
		return c.print("No source rules\n")
	}
	return c.print("%s", out.String())
}

func covers(source *roster.Source, sel roster.Selector, node roster.NodeRef) bool {
	switch sel.Kind {
	case "members":
		return true
	case "node":
		return *sel.Node == node
	case "group":
		idx := groupIndex(source, sel.Group)
		return idx != -1 && slices.Contains(source.Groups[idx].Members, node)
	}
	return false
}

func selectorName(source *roster.Source, sel roster.Selector) string {
	switch sel.Kind {
	case "node":
		return memberName(source, *sel.Node)
	case "members":
		return "@members"
	default:
		return "@" + sel.Group
	}
}

func memberName(source *roster.Source, ref roster.NodeRef) string {
	if i := nodeIndexByID(source, ref.NodeID); i >= 0 && source.Nodes[i].Identity.Ref() == ref {
		return source.Nodes[i].Name
	}
	return ""
}

func describeRights(rights roster.Rights) string {
	var fields []string
	for _, rule := range []struct {
		protocol string
		ports    []roster.Interval
	}{{"tcp", rights.TCP}, {"udp", rights.UDP}} {
		if len(rule.ports) == 0 {
			continue
		}
		var ports []string
		for _, interval := range rule.ports {
			if interval[0] == interval[1] {
				ports = append(ports, fmt.Sprint(interval[0]))
			} else {
				ports = append(ports, fmt.Sprintf("%d-%d", interval[0], interval[1]))
			}
		}
		fields = append(fields, rule.protocol+"="+strings.Join(ports, ","))
	}
	if rights.Echo {
		fields = append(fields, "icmp")
	}
	if rights.Exit {
		fields = append(fields, "exit")
	}
	if rights.Lan {
		fields = append(fields, "lan")
	}
	if len(fields) == 0 {
		return "none"
	}
	return strings.Join(fields, " ")
}
