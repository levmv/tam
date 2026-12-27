package cli

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"tam/internal/ctl"
)

type vpnOnFlags struct {
	exit string
}

func (o *vpnOnFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.exit, "exit", "", "select exit `PEER` and enable VPN atomically")
}

func (c *cli) vpn(ctx context.Context, args []string) int {
	if len(args) != 0 {
		switch args[0] {
		case "on":
			flags := commandFlags("vpn on")
			var opts vpnOnFlags
			opts.register(flags)
			pos, err := parseFlags(flags, args[1:])
			if err != nil {
				return c.flagUsage(flags, err)
			}
			if len(pos) != 0 {
				return c.usage("Expected vpn on [--exit PEER]")
			}
			exitSet := false
			flags.Visit(func(f *flag.Flag) {
				if f.Name == "exit" {
					exitSet = true
				}
			})
			if exitSet && !validTarget(opts.exit) {
				return c.usage("--exit needs a peer name or node ID")
			}
			return c.editVPN(ctx, ctl.Request{Op: ctl.VPNOnOp, Target: opts.exit})
		case "off":
			if len(args) != 1 {
				return c.usage("Expected vpn off")
			}
			return c.editVPN(ctx, ctl.Request{Op: ctl.VPNOffOp})
		case "status":
			if len(args) != 1 {
				return c.usage("Expected vpn status")
			}
		default:
			return c.usage("Expected vpn status, on [--exit PEER] or off")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	r, problem := c.readStatus(ctx)
	if problem != nil {
		return c.report(problem)
	}
	if r.Status.VPN == nil {
		return c.report(&ctl.Problem{Code: "vpn_unavailable", Message: "The daemon did not report VPN status", Exit: ctl.ExitLocal})
	}
	c.addBootGuardIssue(ctx, r.Status)
	if c.json {
		return c.emit(r, ctl.ExitOK)
	}
	var output strings.Builder
	writeVPNStatus(&output, r.Status)
	writeSystemDNSStatus(&output, r.Status.SystemDNS)
	for _, issue := range r.Status.Issues {
		if issue.Component == "vpn" || issue.Component == "policy" || issue.Component == "dns" || issue.Component == "boot" {
			fmt.Fprintln(&output, issue.Message)
		}
	}
	return c.print("%s", output.String())
}

func (c *cli) exitCommand(ctx context.Context, args []string) int {
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "list":
		return c.listExits(ctx)
	case len(args) == 2 && args[0] == "use" && validTarget(args[1]):
		return c.useExit(ctx, args[1])
	default:
		return c.usage("Expected exit [list | use PEER]")
	}
}

type exitOption struct {
	NodeID   uint8  `json:"node_id"`
	Name     string `json:"name,omitempty"`
	Self     bool   `json:"self,omitempty"`
	Selected bool   `json:"selected"`
	IPv6     bool   `json:"ipv6,omitzero"`
	State    string `json:"state"`
	Path     string `json:"path"`
	canVPN   bool
}

func (c *cli) listExits(ctx context.Context) int {
	r, problem := c.readLocalStatus(ctx)
	if problem != nil {
		return c.report(problem)
	}
	s := r.Status
	var names [256]string
	for _, peer := range s.Peers {
		names[peer.ID] = peer.Name
	}
	name := func(id uint8) string { return cmp.Or(names[id], fmt.Sprintf("node-%d", id)) }

	var current *ctl.ExitStatus
	if s.VPN != nil && s.VPN.On && s.VPN.Exit != nil {
		// While full-tunnel VPN is enabled, VPN.Exit carries tunnel reachability
		// (reachable, connecting, unconfirmed, exit_denied) whereas CurrentExit
		// only reports SOCKS proxy permission.
		current = s.VPN.Exit
	} else if s.CurrentExit != nil {
		current = s.CurrentExit
	} else if s.VPN != nil {
		current = s.VPN.Exit
	}
	var selectedID uint8
	var selectedState string
	if current != nil {
		selectedID, selectedState = current.NodeID, current.State
	}

	exits := make([]exitOption, 0, len(s.Peers))
	seenSelected := false
	for _, peer := range s.Peers {
		selected := selectedID != 0 && peer.ID == selectedID
		if peer.Self {
			if !peer.Functions.Exit && !selected {
				continue
			}
			if selected {
				seenSelected = true
			}
			exits = append(exits, exitOption{
				NodeID:   peer.ID,
				Name:     name(peer.ID),
				Self:     true,
				Selected: selected,
				IPv6:     peer.Functions.ExitIPv6,
				State:    "proxy_only",
				Path:     "This machine",
			})
			continue
		}
		if !peer.Functions.Exit && !selected {
			continue
		}
		if selected {
			seenSelected = true
		}
		state := "available"
		if selected {
			state = cmp.Or(selectedState, "selected")
		}
		exits = append(exits, exitOption{
			NodeID:   peer.ID,
			Name:     name(peer.ID),
			Selected: selected,
			IPv6:     peer.Functions.ExitIPv6,
			State:    state,
			Path:     peerPath(peer, name),
			canVPN:   peer.Functions.Exit,
		})
	}
	if selectedID != 0 && !seenSelected && current != nil {
		exits = append(exits, exitOption{
			NodeID:   current.NodeID,
			Name:     cmp.Or(current.Name, fmt.Sprintf("node-%d", current.NodeID)),
			Selected: true,
			State:    cmp.Or(current.State, "unavailable"),
			Path:     "No route",
		})
	}
	if c.json {
		return c.emit(struct {
			Version     int             `json:"schema_version"`
			CurrentExit *ctl.ExitStatus `json:"current_exit,omitempty"`
			Exits       []exitOption    `json:"exits"`
		}{r.Version, current, exits}, ctl.ExitOK)
	}
	if len(exits) == 0 {
		return c.print("No exits available.\n")
	}
	var out strings.Builder
	tw := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  NODE\tSTATUS\tVPN\tPATH")
	for _, opt := range exits {
		mark := " "
		if opt.Selected {
			mark = "*"
		}
		var label string
		switch {
		case opt.Self:
			label = "self (proxy only)"
		case opt.Selected && (opt.State == "ready" || opt.State == "allowed" || opt.State == "available" || opt.State == "selected"):
			label = "selected"
		case opt.Selected:
			label = "selected (" + strings.ReplaceAll(opt.State, "_", " ") + ")"
		default:
			label = strings.ReplaceAll(opt.State, "_", " ")
		}
		vpn := "—"
		if opt.canVPN {
			vpn = "IPv4"
			if opt.IPv6 {
				vpn = "IPv4 + IPv6"
			}
		}
		fmt.Fprintf(tw, "%s %s\t%s\t%s\t%s\n", mark, opt.Name, label, vpn, opt.Path)
	}
	_ = tw.Flush()
	return c.print("%s", out.String())
}

func writeVPNStatus(output *strings.Builder, s *ctl.Status) {
	if s.VPN == nil {
		return
	}
	mode := "off"
	if s.VPN.On {
		mode = "on"
	}
	fmt.Fprintf(output, "vpn: %s", mode)
	if s.VPN.Applying {
		fmt.Fprint(output, " (applying)")
	}
	if exit := s.VPN.Exit; exit != nil {
		fmt.Fprintf(output, ", exit %s", cmp.Or(exit.Name, fmt.Sprintf("node-%d", exit.NodeID)))
		if exit.State != "" {
			fmt.Fprintf(output, " (%s)", strings.ReplaceAll(exit.State, "_", " "))
		}
	}
	fmt.Fprintln(output)
	if s.VPN.On {
		if s.VPN.IPv6 && s.VPN.Exit != nil {
			fmt.Fprintf(output, "public IPv6: via %s\n", cmp.Or(s.VPN.Exit.Name, fmt.Sprintf("node-%d", s.VPN.Exit.NodeID)))
		} else {
			fmt.Fprintln(output, "public IPv6: blocked")
		}
	}
}
