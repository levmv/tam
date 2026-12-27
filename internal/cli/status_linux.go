package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/storage"
)

// statusCommand shows this machine's local mesh state without unlocking the
// network key or querying remote peers. Full roster inspection lives in
// "tam network" and "tam node show NODE".
func (c *cli) statusCommand(ctx context.Context, args []string) int {
	if len(args) != 0 {
		if slices.Contains(args, "--verbose") {
			return c.usage("status does not accept --verbose (use --json for daemon counters or tam network for full details)")
		}
		return c.usage("status takes no arguments (use tam node show NODE for a node card or tam network for the full network)")
	}
	live, problem := c.readLocalStatus(ctx)
	if problem != nil {
		return c.report(problem)
	}
	c.addBootGuardIssue(ctx, live.Status)
	if c.json {
		return c.emit(live, ctl.ExitOK)
	}
	return c.print("%s", renderLocalStatus(live.Status, terminalColor(c.out)))
}

// Query the service manager only for the local status shown to the user.
// Admin commands may read several intermediate snapshots while paths settle.
func (c *cli) addBootGuardIssue(ctx context.Context, status *ctl.Status) {
	if c.socket == ctl.DefaultSocket {
		if issue := bootGuardIssue(ctx); issue != nil {
			status.Issues = append(status.Issues, *issue)
		}
	}
}

func (c *cli) readLocalStatus(ctx context.Context) (ctl.Response, *ctl.Problem) {
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	live, problem := c.readStatus(deadline)
	if problem != nil {
		if c.socket == ctl.DefaultSocket && problem.Code == "unavailable" && localJoinPending(defaultStateDir) {
			problem.Code = "join_pending"
			problem.Message = "The invitation is saved. The tam service is stopped until this node receives its first roster. Run tam join as root to continue."
		}
		return ctl.Response{}, problem
	}
	return live, nil
}

func localJoinPending(dir string) bool {
	files, err := storage.OpenOS(dir)
	if err != nil {
		return false
	}
	defer files.Close()
	setup, err := inspectServiceSetup(files)
	return err == nil && setup == setupJoining
}

func terminalColor(out io.Writer) bool {
	file, ok := out.(*os.File)
	if !ok || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS)
	return err == nil
}

func styleHeading(text string, color bool) string {
	if color {
		return "\x1b[1m" + text + "\x1b[0m"
	}
	return text
}

func renderLocalStatus(s *ctl.Status, color bool) string {
	var local ctl.Peer
	var names, notes [256]string
	var showNotes bool
	for _, peer := range s.Peers {
		names[peer.ID] = peer.Name
		if peer.Self {
			local = peer
		}
		notes[peer.ID] = localPeerNote(peer)
		showNotes = showNotes || notes[peer.ID] != ""
	}
	name := func(id uint8) string { return cmp.Or(names[id], fmt.Sprintf("node-%d", id)) }
	heading := func(text string) string { return styleHeading(text, color) }

	var out strings.Builder
	fmt.Fprintf(&out, "%s  ·  Mesh %s\n", heading(cmp.Or(local.Name, "This machine")), meshState(s))
	details := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
	if local.IPv4.IsValid() && local.IPv6.IsValid() {
		fmt.Fprintf(details, "  Addresses\t%s  ·  %s\n", local.IPv4, local.IPv6)
	}
	if roles := nodeRoles(local.Functions); len(roles) != 0 {
		fmt.Fprintln(details, "  Roles\t"+strings.Join(roles, ", "))
	}
	if vpn := s.VPN; vpn != nil {
		mode := "Off"
		if vpn.On {
			mode = "On"
		}
		if vpn.Applying {
			mode += " · applying"
		}
		if vpn.Exit != nil {
			mode += " · exit " + cmp.Or(vpn.Exit.Name, fmt.Sprintf("node-%d", vpn.Exit.NodeID))
			if vpn.Exit.State != "" {
				mode += " (" + strings.ReplaceAll(vpn.Exit.State, "_", " ") + ")"
			}
		}
		fmt.Fprintln(details, "  VPN\t"+mode)
	}
	if s.SystemDNS != "" && s.SystemDNS != "ready" {
		fmt.Fprintln(details, "  DNS\t"+strings.ReplaceAll(s.SystemDNS, "_", " "))
	}
	accepted := shortRevision(s.Accepted)
	if s.Accepted.Version == 0 {
		accepted = "Waiting for configuration"
	}
	if s.PolicyPending || s.Target != s.Accepted {
		accepted += " · applying " + shortRevision(s.Target)
	}
	fmt.Fprintln(details, "  Roster\t"+accepted)
	if rate := s.ExitBandwidth; rate != nil && rate.EffectiveMbps != 0 {
		fmt.Fprintf(details, "  Exit limit\t%d Mbps\n", rate.EffectiveMbps)
	}
	_ = details.Flush()

	if len(s.Peers) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("Peers"))
		table := tabwriter.NewWriter(&out, 0, 4, 2, ' ', 0)
		fmt.Fprint(table, "    NODE\tPATH\tROLES")
		if showNotes {
			fmt.Fprint(table, "\tSTATUS")
		}
		fmt.Fprintln(table)
		for _, peer := range s.Peers {
			fmt.Fprintf(table, "  %s %s\t%s\t%s", peerMark(peer), name(peer.ID), peerPath(peer, name),
				cmp.Or(strings.Join(nodeRoles(peer.Functions), ", "), "—"))
			if showNotes {
				fmt.Fprintf(table, "\t%s", notes[peer.ID])
			}
			fmt.Fprintln(table)
		}
		_ = table.Flush()
	}

	if len(s.IPv4Routes) != 0 {
		fmt.Fprintf(&out, "\n%s\n", heading("IPv4 routes"))
		writeIPv4Routes(&out, s.IPv4Routes, "  ")
	}
	writeAttentionSection(&out, s, name, color)
	return out.String()
}

func writeAttentionSection(out *strings.Builder, s *ctl.Status, name func(uint8) string, color bool) {
	if len(s.Issues) == 0 && len(s.Branches) == 0 && s.Overflow == nil && len(s.ExitRejections) == 0 {
		return
	}
	fmt.Fprintf(out, "\n%s\n", styleHeading("Attention", color))
	writeStatusIssues(out, s.Issues)
	for _, branch := range s.Branches {
		fmt.Fprintf(out, "Conflicting roster branch %s\n", shortRevision(branch))
	}
	if s.Overflow != nil {
		fmt.Fprintf(out, "Roster branch beyond the limit %s\n", shortRevision(*s.Overflow))
	}
	for _, rejected := range s.ExitRejections {
		fmt.Fprintf(out, "Exit quota for %s · %s · %d packets rejected\n",
			name(rejected.NodeID), strings.ReplaceAll(rejected.Reason, "_", " "), rejected.Packets)
	}
}

func peerHasRoute(p ctl.Peer) bool {
	return p.NextHop != 0 || p.UsableLinks != 0
}

func peerMark(p ctl.Peer) string {
	switch {
	case p.Self:
		return " "
	case peerHasRoute(p):
		return "●"
	default:
		return "○"
	}
}

func peerPath(p ctl.Peer, name func(uint8) string) string {
	switch {
	case p.Self:
		return "This machine"
	case p.NextHop != 0 && p.NextHop != p.ID:
		return "via " + name(p.NextHop)
	case peerHasRoute(p):
		return "Direct"
	default:
		return "No route"
	}
}

func localPeerNote(p ctl.Peer) string {
	if p.Self || peerHasRoute(p) || p.LastSeenMS == nil {
		return ""
	}
	return formatLastSeen(*p.LastSeenMS)
}

func formatLastSeen(ms int64) string {
	age := time.Duration(ms) * time.Millisecond
	switch {
	case age < time.Second:
		return "Last reply <1s ago"
	case age >= 24*time.Hour:
		return fmt.Sprintf("Last reply %dd ago", age/(24*time.Hour))
	case age >= time.Hour:
		return fmt.Sprintf("Last reply %dh ago", age/time.Hour)
	case age >= time.Minute:
		return fmt.Sprintf("Last reply %dm ago", age/time.Minute)
	default:
		return fmt.Sprintf("Last reply %ds ago", age/time.Second)
	}
}

func groupNames(groups []string) string {
	if len(groups) == 0 {
		return ""
	}
	return "@" + strings.Join(groups, ", @")
}

func nodeRoles(functions roster.Functions) []string {
	var roles []string
	if functions.Relay {
		roles = append(roles, "relay")
	}
	if functions.Exit {
		roles = append(roles, "exit")
	}
	if functions.Lan {
		roles = append(roles, "lan")
	}
	return roles
}
