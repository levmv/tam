package cli

import (
	"flag"
	"fmt"
	"strings"
	"text/tabwriter"
)

type boolFlag interface {
	IsBoolFlag() bool
}

// parseFlags extracts flags registered in fs from any position in args while
// preserving the relative order of positional arguments. Everything after "--"
// is treated as positional. Unknown flags are passed to fs.Parse so it reports
// the error.
func parseFlags(fs *flag.FlagSet, args []string) ([]string, error) {
	flagArgs := make([]string, 0, len(args))
	posArgs := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			posArgs = append(posArgs, arg)
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		if name == "" || name[0] == '-' || name[0] == '=' {
			flagArgs = append(flagArgs, arg)
			continue
		}
		name, _, hasValue := strings.Cut(name, "=")
		f := fs.Lookup(name)
		if f == nil {
			flagArgs = append(flagArgs, arg)
			continue
		}
		flagArgs = append(flagArgs, arg)
		if hasValue {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return nil, err
	}
	posArgs = append(posArgs, fs.Args()...)
	return posArgs, nil
}

// flagUsage turns a FlagSet parse error into a direct CLI error instead of
// swallowing the failing flag behind a generic positional-argument hint.
func (c *cli) flagUsage(fs *flag.FlagSet, err error) int {
	msg := formatFlagError(err)
	if name := fs.Name(); name != "" {
		msg = fmt.Sprintf(`%s. Run "tam help %s" for options.`, msg, name)
	}
	return c.usage(msg)
}

func formatFlagError(err error) string {
	text := err.Error()
	if name, ok := strings.CutPrefix(text, "flag provided but not defined: -"); ok {
		return "Unknown flag --" + name
	}
	if name, ok := strings.CutPrefix(text, "flag needs an argument: -"); ok {
		return "Flag --" + name + " requires a value"
	}
	if rest, ok := strings.CutPrefix(text, "invalid value "); ok {
		return "Invalid value " + strings.Replace(rest, " for flag -", " for --", 1)
	}
	if rest, ok := strings.CutPrefix(text, "invalid boolean value "); ok {
		return "Invalid boolean value " + strings.Replace(rest, " for -", " for --", 1)
	}
	return text
}

// hasHelpFlag reports whether args asks for help. For ssh, help flags are only
// recognized before the remote target so remote commands can use --help freely.
func hasHelpFlag(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "ssh" {
		if len(args) == 2 && isHelpToken(args[1]) {
			return true
		}
		return len(args) == 3 && args[1] == "--batch" && isHelpToken(args[2])
	}
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if isHelpToken(arg) {
			return true
		}
	}
	return false
}

func isHelpToken(arg string) bool {
	return arg == "-h" || arg == "--help"
}

type flagGroup struct {
	title string
	names []string
}

type helpDoc struct {
	path        string
	scope       string // local, admin, setup, system, mixed
	summary     string
	usage       []string
	description string
	subcommands []subcommandSummary
	flags       func(*flag.FlagSet)
	flagGroups  []flagGroup
	scriptNote  string
	examples    []string
}

type subcommandSummary struct {
	name    string
	summary string
}

const shortUsage = `tam — personal L3 overlay mesh network

Daily / Local (no network key required):
  status       Show this machine's mesh, VPN, routes and visible peers
  ssh          Connect to a mesh node with system ssh
  ping         Measure end-to-end RTT and path to a peer
  check        Diagnose local setup, routes, transport candidates or TCP port
  vpn          Control full-tunnel VPN (status, on, off)
  exit         List available exits or select the default exit
  route        Manage local explicit IPv4 routes (list, set, rm)
  node list    List nodes and mesh IP addresses visible locally
  allow local  Show effective access grants applied on this machine

Network Administration (requires network key):
  network      Full network dashboard with nodes, groups, services and health
  invite       Approve a join request for a new node
  node         Inspect, edit, replace, rotate-envelope or remove nodes
  group        Manage groups and group members
  allow        Manage access rules (add, rm, list)
  dns          Manage custom DNS aliases
  mobile       Manage mobile Trojan/WSS entries and sing-box profiles
  roster       Export, import or resolve conflicting roster branches
  admin        Manage the encrypted network key and local unlock session

Setup:
  init         Create a new network and initialize this machine
  join         Join an existing network
  install      Install or update the binary and service files (root)

Run "tam help [COMMAND...]" or "tam COMMAND --help" for detailed syntax and flags.
Run "tam help system" for daemon and boot-guard commands.`

const fullUsage = shortUsage + `

Global Options:
  --json             Emit machine-readable JSON output
  --socket PATH      Control socket path (default /run/tam/control.sock)
  --password-fd FD   Read the network key password from file descriptor FD (>= 3)
  --version          Print build version and exit`

const systemHelp = `System commands (normally started by systemd or OpenRC):

  tam daemon [FLAGS]       Run the tam mesh daemon
  tam boot-guard [FLAGS]   Install early nftables protection before network startup

Run "tam daemon --help" or "tam boot-guard --help" for full flag details.`

func helpRegistry() map[string]helpDoc {
	return map[string]helpDoc{
		"status": {
			path:        "status",
			scope:       "local",
			summary:     "Show this machine's mesh, VPN, routes and visible peers",
			usage:       []string{"tam status"},
			description: "Reads a local snapshot from the daemon without prompting for the network key or sending network packets. Shows this machine's addresses, VPN and DNS state, local IPv4 routes, visible peers with live paths, and any local issues.",
			scriptNote:  "With --json, returns the daemon status object including boot epoch, packet counters, peers, VPN state and issues.",
			examples:    []string{"tam status", "tam status --json"},
		},
		"network": {
			path:        "network",
			scope:       "admin",
			summary:     "Full network dashboard with nodes, groups, services and live health",
			usage:       []string{"tam network"},
			description: "Unlocks the network key to display all nodes in the signed roster (including nodes hidden from this machine), mesh subnets, active paths and relay connectivity from accepted LSAs, roles, configured transports, groups, mobile entries, DNS aliases and rule counts. Automatically polls reachable peers in parallel for remote daemon issues and default-route interface traffic.",
			scriptNote:  "With --json, emits one complete network snapshot object. Unreachable peers are skipped without waiting.",
			examples:    []string{"tam network", "tam network --json"},
		},
		"ssh": {
			path:        "ssh",
			scope:       "local",
			summary:     "Connect to a mesh node with system ssh",
			usage:       []string{"tam ssh [--batch] [USER@]PEER [COMMAND [ARG...]]"},
			description: "Resolves PEER from the local daemon's directory, verifies the local mesh route, and execs the system ssh client bound to this machine's mesh IP while keeping <peer>.tam for SSH config and known_hosts.",
			flags: func(fs *flag.FlagSet) {
				fs.Bool("batch", false, "non-interactive SSH mode (BatchMode=yes, timeouts, no TTY)")
			},
			scriptNote: "All arguments after PEER (including --help and --json) are passed verbatim to ssh. Does not support --json.",
			examples:   []string{"tam ssh home", "tam ssh root@edge-1 uptime", "tam ssh --batch home systemctl status nginx"},
		},
		"ping": {
			path:        "ping",
			scope:       "local",
			summary:     "Measure end-to-end RTT and path to a peer",
			usage:       []string{"tam ping PEER [FLAGS]"},
			description: "Sends encrypted end-to-end ECHO control frames to PEER and reports RTT, session/budget wait, and observed first hops and transports in both directions.",
			flags:       registerPingFlags,
			scriptNote:  "With --json, emits a newline-delimited stream (NDJSON) of start, reply/timeout/path_change and summary events.",
			examples:    []string{"tam ping home --count 4", "tam ping edge-1 --size 1280 --count 5"},
		},
		"check": {
			path:        "check",
			scope:       "local",
			summary:     "Diagnose local setup, paths, transport candidates or a TCP port",
			usage:       []string{"tam check [PEER] [FLAGS]"},
			description: "Without PEER, checks local daemon readiness and system DNS. With PEER, probes short and full ECHO, inspects transport candidates, and traces forward and return paths. With --tcp PORT, checks access rights and tests TCP connect over mesh IPv4 and IPv6.",
			flags:       registerCheckFlags,
			scriptNote:  "Without PEER, returns 1 for local problems or 5 if only automatic system DNS failed. Manual, disabled and pending DNS states alone return 0. With PEER, returns 0 on success, 5 on partial success (e.g. route changed or one address family failed), 3 if denied by policy, 4 on network failure.",
			examples:    []string{"tam check", "tam check home", "tam check home --tcp 3000"},
		},
		"vpn": {
			path:        "vpn",
			scope:       "local",
			summary:     "Control full-tunnel VPN mode",
			usage:       []string{"tam vpn [status | on [--exit PEER] | off]"},
			description: "Manages the local full-tunnel VPN mode independently of the mesh, .tam DNS and explicit IPv4 routes. Without a subcommand, displays VPN status.",
			subcommands: []subcommandSummary{
				{"status", "Show current VPN mode, selected exit and DNS status"},
				{"on", "Enable full-tunnel VPN (optionally selecting an exit atomically)"},
				{"off", "Disable full-tunnel VPN while keeping mesh and explicit routes"},
			},
			scriptNote: "tam vpn status --json emits schema_version 1 status used by the GNOME Quick Settings extension.",
			examples:   []string{"tam vpn", "tam vpn on --exit exit-1", "tam vpn off"},
		},
		"vpn status": {
			path:        "vpn status",
			scope:       "local",
			summary:     "Show current VPN mode, selected exit and DNS status",
			usage:       []string{"tam vpn status", "tam vpn"},
			description: "Displays whether full-tunnel VPN is on or off, the selected exit and its reachability, and any VPN or system DNS issues.",
			scriptNote:  "With --json, returns the schema_version 1 ctl status response.",
		},
		"vpn on": {
			path:        "vpn on",
			scope:       "local",
			summary:     "Enable full-tunnel VPN",
			usage:       []string{"tam vpn on [--exit PEER]"},
			description: "Enables full-tunnel VPN (blocking direct internet egress; tunnels IPv4 and, when the selected exit enables --exit-ipv6, public IPv6). When --exit PEER is given, validates the exit before applying so an invalid, self or denied exit leaves the local proxy exit unchanged.",
			flags:       registerVPNOnFlags,
			scriptNote:  "Exit code 0 confirms routing, firewall and automatic system DNS setup (in manual or --no-system-dns mode, system DNS is not configured or verified); exit code 5 means VPN and the selected exit were applied locally, but automatic system DNS setup is incomplete (see tam vpn status). Safe to repeat.",
			examples:    []string{"tam vpn on", "tam vpn on --exit exit-1"},
		},
		"vpn off": {
			path:        "vpn off",
			scope:       "local",
			summary:     "Disable full-tunnel VPN",
			usage:       []string{"tam vpn off"},
			description: "Disables full-tunnel VPN and restores direct internet routing and external DNS while preserving mesh, .tam DNS and explicit routes. Existing VPN TCP connections are retained for up to 15 minutes for resumption on the same exit.",
			scriptNote:  "Safe to repeat; disables VPN routing even when the exit or systemd-resolved is unavailable (returns exit code 5 if automatic system DNS cleanup did not complete).",
		},
		"exit": {
			path:        "exit",
			scope:       "local",
			summary:     "List available exits or select the default exit",
			usage:       []string{"tam exit [list | use PEER]"},
			description: "Manages this machine's default exit node for both full-tunnel VPN and the local SOCKS5/HTTP proxy on 127.0.0.1:1080. Without a subcommand, lists available exits.",
			subcommands: []subcommandSummary{
				{"list", "List exits permitted to this machine and their status"},
				{"use", "Select the default exit node for VPN and local proxy"},
			},
			examples: []string{"tam exit", "tam exit list", "tam exit use exit-1"},
		},
		"exit list": {
			path:        "exit list",
			scope:       "local",
			summary:     "List exits permitted to this machine and their status",
			usage:       []string{"tam exit list", "tam exit"},
			description: "Shows all nodes to which this machine holds an active exit grant (plus this machine itself for local proxy-only use if exit is enabled), distinguishing selection, permission and live mesh path.",
			scriptNote:  "With --json, returns current_exit and the exits array.",
		},
		"exit use": {
			path:        "exit use",
			scope:       "local",
			summary:     "Select the default exit node for VPN and local proxy",
			usage:       []string{"tam exit use PEER"},
			description: "Sets PEER as this machine's default exit for both full-tunnel VPN and unauthenticated requests to the local SOCKS5/HTTP proxy. Switching exits while VPN is on resets external connections through the old exit.",
			examples:    []string{"tam exit use exit-1"},
		},
		"route": {
			path:        "route",
			scope:       "local",
			summary:     "Manage local explicit IPv4 routes",
			usage:       []string{"tam route <list | set PREFIX via PEER | rm PREFIX>"},
			description: "Manages explicit local IPv4 CIDR routes sent through a pinned exit node without changing the host's default route. Local to this machine; does not edit the signed roster.",
			subcommands: []subcommandSummary{
				{"list", "List configured local IPv4 routes and their state"},
				{"set", "Add or update an explicit IPv4 route through a permitted exit"},
				{"rm", "Remove an explicit IPv4 route"},
			},
			examples: []string{"tam route list", "tam route set 93.184.216.0/24 via exit-1", "tam route rm 93.184.216.0/24"},
		},
		"route list": {
			path:        "route list",
			scope:       "local",
			summary:     "List configured local IPv4 routes",
			usage:       []string{"tam route list"},
			description: "Shows all explicit IPv4 prefixes configured on this machine, their pinned exit node and current state (ready, applying, exit denied).",
		},
		"route set": {
			path:        "route set",
			scope:       "local",
			summary:     "Add or update a local explicit IPv4 route",
			usage:       []string{"tam route set PREFIX via PEER"},
			description: "Routes public IPv4 prefix PREFIX through permitted exit PEER (pinned to PEER's current key). Repeating set for an existing PREFIX updates its exit and clears affected connections.",
			scriptNote:  "Idempotent when PREFIX already uses the same exit identity. Changing exits breaks existing connections to PREFIX.",
			examples:    []string{"tam route set 93.184.216.0/24 via exit-1"},
		},
		"route rm": {
			path:        "route rm",
			scope:       "local",
			summary:     "Remove a local explicit IPv4 route",
			usage:       []string{"tam route rm PREFIX"},
			description: "Removes the explicit route for PREFIX and returns traffic for it to the current VPN default (if VPN is on) or normal host routing (if VPN is off).",
			examples:    []string{"tam route rm 93.184.216.0/24"},
		},
		"init": {
			path:        "init",
			scope:       "setup",
			summary:     "Create a new network and initialize this machine",
			usage:       []string{"tam init [FLAGS]"},
			description: "Generates a new network key (protected by a password in ~/.tam/admin.key), creates the first node and revision 1 of the signed roster with default @trusted and @exits groups, and prepares local state in --state-dir.",
			flags:       registerInitFlags,
			flagGroups: []flagGroup{
				{"Initialization", []string{"name", "restricted", "ipv4", "ipv6", "state-dir"}},
				{"Roles", []string{"relay", "exit", "exit-ipv6", "exit-max-mbps", "lan"}},
				{"Relays & Transports", []string{"relays", "all-relays", "no-relays", "addr", "no-addr", "tcp", "tcp-addr", "no-tcp", "wss-socket", "wss-url", "wss-url-file", "no-wss"}},
			},
			scriptNote: "Use --password-fd FD for non-interactive password input. Safe to resume if interrupted before completion.",
			examples:   []string{"sudo tam init --name laptop", "sudo tam init --name hub --addr 203.0.113.10:41234 --tcp --relay"},
		},
		"join": {
			path:        "join",
			scope:       "setup",
			summary:     "Join an existing tam network",
			usage:       []string{"tam join [FLAGS]"},
			description: "Generates and persists this machine's node key, prints a signed join request, accepts the administrator's invitation (automatically over UDP when reachable, or pasted/read from file or stdin), and fetches the signed roster.",
			flags:       registerJoinFlags,
			scriptNote:  "Use --prepare to print a public request without waiting, then pass the invitation via --invite-file or stdin. Repeating join reuses the saved key and resumes pending state.",
			examples:    []string{"sudo tam join", "sudo tam join --prepare > req.txt", "sudo tam join --invite-file invite.txt"},
		},
		"invite": {
			path:        "invite",
			scope:       "admin",
			summary:     "Approve a join request for a new node",
			usage:       []string{"tam invite NAME [FLAGS]"},
			description: "Verifies a new node's join request, adds the node to the signed roster, attempts direct UDP delivery if a live request was supplied, and otherwise prints a signed invitation token to paste into tam join. To replace an existing node's keys, use tam node replace NAME.",
			flags:       registerInviteFlags,
			flagGroups: []flagGroup{
				{"Invitation", []string{"request", "request-file", "groups", "trusted", "bootstrap"}},
				{"Roles", []string{"relay", "exit", "exit-ipv6", "exit-max-mbps", "lan"}},
				{"Relays & Transports", []string{"relays", "all-relays", "no-relays", "addr", "no-addr", "tcp", "tcp-addr", "no-tcp", "wss-socket", "wss-url", "wss-url-file", "no-wss"}},
			},
			scriptNote: "May return exit code 5 (partial) after saving the approval if the new node has not yet confirmed receipt. Repeating invite with the same request reissues or checks without creating a new roster revision.",
			examples:   []string{"tam invite edge-1 --relay --tcp", "tam invite exit-1 --exit --groups exits", "tam invite desktop --trusted --request-file req.txt"},
		},
		"install": {
			path:        "install",
			scope:       "setup",
			summary:     "Install or update the tam binary and service files",
			usage:       []string{"sudo tam install"},
			description: "Installs the current binary to /usr/local/bin/tam, installs systemd units (with polkit rules when systemd-resolved is present) or OpenRC service scripts and tun module config, creates the tam user and tam-control group (adding the sudo caller), transfers state ownership, and starts or restarts the tam service.",
			scriptNote:  "Idempotent; safe to run repeatedly for upgrades. Waits until the tam service reports ready.",
			examples:    []string{"sudo ./tam install"},
		},
		"node": {
			path:        "node",
			scope:       "mixed",
			summary:     "List, inspect, edit, replace or remove nodes",
			usage:       []string{"tam node <list | show | set | replace | rotate-envelope | rm> ..."},
			description: "Manages mesh nodes. \"node list\" without --all reads only the local directory; all other subcommands require the network key.",
			subcommands: []subcommandSummary{
				{"list", "List visible nodes locally, or all nodes in the roster (--all)"},
				{"show", "Show detailed node configuration, endpoint names and live health (admin)"},
				{"set", "Update node name, roles, relays or transports in one revision (admin)"},
				{"replace", "Replace an existing node's keys while preserving ID and rights (admin)"},
				{"rotate-envelope", "Rotate a UDP/TCP endpoint's obfuscation secret (admin)"},
				{"rm", "Remove a node and revoke its keys (admin)"},
			},
		},
		"node list": {
			path:        "node list",
			scope:       "mixed",
			summary:     "List nodes and their mesh addresses",
			usage:       []string{"tam node list [--all]"},
			description: "Without --all, lists nodes visible in this machine's local policy (ID, IPv4, IPv6) without prompting for the network key. With --all, unlocks the network key to list every node in the signed roster along with roles and groups.",
			flags:       registerNodeListFlags,
			examples:    []string{"tam node list", "tam node list --all"},
		},
		"node show": {
			path:        "node show",
			scope:       "admin",
			summary:     "Show detailed configuration, endpoints and live health for a node",
			usage:       []string{"tam node show NODE"},
			description: "Displays a complete node card from the signed roster (works even when the node is offline): mesh IPv4/IPv6, roles, exit limit, groups, background relays, all endpoints with exact names (such as udp4, tcp4, wss) for rotate-envelope, mobile entry settings, and—when reachable—live path, accepted LSA links, local transport candidates, remote daemon issues and default-route interface traffic.",
			examples:    []string{"tam node show edge-1", "tam node show home --json"},
		},
		"node set": {
			path:        "node set",
			scope:       "admin",
			summary:     "Update a node's settings in one roster revision",
			usage:       []string{"tam node set NODE [FLAGS]"},
			description: "Updates any combination of node name, roles, exit bandwidth cap, background relay selection and transport endpoints in a single atomic signed roster revision.",
			flags:       registerNodeSetFlags,
			flagGroups: []flagGroup{
				{"General & Relays", []string{"name", "relays", "all-relays", "no-relays"}},
				{"Roles", []string{"relay", "no-relay", "exit", "no-exit", "exit-ipv6", "no-exit-ipv6", "exit-max-mbps", "lan", "no-lan"}},
				{"Transports", []string{"addr", "no-addr", "tcp", "tcp-addr", "no-tcp", "wss-socket", "wss-url", "wss-url-file", "no-wss"}},
			},
			scriptNote: "Idempotent: leaves the roster unchanged if the requested settings already match.",
			examples:   []string{"tam node set exit-1 --exit --exit-max-mbps 40", "tam node set edge-1 --wss-socket /var/lib/tam-wss/mesh.sock --wss-url wss://relay.example.net/_m9f3", "tam node set home --no-lan --no-tcp --no-relays"},
		},
		"node replace": {
			path:        "node replace",
			scope:       "admin",
			summary:     "Replace an existing node's keys",
			usage:       []string{"tam node replace NAME [FLAGS]"},
			description: "Transfers an existing node's NodeID, mesh addresses, groups, rules, DNS aliases and settings to a newly generated join request, revoking the old keys and dropping existing sessions. If the node is a mobile entry, all its mobile profile passwords are rotated. Must be run from a different admin machine than NAME.",
			flags:       registerReplaceFlags,
			flagGroups: []flagGroup{
				{"Replacement", []string{"request", "request-file", "groups", "trusted", "bootstrap"}},
				{"Roles", []string{"relay", "no-relay", "exit", "no-exit", "exit-ipv6", "no-exit-ipv6", "exit-max-mbps", "lan", "no-lan"}},
				{"Relays & Transports", []string{"relays", "all-relays", "no-relays", "addr", "no-addr", "tcp", "tcp-addr", "no-tcp", "wss-socket", "wss-url", "wss-url-file", "no-wss"}},
			},
			scriptNote: "Repeating with the same newly approved request reissues or verifies the invitation without signing another revision.",
			examples:   []string{"tam node replace edge-1 --addr 203.0.113.10", "tam node replace home --request-file new-req.txt"},
		},
		"node rotate-envelope": {
			path:        "node rotate-envelope",
			scope:       "admin",
			summary:     "Rotate a UDP or TCP endpoint's obfuscation secret",
			usage:       []string{"tam node rotate-envelope NODE ENDPOINT"},
			description: "Generates a new envelope secret for the named UDP or TCP endpoint (such as udp4, udp6, tcp4, tcp6) and keeps the previous secret accepted for a 10-minute overlap window. Run \"tam node show NODE\" to see endpoint names.",
			scriptNote:  "Not idempotent: each call generates a fresh secret and evicts the earlier previous secret from the overlap window.",
			examples:    []string{"tam node rotate-envelope edge-1 udp4"},
		},
		"node rm": {
			path:        "node rm",
			scope:       "admin",
			summary:     "Remove a node from the network and revoke its keys",
			usage:       []string{"tam node rm NODE"},
			description: "Removes NODE from the signed roster, revoking its keys and cleaning up direct rules, group memberships, explicit relay lists, DNS aliases and mobile entries referencing it.",
			examples:    []string{"tam node rm old-vps"},
		},
		"group": {
			path:        "group",
			scope:       "admin",
			summary:     "Manage groups and group membership",
			usage:       []string{"tam group <list | create | rm | member> ..."},
			description: "Manages named groups used in access rules. Built-in @members automatically matches all mesh nodes and cannot be edited.",
			subcommands: []subcommandSummary{
				{"list", "List all groups and their members (including empty groups)"},
				{"create", "Create a new group with optional initial members"},
				{"rm", "Delete an unreferenced group"},
				{"member", "Add or remove members of an existing group"},
			},
		},
		"group list": {
			path:        "group list",
			scope:       "admin",
			summary:     "List all groups and their members",
			usage:       []string{"tam group list"},
			description: "Lists every editable group in the signed roster (including empty groups) along with its current member names.",
		},
		"group create": {
			path:        "group create",
			scope:       "admin",
			summary:     "Create a new group",
			usage:       []string{"tam group create GROUP [NODE...]"},
			description: "Creates a new group named GROUP (leading @ optional) with optional initial member nodes. Fails if GROUP already exists.",
			examples:    []string{"tam group create front edge-1 edge-2", "tam group create staging"},
		},
		"group rm": {
			path:        "group rm",
			scope:       "admin",
			summary:     "Delete an unreferenced group",
			usage:       []string{"tam group rm GROUP"},
			description: "Deletes the group GROUP from the roster. Fails if any access rule still references @GROUP. To remove nodes from a group without deleting the group, use \"tam group member rm\".",
			examples:    []string{"tam group rm staging"},
		},
		"group member": {
			path:        "group member",
			scope:       "admin",
			summary:     "Add or remove members of an existing group",
			usage:       []string{"tam group member <add | rm> GROUP NODE..."},
			description: "Adds or removes member nodes in an existing group.",
			subcommands: []subcommandSummary{
				{"add", "Add one or more nodes to an existing group"},
				{"rm", "Remove one or more nodes from a group"},
			},
			examples: []string{"tam group member add exits exit-1", "tam group member rm front edge-2"},
		},
		"group member add": {
			path:        "group member add",
			scope:       "admin",
			summary:     "Add nodes to an existing group",
			usage:       []string{"tam group member add GROUP NODE..."},
			description: "Adds one or more nodes to an existing group GROUP. Fails if GROUP does not exist.",
			examples:    []string{"tam group member add exits exit-1 exit-2"},
		},
		"group member rm": {
			path:        "group member rm",
			scope:       "admin",
			summary:     "Remove nodes from a group",
			usage:       []string{"tam group member rm GROUP NODE..."},
			description: "Removes one or more nodes from GROUP. Removing the last member leaves an empty group.",
			examples:    []string{"tam group member rm front edge-2"},
		},
		"allow": {
			path:        "allow",
			scope:       "mixed",
			summary:     "Manage additive access rules and inspect local grants",
			usage:       []string{"tam allow <add | rm | list | local> ..."},
			description: "Manages directional additive access rules between nodes, @groups and @members. Rules only grant access (there are no deny overrides); removing rights from one rule does not revoke access granted by another rule.",
			subcommands: []subcommandSummary{
				{"add", "Add rights to a directional rule (admin)"},
				{"rm", "Subtract rights from a rule, or remove the whole rule with --all (admin)"},
				{"list", "List all rules, or explain effective rights for SRC to DST (admin)"},
				{"local", "Show effective grants currently applied on this machine (local)"},
			},
		},
		"allow add": {
			path:        "allow add",
			scope:       "admin",
			summary:     "Add rights to a directional rule",
			usage:       []string{"tam allow add SRC to DST [FLAGS]"},
			description: "Adds the specified rights to the rule from SRC to DST (node name, @group or @members). At least one right flag is required.",
			flags:       registerAllowAddFlags,
			examples:    []string{"tam allow add @front to home --tcp 3000,3001", "tam allow add laptop to home --exit --lan"},
		},
		"allow rm": {
			path:        "allow rm",
			scope:       "admin",
			summary:     "Remove rights from a directional rule",
			usage:       []string{"tam allow rm SRC to DST [FLAGS | --all]"},
			description: "Subtracts the specified rights from the exact rule SRC to DST, or deletes the entire rule when --all is given. Reports whether any removed access still remains through another rule or group.",
			flags:       registerAllowRmFlags,
			scriptNote:  "Requires at least one right flag or --all so an empty variable cannot silently wipe a rule.",
			examples:    []string{"tam allow rm @front to home --tcp 3001", "tam allow rm laptop to home --all"},
		},
		"allow list": {
			path:        "allow list",
			scope:       "admin",
			summary:     "List source rules or explain rights between two nodes",
			usage:       []string{"tam allow list", "tam allow list SRC to DST"},
			description: "Without arguments, lists every access rule in the signed roster. With \"SRC to DST\" (two concrete nodes), shows their compiled effective rights and all source rules covering that direction.",
			examples:    []string{"tam allow list", "tam allow list edge-1 to home"},
		},
		"allow local": {
			path:        "allow local",
			scope:       "local",
			summary:     "Show effective grants applied on this machine",
			usage:       []string{"tam allow local"},
			description: "Queries the local daemon for the compiled inbound and outbound grants currently applied on this host without requiring the network key.",
			examples:    []string{"tam allow local"},
		},
		"dns": {
			path:        "dns",
			scope:       "admin",
			summary:     "Manage custom DNS aliases in the signed roster",
			usage:       []string{"tam dns <list | set NAME NODE | rm NAME>"},
			description: "Manages custom DNS names (outside .tam) resolved to a mesh node for itself and peers with TCP access to it.",
			subcommands: []subcommandSummary{
				{"list", "List all custom DNS aliases"},
				{"set", "Create or repoint a custom DNS alias"},
				{"rm", "Remove a custom DNS alias"},
			},
			examples: []string{"tam dns list", "tam dns set app.example.net home", "tam dns rm app.example.net"},
		},
		"dns list": {
			path:        "dns list",
			scope:       "admin",
			summary:     "List all custom DNS aliases",
			usage:       []string{"tam dns list"},
			description: "Displays all custom DNS aliases configured in the signed roster and their target nodes.",
		},
		"dns set": {
			path:        "dns set",
			scope:       "admin",
			summary:     "Create or repoint a custom DNS alias",
			usage:       []string{"tam dns set NAME NODE"},
			description: "Points custom FQDN NAME to NODE. Repeating set with a different NODE updates the alias.",
			examples:    []string{"tam dns set app.example.net home"},
		},
		"dns rm": {
			path:        "dns rm",
			scope:       "admin",
			summary:     "Remove a custom DNS alias",
			usage:       []string{"tam dns rm NAME"},
			description: "Removes the custom DNS alias NAME from the signed roster.",
			examples:    []string{"tam dns rm app.example.net"},
		},
		"mobile": {
			path:        "mobile",
			scope:       "admin",
			summary:     "Manage mobile Trojan/WSS entries and sing-box profiles",
			usage:       []string{"tam mobile <list | entry ... | profile ...>"},
			description: "Configures mobile Trojan/WSS entry listeners behind a TLS reverse proxy and client profiles exported for sing-box.",
			subcommands: []subcommandSummary{
				{"list", "List all mobile entries and profiles"},
				{"entry", "Configure or remove a node's mobile entry listener"},
				{"profile", "Add, update, export or remove mobile client profiles"},
			},
		},
		"mobile list": {
			path:        "mobile list",
			scope:       "admin",
			summary:     "List all mobile entries and client profiles",
			usage:       []string{"tam mobile list"},
			description: "Lists every configured mobile entry, followed by all client profiles with their entry, selected exit, and mesh access.",
		},
		"mobile entry": {
			path:        "mobile entry",
			scope:       "admin",
			summary:     "Configure or remove a mobile entry listener",
			usage:       []string{"tam mobile entry <set NODE [FLAGS] | rm NODE>"},
			description: "Manages mobile Trojan/WSS entry listeners on mesh nodes.",
			subcommands: []subcommandSummary{
				{"set", "Create or update a mobile entry on NODE"},
				{"rm", "Remove a mobile entry AND all of its client profiles"},
			},
		},
		"mobile entry set": {
			path:        "mobile entry set",
			scope:       "admin",
			summary:     "Create or update a mobile entry on a node",
			usage:       []string{"tam mobile entry set NODE [FLAGS]"},
			description: "Creates or updates the Trojan/WSS mobile entry listener on NODE. --wss-socket and --wss-url are required only when creating the entry; later edits can change either one. Internet exits and mesh access are configured per profile with mobile profile add/set.",
			flags:       registerMobileEntryFlags,
			examples:    []string{"tam mobile entry set edge-1 --wss-socket /var/lib/tam-wss/mobile.sock --wss-url wss://entry.example.net/_tam-mobile"},
		},
		"mobile entry rm": {
			path:        "mobile entry rm",
			scope:       "admin",
			summary:     "Remove a mobile entry and all its profiles",
			usage:       []string{"tam mobile entry rm NODE"},
			description: "Removes the mobile entry on NODE and deletes ALL mobile client profiles attached to that entry.",
			examples:    []string{"tam mobile entry rm edge-1"},
		},
		"mobile profile": {
			path:        "mobile profile",
			scope:       "admin",
			summary:     "Add, update, export or remove mobile client profiles",
			usage:       []string{"tam mobile profile <add | set | export | rm> ..."},
			description: "Manages mobile Trojan/WSS client profiles and their per-profile internet exit and mesh TCP access.",
			subcommands: []subcommandSummary{
				{"add", "Create a mobile client profile on an existing entry"},
				{"set", "Update a mobile profile's exit or mesh access without rotating its secret"},
				{"export", "Print a sing-box JSON config or trojan:// URI to stdout"},
				{"rm", "Remove a mobile client profile and revoke its password"},
			},
		},
		"mobile profile add": {
			path:        "mobile profile add",
			scope:       "admin",
			summary:     "Create a mobile client profile",
			usage:       []string{"tam mobile profile add NAME --entry NODE [--exit NODE] [--mesh]"},
			description: "Creates a new mobile profile NAME with a unique secret attached to the mobile entry on NODE. Specify --exit NODE for internet egress, --mesh for the entry's outbound TCP grants and .tam DNS, or both.",
			flags:       registerMobileProfileAddFlags,
			examples:    []string{"tam mobile profile add phone --entry edge-1 --exit exit-1 --mesh", "tam mobile profile add friend --entry edge-1 --exit exit-1", "tam mobile profile add home-only --entry edge-1 --mesh"},
		},
		"mobile profile set": {
			path:        "mobile profile set",
			scope:       "admin",
			summary:     "Update a mobile profile's exit or mesh access",
			usage:       []string{"tam mobile profile set NAME [--exit NODE | --no-exit] [--mesh | --no-mesh]"},
			description: "Updates a mobile profile's internet exit or mesh access without rotating its secret or requiring re-export. Switching or disabling the exit closes active internet streams through the previous exit; disabling --mesh closes active mesh streams. Disabling both puts the profile on pause until re-enabled.",
			flags:       registerMobileProfileSetFlags,
			examples:    []string{"tam mobile profile set phone --exit exit-2", "tam mobile profile set phone --no-exit", "tam mobile profile set friend --no-mesh"},
		},
		"mobile profile export": {
			path:        "mobile profile export",
			scope:       "admin",
			summary:     "Export a mobile profile to stdout",
			usage:       []string{"tam mobile profile export NAME [--format sing-box|uri] [--server-ip IP]"},
			description: "Writes either a complete sing-box JSON configuration (default) or a standard trojan:// WebSocket share URI (--format uri) containing the profile's password directly to stdout. Generic trojan:// clients do not receive tam's .tam DNS routing and should use DoH or TCP DNS. Changing the profile's exit or mesh access later does not require re-exporting.",
			flags:       registerMobileExportFlags,
			scriptNote:  "Writes raw sing-box JSON or a single trojan:// URI line to stdout (not wrapped in a ctl envelope). Handle output as a secret.",
			examples:    []string{"tam mobile profile export phone > phone.json", "tam mobile profile export friend --format uri"},
		},
		"mobile profile rm": {
			path:        "mobile profile rm",
			scope:       "admin",
			summary:     "Remove a mobile client profile",
			usage:       []string{"tam mobile profile rm NAME"},
			description: "Removes profile NAME from the roster and revokes its password on the entry node.",
			examples:    []string{"tam mobile profile rm phone"},
		},
		"roster": {
			path:        "roster",
			scope:       "mixed",
			summary:     "Export, import or resolve roster revisions",
			usage:       []string{"tam roster <export | import | resolve>"},
			description: "Transfers signed roster bundles out-of-band (without needing the network key) or resolves conflicting roster branches created by concurrent admins.",
			subcommands: []subcommandSummary{
				{"export", "Write the signed roster and history bundle to stdout (local)"},
				{"import", "Verify and apply a signed roster bundle from stdin (local)"},
				{"resolve", "Inspect or resolve conflicting roster branches (admin)"},
			},
		},
		"roster export": {
			path:        "roster export",
			scope:       "local",
			summary:     "Export the signed roster and history bundle to stdout",
			usage:       []string{"tam roster export > bundle"},
			description: "Writes a consistent binary bundle containing the installed signed roster, verified history headers and any conflicting branch bodies to stdout. Private sections remain encrypted; node secrets and admin keys are excluded.",
			scriptNote:  "Writes raw binary bundle bytes to stdout (ignores --json).",
			examples:    []string{"tam roster export | ssh edge-2 sudo -n tam roster import"},
		},
		"roster import": {
			path:        "roster import",
			scope:       "local",
			summary:     "Import a signed roster bundle from stdin",
			usage:       []string{"tam roster import < bundle"},
			description: "Reads a roster export bundle from stdin, verifies signatures, network identity and history, and applies it through the same path as mesh updates.",
			examples:    []string{"tam roster import < roster.bundle"},
		},
		"roster resolve": {
			path:        "roster resolve",
			scope:       "admin",
			summary:     "Inspect or resolve conflicting roster branches",
			usage:       []string{"tam roster resolve [--use HASH --expect CONFLICT]"},
			description: "Without flags, decrypts conflicting branch sources, displays their differences against the installed revision, and prints a conflict fingerprint. With --use HASH --expect CONFLICT, recompiles views from the chosen source and publishes a merge revision covering all known branch tips.",
			flags:       registerResolveFlags,
			examples:    []string{"tam roster resolve", "tam roster resolve --use <hash> --expect <conflict>"},
		},
		"admin": {
			path:        "admin",
			scope:       "admin",
			summary:     "Manage the encrypted network key and unlock session",
			usage:       []string{"tam admin <export | import | status | unlock | lock>"},
			description: "Manages the local encrypted network key (~/.tam/admin.key) and the in-memory unlock helper session (4h default TTL).",
			subcommands: []subcommandSummary{
				{"export", "Write the encrypted admin.key to stdout"},
				{"import", "Verify and install an encrypted admin.key from stdin"},
				{"status", "Show whether the network key is installed and unlocked (no password)"},
				{"unlock", "Unlock the network key session with optional --ttl"},
				{"lock", "Lock the network key immediately"},
			},
		},
		"admin export": {
			path:        "admin export",
			scope:       "admin",
			summary:     "Write the encrypted network key to stdout",
			usage:       []string{"tam admin export > admin.key"},
			description: "Writes the raw password-encrypted ~/.tam/admin.key envelope to stdout for backup or transfer to another admin machine.",
			scriptNote:  "Writes raw binary envelope bytes to stdout (ignores --json). Does not require unlocking.",
			examples:    []string{"tam admin export > admin.key"},
		},
		"admin import": {
			path:        "admin import",
			scope:       "admin",
			summary:     "Verify and install an encrypted network key from stdin",
			usage:       []string{"tam admin import < admin.key"},
			description: "Reads an encrypted admin.key envelope from stdin, unlocks it to verify it matches the local daemon's network, and saves it to ~/.tam/admin.key.",
			examples:    []string{"tam admin import < admin.key"},
		},
		"admin status": {
			path:        "admin status",
			scope:       "local",
			summary:     "Show local network key and unlock session status",
			usage:       []string{"tam admin status"},
			description: "Reports whether ~/.tam/admin.key is installed and whether the local unlock session is currently active, along with its remaining lifetime. Never prompts for a password.",
			examples:    []string{"tam admin status", "tam admin status --json"},
		},
		"admin unlock": {
			path:        "admin unlock",
			scope:       "admin",
			summary:     "Unlock the network key session",
			usage:       []string{"tam admin unlock [--ttl DURATION]"},
			description: "Prompts for the network key password (or reads --password-fd) and starts the local in-memory session helper for DURATION (default 4h, max 24h). Passing --ttl while already unlocked replaces the session with the new lifetime.",
			flags:       registerAdminUnlockFlags,
			examples:    []string{"tam admin unlock", "tam admin unlock --ttl 8h"},
		},
		"admin lock": {
			path:        "admin lock",
			scope:       "local",
			summary:     "Lock the network key session immediately",
			usage:       []string{"tam admin lock"},
			description: "Stops the running in-memory unlock helper immediately so future admin commands require the password again. Idempotent when already locked.",
			examples:    []string{"tam admin lock"},
		},
		"daemon": {
			path:        "daemon",
			scope:       "system",
			summary:     "Run the tam mesh daemon",
			usage:       []string{"tam daemon [FLAGS]"},
			description: "Runs the tam L3 mesh daemon and local control socket. Normally launched by tam.service.",
			flags:       registerDaemonFlags,
		},
		"boot-guard": {
			path:        "boot-guard",
			scope:       "system",
			summary:     "Install early nftables protection before network startup",
			usage:       []string{"tam boot-guard [FLAGS]"},
			description: "Installs early nftables rules protecting mesh prefixes, explicit routes and saved VPN-on mode before network interfaces come up. Normally launched by tam-boot-guard.service.",
			flags:       registerBootGuardFlags,
		},
	}
}

func renderHelpExact(tokens []string) (string, bool) {
	if len(tokens) == 0 {
		return fullUsage, true
	}
	if len(tokens) == 1 && tokens[0] == "system" {
		return systemHelp, true
	}
	if doc, ok := helpRegistry()[strings.Join(tokens, " ")]; ok {
		return formatHelpDoc(doc), true
	}
	return "", false
}

func renderHelpForArgs(args []string) (string, bool) {
	var tokens []string
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		tokens = append(tokens, arg)
	}
	if len(tokens) == 0 {
		return fullUsage, true
	}
	if len(tokens) == 1 && tokens[0] == "system" {
		return systemHelp, true
	}
	reg := helpRegistry()
	// Match the longest prefix so e.g. "tam node set foo --help" finds "node set".
	for n := min(len(tokens), 3); n >= 1; n-- {
		key := strings.Join(tokens[:n], " ")
		if doc, ok := reg[key]; ok {
			return formatHelpDoc(doc), true
		}
	}
	return "", false
}

func formatHelpDoc(doc helpDoc) string {
	var b strings.Builder
	scope := ""
	switch doc.scope {
	case "local":
		scope = " [local]"
	case "admin":
		scope = " [admin]"
	case "setup":
		scope = " [setup]"
	case "system":
		scope = " [system]"
	}
	fmt.Fprintf(&b, "tam %s%s — %s\n", doc.path, scope, doc.summary)
	if len(doc.usage) != 0 {
		b.WriteString("\nUsage:\n")
		for _, line := range doc.usage {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	if doc.description != "" {
		fmt.Fprintf(&b, "\n%s\n", doc.description)
	}
	if len(doc.subcommands) != 0 {
		b.WriteString("\nSubcommands:\n")
		tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		for _, sub := range doc.subcommands {
			fmt.Fprintf(tw, "  %s\t%s\n", sub.name, sub.summary)
		}
		_ = tw.Flush()
	}
	if doc.flags != nil {
		fs := commandFlags(doc.path)
		doc.flags(fs)
		writeHelpFlags(&b, fs, doc.flagGroups)
	}
	if doc.scriptNote != "" {
		fmt.Fprintf(&b, "\nScripts & Output:\n  %s\n", doc.scriptNote)
	}
	if len(doc.examples) != 0 {
		b.WriteString("\nExamples:\n")
		for _, ex := range doc.examples {
			fmt.Fprintf(&b, "  %s\n", ex)
		}
	}
	if len(doc.subcommands) != 0 {
		fmt.Fprintf(&b, "\nRun \"tam help %s <subcommand>\" for subcommand details.\n", doc.path)
	}
	return strings.TrimRight(b.String(), "\n")
}

func writeHelpFlags(b *strings.Builder, fs *flag.FlagSet, groups []flagGroup) {
	all := make(map[string]*flag.Flag)
	var order []string
	fs.VisitAll(func(f *flag.Flag) {
		all[f.Name] = f
		order = append(order, f.Name)
	})
	if len(all) == 0 {
		return
	}
	writeOne := func(tw *tabwriter.Writer, f *flag.Flag) {
		spec := "--" + f.Name
		placeholder, usage := flag.UnquoteUsage(f)
		if bf, ok := f.Value.(boolFlag); !ok || !bf.IsBoolFlag() {
			if !strings.Contains(f.Usage, "`") {
				placeholder = flagValuePlaceholder(f.Name)
			}
			spec += " " + placeholder
		}
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" && f.DefValue != "-1" {
			usage += fmt.Sprintf(" (default %s)", f.DefValue)
		}
		fmt.Fprintf(tw, "  %s\t%s\n", spec, usage)
	}
	if len(groups) == 0 {
		b.WriteString("\nFlags:\n")
		tw := tabwriter.NewWriter(b, 0, 4, 2, ' ', 0)
		for _, name := range order {
			writeOne(tw, all[name])
		}
		_ = tw.Flush()
		return
	}
	seen := make(map[string]bool, len(all))
	for _, g := range groups {
		var present []*flag.Flag
		for _, name := range g.names {
			if f, ok := all[name]; ok {
				present = append(present, f)
				seen[name] = true
			}
		}
		if len(present) == 0 {
			continue
		}
		fmt.Fprintf(b, "\n%s:\n", g.title)
		tw := tabwriter.NewWriter(b, 0, 4, 2, ' ', 0)
		for _, f := range present {
			writeOne(tw, f)
		}
		_ = tw.Flush()
	}
	var rest []*flag.Flag
	for _, name := range order {
		if !seen[name] {
			rest = append(rest, all[name])
		}
	}
	if len(rest) != 0 {
		b.WriteString("\nOther Flags:\n")
		tw := tabwriter.NewWriter(b, 0, 4, 2, ' ', 0)
		for _, f := range rest {
			writeOne(tw, f)
		}
		_ = tw.Flush()
	}
}

func flagValuePlaceholder(name string) string {
	switch name {
	case "addr", "tcp-addr":
		return "IP[:PORT]"
	case "bridge":
		return "IFACE=PREFIX"
	case "proxy-dns":
		return "IP[:PORT]"
	case "ipv4", "ipv6":
		return "CIDR"
	case "state-dir":
		return "DIR"
	case "request-file", "invite-file", "wss-socket", "wss-url-file":
		return "PATH"
	case "wss-url":
		return "URL"
	case "groups":
		return "GROUP,..."
	case "relays":
		return "NODE,..."
	case "tcp", "udp":
		return "PORTS"
	case "timeout", "ttl":
		return "DURATION"
	case "exit", "entry", "bootstrap":
		return "NODE"
	case "server-ip":
		return "IP"
	case "use":
		return "HASH"
	case "expect":
		return "CONFLICT"
	case "count", "size", "max-mbps", "exit-max-mbps", "node-id", "ctl-gid":
		return "N"
	case "interface":
		return "NAME"
	case "name":
		return "NAME"
	case "user":
		return "USER"
	case "request":
		return "TEXT"
	default:
		return "VALUE"
	}
}

// Flag-registration adapters pointing directly to each command's real flag
// bindings so --help output and flag parsing cannot drift out of sync.

func registerPingFlags(fs *flag.FlagSet)             { new(pingFlags).register(fs) }
func registerCheckFlags(fs *flag.FlagSet)            { new(checkFlags).register(fs) }
func registerVPNOnFlags(fs *flag.FlagSet)            { new(vpnOnFlags).register(fs) }
func registerNodeListFlags(fs *flag.FlagSet)         { new(nodeListFlags).register(fs) }
func registerInitFlags(fs *flag.FlagSet)             { new(initFlags).register(fs) }
func registerJoinFlags(fs *flag.FlagSet)             { new(joinFlags).register(fs) }
func registerInviteFlags(fs *flag.FlagSet)           { new(inviteFlags).register(fs, false) }
func registerReplaceFlags(fs *flag.FlagSet)          { new(inviteFlags).register(fs, true) }
func registerNodeSetFlags(fs *flag.FlagSet)          { new(nodeOptions).register(fs, true, true) }
func registerAllowAddFlags(fs *flag.FlagSet)         { new(allowFlags).register(fs, false) }
func registerAllowRmFlags(fs *flag.FlagSet)          { new(allowFlags).register(fs, true) }
func registerMobileEntryFlags(fs *flag.FlagSet)      { new(mobileEntryFlags).register(fs) }
func registerMobileProfileAddFlags(fs *flag.FlagSet) { new(mobileProfileAddFlags).register(fs) }
func registerMobileProfileSetFlags(fs *flag.FlagSet) { new(mobileProfileSetFlags).register(fs) }
func registerMobileExportFlags(fs *flag.FlagSet)     { new(mobileExportFlags).register(fs) }
func registerResolveFlags(fs *flag.FlagSet)          { new(resolveFlags).register(fs) }
func registerAdminUnlockFlags(fs *flag.FlagSet)      { new(adminUnlockFlags).register(fs) }
func registerDaemonFlags(fs *flag.FlagSet)           { new(daemonFlags).register(fs) }
func registerBootGuardFlags(fs *flag.FlagSet)        { new(bootGuardFlags).register(fs) }
