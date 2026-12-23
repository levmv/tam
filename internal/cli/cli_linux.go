package cli

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/daemon"
	"tam/internal/keys"
	"tam/internal/netpolicy"
	"tam/internal/roster"
)

type cli struct {
	in          io.ReadCloser
	out, errOut io.Writer
	socket      string
	json        bool
	passwordFD  int
}

// Run executes one tam command and returns its exit code.
func Run(ctx context.Context, args []string, in io.ReadCloser, out, errOut io.Writer) int {
	c := cli{in: in, out: out, errOut: errOut, socket: ctl.DefaultSocket}
	return c.run(ctx, args)
}

func (c *cli) run(ctx context.Context, raw []string) int {
	if len(raw) == 0 {
		return c.print("%s\n", shortUsage)
	}
	c.passwordFD = -1
	args := make([]string, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		switch arg := raw[i]; {
		case len(args) == 0 && arg == "ssh":
			args = append(args, raw[i:]...)
			i = len(raw)
		case arg == "--":
			args = append(args, raw[i:]...)
			i = len(raw)
		case arg == "--json":
			c.json = true
		case arg == "--socket":
			i++
			if i == len(raw) {
				return c.usage("--socket needs a path")
			}
			c.socket = raw[i]
		case strings.HasPrefix(arg, "--socket="):
			c.socket = strings.TrimPrefix(arg, "--socket=")
		case arg == "--password-fd" || strings.HasPrefix(arg, "--password-fd="):
			value := strings.TrimPrefix(arg, "--password-fd=")
			if arg == "--password-fd" {
				i++
				if i == len(raw) {
					return c.usage("--password-fd needs a descriptor")
				}
				value = raw[i]
			}
			fd, err := strconv.Atoi(value)
			if err != nil || fd < 3 || fd > 1<<31-1 {
				return c.usage("--password-fd must be a descriptor of at least 3")
			}
			c.passwordFD = fd
		default:
			args = append(args, arg)
		}
	}
	if len(args) == 0 {
		return c.usage("Missing command")
	}
	if args[0] == "help" {
		if text, ok := renderHelpExact(args[1:]); ok {
			return c.print("%s\n", text)
		}
		return c.usage(fmt.Sprintf("Unknown help topic %q", strings.Join(args[1:], " ")))
	}
	if hasHelpFlag(args) {
		if text, ok := renderHelpForArgs(args); ok {
			return c.print("%s\n", text)
		}
		return c.usage("Unknown command")
	}
	if args[0] == "--version" {
		if len(args) != 1 {
			return c.usage("Expected --version without arguments")
		}
		return c.print("tam %s\n", currentVersion())
	}
	if !filepath.IsAbs(c.socket) {
		return c.usage("--socket needs an absolute filesystem path")
	}
	switch args[0] {
	case "_admin-session":
		return c.runAdminSession(ctx, args[1:])
	case "daemon":
		return c.daemon(ctx, args[1:])
	case "boot-guard":
		return c.bootGuard(ctx, args[1:])
	case "install":
		return c.install(ctx, args[1:])
	case "init":
		return c.init(ctx, args[1:])
	case "join":
		return c.join(ctx, args[1:])
	case "invite":
		return c.invite(ctx, args[1:])
	case "network":
		return c.networkCommand(ctx, args[1:])
	case "admin":
		return c.adminCommand(ctx, args[1:])
	case "node":
		return c.nodeCommand(ctx, args[1:])
	case "group":
		return c.group(ctx, args[1:])
	case "mobile":
		return c.mobile(ctx, args[1:])
	case "dns":
		return c.dns(ctx, args[1:])
	case "allow":
		return c.allow(ctx, args[1:])
	case "status":
		return c.statusCommand(ctx, args[1:])
	case "ping":
		return c.ping(ctx, args[1:])
	case "check":
		return c.check(ctx, args[1:])
	case "ssh":
		return c.ssh(ctx, args[1:])
	case "route":
		return c.ipv4Route(ctx, args[1:])
	case "exit":
		return c.exitCommand(ctx, args[1:])
	case "vpn":
		return c.vpn(ctx, args[1:])
	case "roster":
		return c.rosterCommand(ctx, args[1:])
	default:
		return c.usage("Unknown command")
	}
}

func (c *cli) rosterCommand(ctx context.Context, args []string) int {
	if len(args) == 0 {
		return c.usage("Expected roster export, import or resolve")
	}
	switch args[0] {
	case "export":
		if len(args) != 1 {
			return c.usage("Expected roster export")
		}
		return c.exportRoster(ctx)
	case "import":
		if len(args) != 1 {
			return c.usage("Expected roster import")
		}
		return c.importRoster(ctx)
	case "resolve":
		return c.resolveConflict(ctx, args[1:])
	default:
		return c.usage("Expected roster export, import or resolve")
	}
}

func currentVersion() string {
	info, _ := debug.ReadBuildInfo()
	return buildVersion(info)
}

func buildVersion(info *debug.BuildInfo) string {
	if info == nil || info.Main.Version == "" {
		return "(devel)"
	}
	return info.Main.Version
}

func (c *cli) usage(message string) int {
	return c.report(&ctl.Problem{Code: "invalid_command", Message: message, Exit: ctl.ExitUsage})
}

func (c *cli) failure(err error) int {
	return c.report(cliProblem(err))
}

func cliProblem(err error) *ctl.Problem {
	if errors.Is(err, errNoAdminKey) {
		return &ctl.Problem{Code: "no_admin_key", Message: "No network key is installed on this machine.", Exit: ctl.ExitDenied}
	}
	if errors.Is(err, admin.ErrSessionLocked) {
		return &ctl.Problem{Code: "admin_locked", Message: "The network key is locked. Run an admin command in a terminal to enter the password.", Exit: ctl.ExitDenied}
	}
	problem := ctl.Classify(err)
	if problem.Code == "local_failure" {
		problem.Message = err.Error()
	}
	return problem
}

func (c *cli) report(p *ctl.Problem) int {
	if c.json {
		return c.emit(ctl.Response{Version: ctl.Version, Error: p}, p.Exit)
	}
	fmt.Fprintln(c.errOut, p.Message)
	return p.Exit
}

func (c *cli) emit(value any, code int) int {
	data, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintln(c.errOut, "Unable to encode command output")
		return ctl.ExitLocal
	}
	if output := c.print("%s\n", data); output != ctl.ExitOK {
		return output
	}
	return code
}

func (c *cli) print(format string, args ...any) int {
	if _, err := fmt.Fprintf(c.out, format, args...); err != nil {
		fmt.Fprintln(c.errOut, "Unable to write command output")
		return ctl.ExitLocal
	}
	return ctl.ExitOK
}

func (c *cli) writeBinary(data []byte) int {
	n, err := c.out.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err != nil {
		fmt.Fprintln(c.errOut, "Unable to write command output")
		return ctl.ExitLocal
	}
	return ctl.ExitOK
}

func validTarget(s string) bool {
	return len(s) > 0 && len(s) <= ctl.MaxTargetBytes && !strings.HasPrefix(s, "-")
}

func meshState(s *ctl.Status) string {
	state := s.State
	switch state {
	case "pending":
		state = "setting up"
	case "error":
		state = "unavailable"
		if s.DataReady {
			state = "degraded"
		}
	}
	return state
}

func writeMeshStatus(output *strings.Builder, s *ctl.Status) {
	fmt.Fprintf(output, "Mesh: %s\n", meshState(s))
	writeStatusIssues(output, s.Issues)
}

func writeStatusIssues(output *strings.Builder, issues []ctl.Issue) {
	for _, issue := range issues {
		label := issue.Component
		switch label {
		case "engine":
			label = "Engine"
		case "policy":
			label = "Policy"
		case "view":
			label = "Roster view"
		case "network":
			label = "Mesh transport"
		case "local_proxy":
			label = "Local SOCKS5/HTTP proxy"
		case "mesh_proxy":
			label = "Mesh SOCKS5 proxy"
		case "dns":
			label = "DNS"
		case "module":
			label = "Service module"
		case "roster":
			label = "Roster"
		case "session":
			label = "Session"
		case "mobile":
			label = "Mobile entry"
		case "exit":
			label = "Exit"
		case "vpn":
			label = "VPN"
		case "bridge":
			label = "Bridge"
		case "boot":
			label = "Boot protection"
		case "peer_reports":
			label = "Peer reports"
		}
		fmt.Fprintf(output, "%s: %s\n", label, issue.Message)
	}
}

func writeSystemDNSStatus(output *strings.Builder, state string) {
	if state != "" && state != "ready" {
		fmt.Fprintf(output, "system DNS: %s\n", strings.ReplaceAll(state, "_", " "))
	}
}

func shortRevision(revision ctl.Revision) string {
	if revision.Hash == "" {
		return strconv.FormatUint(revision.Version, 10)
	}
	return fmt.Sprintf("%d (%s)", revision.Version, revision.Hash[:min(len(revision.Hash), 8)])
}

func (c *cli) readStatus(ctx context.Context, request ctl.Request) (ctl.Response, *ctl.Problem) {
	r, err := ctl.Call(ctx, c.socket, request, nil)
	var boot *ctl.Issue
	if c.socket == ctl.DefaultSocket && request.Target == "" {
		boot = bootGuardIssue(ctx)
	}
	if err != nil {
		problem := ctl.Classify(err)
		if boot != nil && problem.Code == "unavailable" {
			problem.Message += ". " + boot.Message
		}
		return r, problem
	}
	if r.Error != nil {
		return r, r.Error
	}
	if r.Status == nil {
		return r, ctl.Classify(errors.New("missing status"))
	}
	if boot != nil {
		r.Status.Issues = append(r.Status.Issues, *boot)
	}
	return r, nil
}

func (c *cli) useExit(ctx context.Context, name string) int {
	return c.editVPN(ctx, ctl.Request{Op: ctl.ExitUseOp, Target: name})
}

func (c *cli) editVPN(ctx context.Context, request ctl.Request) int {
	ctx, cancel := context.WithTimeout(ctx, ctl.RouteEditTimeout+time.Second)
	defer cancel()
	r, err := ctl.Call(ctx, c.socket, request, nil)
	if err != nil {
		return c.report(ctl.Classify(err))
	}
	if r.Error != nil {
		return c.report(r.Error)
	}
	if c.json {
		return c.emit(r, ctl.ExitOK)
	}
	return ctl.ExitOK
}

func (c *cli) importRoster(ctx context.Context) int {
	ctx, cancel := context.WithTimeout(ctx, ctl.ImportTimeout+5*time.Second)
	defer cancel()
	r, err := ctl.Call(ctx, c.socket, ctl.Request{Op: ctl.ImportOp}, c.in)
	if err != nil {
		return c.report(ctl.Classify(err))
	}
	if r.Error != nil {
		if c.json {
			return c.emit(r, r.Error.Exit)
		}
		return c.report(r.Error)
	}
	if r.Revision == nil {
		return c.report(ctl.Classify(errors.New("missing revision")))
	}
	if c.json {
		return c.emit(r, ctl.ExitOK)
	}
	return c.print("Imported the network configuration.\n")
}

func (c *cli) exportRoster(ctx context.Context) int {
	// stdout may already contain archive bytes when an error occurs.
	c.json = false
	response, err := ctl.Export(ctx, c.socket, c.out)
	if err != nil {
		return c.failure(err)
	}
	if response.Error != nil {
		return c.report(response.Error)
	}
	return ctl.ExitOK
}

type daemonFlags struct {
	dir, iface, proxyDNS string
	id                   uint
	gid                  int
	maxMbps, exitMaxMbps uint64
	noSystemDNS          bool
	bridges              []netpolicy.Bridge
}

func (o *daemonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "state-dir", defaultStateDir, "prepared state directory")
	fs.StringVar(&o.iface, "interface", "tam0", "mesh interface (bundled systemd-resolved polkit rule matches tam0)")
	fs.UintVar(&o.id, "node-id", 0, "local node ID")
	fs.IntVar(&o.gid, "ctl-gid", -1, "control group ID (defaults to tam-control)")
	fs.Uint64Var(&o.maxMbps, "max-mbps", 0, "total transit DATA limit in Mbps (0 disables the limit)")
	fs.Uint64Var(&o.exitMaxMbps, "exit-max-mbps", 0, "local internet exit ceiling in Mbps (0 leaves the roster limit)")
	fs.StringVar(&o.proxyDNS, "proxy-dns", "", "IPv4 upstream for tam DNS and proxy name resolution")
	fs.BoolVar(&o.noSystemDNS, "no-system-dns", false, "disable automatic systemd-resolved management (keep tam's local DNS listener)")
	fs.Func("bridge", "Linux bridge and connected subnet (repeatable)", func(value string) error {
		name, subnet, _ := strings.Cut(value, "=")
		prefix, err := netip.ParsePrefix(subnet)
		if err != nil {
			return err
		}
		o.bridges = append(o.bridges, netpolicy.Bridge{Interface: name, Prefix: prefix})
		return nil
	})
}

func (c *cli) daemon(ctx context.Context, args []string) int {
	flags := commandFlags("daemon")
	var opts daemonFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 || opts.id > 254 || opts.gid < -1 || opts.maxMbps > math.MaxUint32 || opts.exitMaxMbps > roster.MaxExitMbps {
		return c.usage("Invalid daemon arguments")
	}
	dir, iface, id, gid, maxMbps, exitMaxMbps, proxyDNS, bridges := &opts.dir, &opts.iface, &opts.id, &opts.gid, &opts.maxMbps, &opts.exitMaxMbps, &opts.proxyDNS, opts.bridges
	if err := netpolicy.ValidateBridges(*iface, bridges); err != nil {
		return c.usage(err.Error())
	}
	var upstreams []netip.AddrPort
	if *proxyDNS != "" {
		addr, err := netip.ParseAddrPort(*proxyDNS)
		if err != nil {
			ip, err := netip.ParseAddr(*proxyDNS)
			if err != nil {
				return c.usage("--proxy-dns needs an IPv4 address and optional port")
			}
			addr = netip.AddrPortFrom(ip, 53)
		}
		if !addr.Addr().Is4() || addr.Addr().IsLoopback() || addr.Addr().IsUnspecified() || addr.Addr().IsMulticast() || addr.Port() == 0 {
			return c.usage("--proxy-dns needs a direct IPv4 upstream")
		}
		upstreams = []netip.AddrPort{addr}
	}
	if *gid == -1 {
		group, err := user.LookupGroup("tam-control")
		if err != nil {
			return c.report(&ctl.Problem{Code: "control_group", Message: "The tam-control group is missing", Exit: ctl.ExitLocal})
		}
		*gid, err = strconv.Atoi(group.Gid)
		if err != nil {
			return c.report(ctl.Classify(err))
		}
	}
	pins, key, joined, err := loadDaemonIdentity(*dir)
	if err != nil {
		return c.daemonFailure("Unable to load the prepared node identity", err)
	}
	defer key.Close()
	id8 := uint8(*id)
	if id8 == 0 && !joined {
		id8 = 1
	}
	d, err := daemon.Open(daemon.Config{Directory: *dir, Keys: key, Join: joined, NoSystemDNS: opts.noSystemDNS,
		Network: netpolicy.Config{Service: pins, SelfID: id8, Interface: *iface, IPv4Exit: true, IPv6Exit: true, SOCKS: true, DNS: true, ProxyDNS: upstreams, Bridges: bridges},
		Limits:  roster.DefaultLimits(), TransitMaxMbps: uint32(*maxMbps), ExitMaxMbps: uint32(*exitMaxMbps)})
	if err != nil {
		return c.daemonFailure("Unable to start tam", err)
	}
	if *id != 0 && uint8(*id) != d.NodeID() {
		_ = d.Close()
		return c.usage("The node ID differs from the saved identity")
	}
	server, err := ctl.Listen(c.socket, *gid, d.NodeID(), d)
	if err != nil {
		_ = d.Close()
		return c.daemonFailure("Unable to open the control socket", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- d.Run(ctx) }()
	go func() { done <- server.Serve(ctx) }()
	first := <-done
	cancel()
	if err := errors.Join(first, <-done); err != nil {
		return c.daemonFailure("tam stopped", err)
	}
	return ctl.ExitOK
}

func (c *cli) daemonFailure(action string, err error) int {
	p := ctl.Classify(err)
	if !c.json {
		p.Message = err.Error()
	}
	p.Message = action + ": " + p.Message
	return c.report(p)
}

func loadIdentity(dir string) (roster.Service, *keys.Node, error) {
	var pins roster.Service
	root, err := os.OpenRoot(dir)
	if err != nil {
		return pins, nil, err
	}
	defer root.Close()
	st, err := root.Stat(".")
	if err != nil {
		return pins, nil, err
	}
	if st.Mode().Perm() != 0700 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return pins, nil, fmt.Errorf("the state directory must have mode 0700 and belong to the service user")
	}
	data, err := readIdentityFile(root, "pins.json", 128<<10, false)
	if err != nil {
		return pins, nil, err
	}
	if err := json.Unmarshal(data, &pins, json.RejectUnknownMembers(true)); err != nil {
		return pins, nil, err
	}
	secret, err := readIdentityFile(root, "node.secret", 32, true)
	defer clear(secret)
	if err != nil {
		return pins, nil, err
	}
	if len(secret) != 32 {
		return pins, nil, fmt.Errorf("invalid node secret length")
	}
	return pins, keys.DeriveNode([32]byte(secret)), nil
}

func readIdentityFile(root *os.Root, name string, limit int64, private bool) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit || private && st.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("invalid state file type, size or permissions")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("state file exceeds its size limit")
	}
	return data, err
}
