package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/daemon"
	"tam/internal/join"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

type joinFlags struct {
	dir        string
	iface      string
	prepare    bool
	inviteFile string
	timeout    time.Duration
}

func (o *joinFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "state-dir", defaultStateDir, "private node state directory")
	fs.StringVar(&o.iface, "interface", "tam0", "mesh interface")
	fs.BoolVar(&o.prepare, "prepare", false, "print a public join request without connecting")
	fs.StringVar(&o.inviteFile, "invite-file", "", "read the signed invitation from `PATH`")
	fs.DurationVar(&o.timeout, "timeout", 2*time.Minute, "time to wait for the first accepted roster")
}

func (c *cli) join(ctx context.Context, args []string) int {
	flags := commandFlags("join")
	var opts joinFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) != 0 || opts.prepare && opts.inviteFile != "" || opts.timeout <= 0 {
		return c.usage("Invalid join arguments")
	}
	dir, iface, prepare, inviteFile, timeout := &opts.dir, &opts.iface, &opts.prepare, &opts.inviteFile, &opts.timeout
	files, err := openState(*dir)
	if err != nil {
		return c.failure(err)
	}
	released := false
	defer func() {
		if !released {
			_ = files.Close()
		}
	}()
	for _, name := range []string{"pins.json", "node.secret", initFile} {
		exists, err := hasFile(files, name)
		if err != nil {
			return c.failure(err)
		}
		if exists {
			return c.failure(errors.New("the state directory already belongs to an initialized node"))
		}
	}
	tty := *inviteFile == "" && terminalInput(c.in)
	var random io.Reader
	if *prepare || tty {
		random = rand.Reader
	}
	pending, err := join.Prepare(files, random, func() [2]netip.AddrPort { return joinAddresses(*iface) })
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && random == nil {
			return c.failure(errors.New("run tam join --prepare before supplying an invitation"))
		}
		return c.failure(err)
	}
	defer pending.Close()
	if *prepare {
		return c.printJoinRequest(pending.Request())
	}
	i, err := pending.Invitation()
	resuming := err == nil && *inviteFile == ""
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return c.failure(err)
	}
	if !tty || errors.Is(err, fs.ErrNotExist) {
		if tty {
			var code int
			i, code, err = c.waitInvitation(ctx, pending)
			if code != ctl.ExitOK {
				return code
			}
		} else {
			var raw []byte
			raw, err = readInput(c.in, *inviteFile, join.MaxInviteText, resuming)
			if err == nil && len(raw) != 0 {
				i, err = pending.Accept(string(raw))
				resuming = false
			}
			clear(raw)
		}
	}
	if err != nil {
		return c.failure(err)
	}
	limits := roster.DefaultLimits()
	store, target, err := pending.OpenStore(limits)
	if err != nil {
		return c.failure(err)
	}
	state := store.State()
	completed := target != nil && !state.PolicyPending
	if target != nil {
		if completed {
			doc := target.Document()
			var local *rostersync.Local
			local, err = rostersync.OpenLocal(doc, doc.Service(), pending.Key())
			if err == nil && local.Err != nil {
				err = local.Err
			}
			if err == nil && local.Policy.View.Self.Identity.NodeID != i.NodeID {
				err = join.ErrWrongNode
			}
		}
		err = errors.Join(err, target.Close())
	}
	if err = errors.Join(err, store.Close()); err != nil {
		return c.failure(err)
	}
	if completed {
		return c.printJoined(i.NodeID, state.Target, *dir == defaultStateDir)
	}
	pending.Close()
	released = true
	if err := files.Close(); err != nil {
		return c.failure(err)
	}
	if resuming {
		fmt.Fprintln(c.errOut, "Resuming join with the saved invitation.")
	}
	d, err := daemon.Open(daemon.Config{Directory: *dir, Join: true, Network: netpolicy.Config{Interface: *iface}, Limits: limits})
	if err != nil {
		return c.failure(err)
	}
	udp, tcp := d.BootstrapPaths()
	dial := joinDialTargets(i.Bootstrap, udp&join.Dial != 0, tcp)
	if dial != "" {
		fmt.Fprintf(c.errOut, "Contacting the network at %s.\n", dial)
	}
	if udp&join.Listen != 0 {
		fmt.Fprintf(c.errOut, "Listening for the network on UDP port %d.\n", i.Bootstrap.ListenAt.Port())
	} else if dial != "" && i.Bootstrap.ListenAt.IsValid() {
		fmt.Fprintf(c.errOut, "Could not listen on UDP port %d. Trying the outbound connection.\n", i.Bootstrap.ListenAt.Port())
	}
	if udp&join.Dial == 0 && (udp&join.Listen != 0 || tcp) && i.Bootstrap.DialTo.IsValid() {
		fmt.Fprintf(c.errOut, "Could not open an outbound UDP socket for %s.\n", joinAddressList(i.Bootstrap.UDPDials()))
	}
	run, stop := context.WithTimeout(ctx, *timeout)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- d.Run(run) }()
	status, err := c.waitJoin(run, d)
	if err == nil && udp&join.Listen != 0 {
		// Keep the listener alive long enough for the inviting peer to see
		// the accepted revision in the roster announcement or a probe reply.
		timer := time.NewTimer(time.Second)
		select {
		case <-run.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	stop()
	if err = errors.Join(err, <-done); err != nil {
		problem := cliProblem(err)
		if problem.Code == "timeout" {
			problem.Message = joinTimeoutMessage(i.Bootstrap, udp, dial, status)
		}
		return c.report(problem)
	}
	return c.printJoined(d.NodeID(), status.Accepted, *dir == defaultStateDir)
}

func joinDialTargets(bootstrap join.Bootstrap, udp, tcp bool) string {
	var targets []string
	if udp {
		if addrs := joinAddressList(bootstrap.UDPDials()); addrs != "" {
			targets = append(targets, addrs+" over UDP")
		}
	}
	if tcp {
		if addrs := joinAddressList(bootstrap.TCPDials()); addrs != "" {
			targets = append(targets, addrs+" over TCP")
		}
	}
	return strings.Join(targets, " or ")
}

func joinAddressList(addresses [2]netip.AddrPort) string {
	var values []string
	for _, addr := range addresses {
		if addr.IsValid() {
			values = append(values, addr.String())
		}
	}
	return strings.Join(values, ", ")
}

func joinTimeoutMessage(bootstrap join.Bootstrap, udp join.Direction, dial string, status node.Status) string {
	switch {
	case status.Target.Version != 0:
		if issue := ctl.Classify(status.PolicyErr); issue != nil {
			return "Timed out applying the network configuration. " + issue.Message
		}
		return "Timed out applying the network configuration. Run tam join again to retry."
	case status.Links != 0:
		if issue := ctl.Classify(status.RosterErr); issue != nil {
			return "Timed out receiving the signed roster. " + issue.Message
		}
		return "Timed out receiving the signed roster. Run tam join again to retry."
	case udp&join.Listen != 0 && dial != "":
		return fmt.Sprintf("Timed out connecting to %s and waiting for an incoming connection on UDP port %d. Check that one path is reachable, then retry.",
			dial, bootstrap.ListenAt.Port())
	case udp&join.Listen != 0:
		return fmt.Sprintf("Timed out waiting for the network to connect on UDP port %d. Check that the firewall allows incoming UDP on this port, then retry.", bootstrap.ListenAt.Port())
	case dial != "":
		return fmt.Sprintf("Timed out connecting to %s. Check that this peer is reachable or ask for a new invitation.", dial)
	default:
		return "Timed out waiting for the network configuration. Run tam join again to retry."
	}
}

// A host can suggest its interface addresses. NAT and firewalls may still
// require an address or port chosen by the administrator.
func joinAddresses(meshInterface string) [2]netip.AddrPort {
	var endpoints [2]netip.AddrPort
	interfaces, err := net.Interfaces()
	if err != nil {
		return endpoints
	}
	var candidates [2]netip.Addr
	for _, iface := range interfaces {
		if iface.Name == meshInterface || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil || !prefix.Addr().IsGlobalUnicast() {
				continue
			}
			ip := prefix.Addr().Unmap()
			family := 0
			if ip.Is6() {
				family = 1
			}
			previous := candidates[family]
			if !previous.IsValid() || previous.IsPrivate() && !ip.IsPrivate() {
				candidates[family] = ip
			}
		}
	}
	for family, network := range [2]string{"udp4", "udp6"} {
		if !candidates[family].IsValid() {
			continue
		}
		socket, err := net.ListenUDP(network, nil)
		if err != nil {
			continue
		}
		port := socket.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		_ = socket.Close()
		endpoints[family] = netip.AddrPortFrom(candidates[family], port)
	}
	return endpoints
}

func terminalInput(input io.Reader) bool {
	file, ok := input.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(file.Fd()), unix.TCGETS)
	return err == nil
}

func readInput(input io.Reader, path string, limit int, allowEOF bool) ([]byte, error) {
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		input = file
	}
	raw, err := io.ReadAll(io.LimitReader(input, int64(limit)+3))
	if err != nil {
		clear(raw)
		return nil, err
	}
	if allowEOF && len(raw) == 0 {
		return nil, nil
	}
	text := bytes.TrimSuffix(raw, []byte("\n"))
	if len(text) != len(raw) {
		text = bytes.TrimSuffix(text, []byte("\r"))
	}
	if len(text) == 0 || len(text) > limit || bytes.ContainsAny(text, "\r\n") {
		clear(raw)
		return nil, errors.New("expected one complete input line")
	}
	return text, nil
}

func (c *cli) waitJoin(ctx context.Context, d *daemon.Daemon) (node.Status, error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var status node.Status
	connected, applying := false, false
	for {
		action, err := d.Control(ctx, node.Control{Kind: node.ControlStatus})
		if err != nil {
			return status, err
		}
		status = action.Status
		if status.DataReady {
			return status, nil
		}
		if !connected && status.Links != 0 {
			fmt.Fprintln(c.errOut, "Connected. Receiving the signed roster.")
			connected = true
		}
		if !applying && status.Target.Version != 0 {
			fmt.Fprintln(c.errOut, "Roster verified. Applying the network configuration.")
			applying = true
		}
		if errors.Is(status.ViewErr, rostersync.ErrRevoked) {
			return status, status.ViewErr
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *cli) printJoinRequest(text string) int {
	if c.json {
		return c.emit(struct {
			Version int    `json:"schema_version"`
			Request string `json:"request"`
		}{ctl.Version, text}, ctl.ExitOK)
	}
	return c.print("%s\n", text)
}

func (c *cli) printJoined(id uint8, rev roster.Revision, systemState bool) int {
	if c.json {
		return c.emit(struct {
			Version  int          `json:"schema_version"`
			ID       uint8        `json:"node_id"`
			Revision ctl.Revision `json:"revision"`
		}{ctl.Version, id, cliRevision(rev)}, ctl.ExitOK)
	}
	if systemState {
		return c.print("Joined the tam network.\nRun tam install as root to start the service.\n")
	}
	return c.print("Joined the tam network.\n")
}
