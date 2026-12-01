package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
)

type tcpPath struct {
	Address netip.Addr `json:"address"`
	Route   string     `json:"route"`
	Result  string     `json:"result"`
}

type tcpCheck struct {
	NodeID    uint8        `json:"node_id"`
	Name      string       `json:"name"`
	Port      uint16       `json:"port"`
	Allowed   bool         `json:"allowed"`
	Revision  ctl.Revision `json:"roster"`
	SystemDNS string       `json:"system_dns,omitempty"`
	DNSIssues []ctl.Issue  `json:"dns_issues,omitempty"`
	Paths     [2]tcpPath   `json:"paths"`
}

func (c *cli) checkTCP(ctx context.Context, result checkResult, port uint16) int {
	r := c.checkCall(ctx, ctl.Request{Op: ctl.MeshTargetOp, Target: result.Target, Port: port})
	if r.Error != nil {
		return c.report(r.Error)
	}
	if r.MeshTarget == nil || r.Status == nil {
		return c.report(missingCheckResult("Missing mesh target or local status"))
	}
	target := r.MeshTarget
	t := &tcpCheck{NodeID: target.NodeID, Name: target.Name, Port: port, Allowed: target.Allowed,
		Revision: r.Status.Accepted, SystemDNS: r.Status.SystemDNS}
	for _, issue := range r.Status.Issues {
		if issue.Component == "dns" {
			t.DNSIssues = append(t.DNSIssues, issue)
		}
	}
	result.TCP = t
	var probes sync.WaitGroup
	for i := range target.Address {
		probes.Go(func() { t.Paths[i] = probeTCP(ctx, target, i, port) })
	}
	probes.Wait()

	switch {
	case !t.Allowed:
		return c.printCheck(result, ctl.ExitDenied)
	case t.Paths[0].Result == "connected" && t.Paths[1].Result == "connected":
		return c.printCheck(result, ctl.ExitOK)
	case t.Paths[0].Result == "connected" || t.Paths[1].Result == "connected":
		return c.printCheck(result, ctl.ExitPartial)
	case t.Paths[0].Route == "unavailable" || t.Paths[1].Route == "unavailable":
		return c.printCheck(result, ctl.ExitLocal)
	default:
		return c.printCheck(result, ctl.ExitNetwork)
	}
}

func probeTCP(ctx context.Context, target *ctl.MeshTarget, family int, port uint16) tcpPath {
	path := tcpPath{Address: target.Address[family], Route: "unavailable", Result: "not_attempted"}
	index, err := meshOutput(ctx, target, family)
	if err == nil {
		path.Route = "available"
	}
	if !target.Allowed {
		path.Result = "denied"
		return path
	}
	if err != nil {
		return path
	}
	bindFailed := false
	dial := net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(target.Source[family], 0)),
		Control: func(_, _ string, raw syscall.RawConn) error {
			err := linuxio.BindOutput(raw, index)
			bindFailed = err != nil
			return err
		},
	}
	conn, err := dial.DialContext(ctx, "tcp", netip.AddrPortFrom(path.Address, port).String())
	var timeout net.Error
	switch {
	case err == nil:
		_ = conn.Close()
		path.Result = "connected"
	case bindFailed || errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV):
		path.Route = "unavailable"
	case errors.Is(err, unix.ECONNREFUSED):
		path.Result = "refused"
	case errors.As(err, &timeout) && timeout.Timeout():
		path.Result = "timeout"
	default:
		path.Result = "connect_failed"
	}
	return path
}

func meshOutput(ctx context.Context, target *ctl.MeshTarget, family int) (int, error) {
	iface, err := net.InterfaceByIndex(target.Index)
	if err != nil || iface.Name != target.Interface || iface.Flags&net.FlagUp == 0 {
		return 0, unix.ENETUNREACH
	}
	source, dest := target.Source[family], target.Address[family]
	if !source.IsValid() || !dest.IsValid() {
		return 0, unix.ENETUNREACH
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return 0, err
	}
	if !slices.ContainsFunc(addrs, func(addr net.Addr) bool {
		prefix, err := netip.ParsePrefix(addr.String())
		return err == nil && prefix.Addr() == source
	}) {
		return 0, unix.EADDRNOTAVAIL
	}
	if source == dest {
		// Binding to the address's owning interface preserves local delivery.
		return iface.Index, nil
	}
	index, err := netpolicy.OutputInterface(ctx, dest, source)
	if err != nil || index != iface.Index {
		return 0, unix.ENETUNREACH
	}
	return index, nil
}

func printTCPCheck(w io.Writer, t *tcpCheck) {
	right := "denied"
	if t.Allowed {
		right = "allowed"
	}
	fmt.Fprintf(w, "%s (node %d), TCP %d, roster %d: %s\n", t.Name, t.NodeID, t.Port, t.Revision.Version, right)
	if t.SystemDNS != "" {
		fmt.Fprintf(w, "System DNS: %s\n", strings.ReplaceAll(t.SystemDNS, "_", " "))
	}
	for _, issue := range t.DNSIssues {
		fmt.Fprintf(w, "%s: %s\n", issue.Component, issue.Message)
	}
	for _, p := range t.Paths {
		fmt.Fprintf(w, "  %s: local route %s, connect %s\n", netip.AddrPortFrom(p.Address, t.Port), p.Route, strings.ReplaceAll(p.Result, "_", " "))
	}
}

func (c *cli) ssh(ctx context.Context, args []string) int {
	batch := len(args) != 0 && args[0] == "--batch"
	if batch {
		args = args[1:]
	}
	if len(args) == 0 || c.json {
		return c.usage("Expected ssh [--batch] [USER@]PEER [COMMAND [ARG ...]]")
	}
	user, name, hasUser := strings.Cut(args[0], "@")
	if !hasUser {
		name, user = user, ""
	}
	name = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(name), "."), ".tam")
	if !validTarget(name) || strings.Contains(name, "@") || hasUser && validateAccountName(user) != nil {
		return c.usage("Expected [USER@]PEER with a valid peer name or node ID")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r := c.checkCall(ctx, ctl.Request{Op: ctl.MeshTargetOp, Target: name})
	if r.Error != nil {
		return c.report(r.Error)
	}
	target := r.MeshTarget
	if target == nil || target.Name == "" {
		return c.report(missingCheckResult("Missing mesh target"))
	}
	var address, source netip.Addr
	for i, candidate := range target.Address {
		if _, err := meshOutput(ctx, target, i); err == nil {
			address, source = candidate, target.Source[i]
			break
		}
	}
	if !address.IsValid() {
		return c.report(&ctl.Problem{Code: "mesh_route_unavailable", Message: "No local mesh route to the peer", Exit: ctl.ExitLocal})
	}

	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return c.report(&ctl.Problem{Code: "ssh_unavailable", Message: "Unable to find the system ssh client", Exit: ctl.ExitLocal})
	}
	host := target.Name + ".tam"
	// Keep SSH's Host matching and known_hosts under the .tam name. Use the
	// same source and destination the route lookup checked.
	params := []string{ssh, "-b", source.String(), "-o", "HostName=" + address.String(), "-o", "HostKeyAlias=" + host}
	if batch {
		params = append(params, "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
			"-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3")
	}
	if hasUser {
		params = append(params, "-l", user)
	}
	params = append(params, "--", host)
	params = append(params, args[1:]...)
	return c.failure(unix.Exec(ssh, params, os.Environ()))
}
