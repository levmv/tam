package cli

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/wire"
)

type checkHop struct {
	From    uint8        `json:"from"`
	NextHop uint8        `json:"next_hop"`
	Source  string       `json:"source"`
	Report  *ctl.Route   `json:"report,omitempty"`
	Error   *ctl.Problem `json:"error,omitempty"`
}

type checkPath struct {
	State string     `json:"state"`
	Hops  []checkHop `json:"hops"`
}

type checkEcho struct {
	Size  uint16       `json:"size"`
	Echo  *ctl.Echo    `json:"echo,omitempty"`
	Error *ctl.Problem `json:"error,omitempty"`
}

type checkResult struct {
	Version    int                    `json:"schema_version"`
	Target     string                 `json:"target,omitempty"`
	Status     *ctl.Status            `json:"status,omitempty"`
	Echoes     []checkEcho            `json:"echoes,omitempty"`
	Forward    *checkPath             `json:"forward,omitempty"`
	Backward   *checkPath             `json:"backward,omitempty"`
	Changed    bool                   `json:"path_changed,omitzero"`
	Candidates []node.CandidateStatus `json:"candidates,omitempty"`
	TCP        *tcpCheck              `json:"tcp,omitempty"`
}

type checkFlags struct {
	timeout time.Duration
	port    uint16
}

func (o *checkFlags) register(fs *flag.FlagSet) {
	fs.DurationVar(&o.timeout, "timeout", 20*time.Second, "overall check timeout")
	fs.Func("tcp", "check policy and TCP connect to `PORT` on PEER", func(s string) error {
		value, err := strconv.ParseUint(s, 10, 16)
		if err != nil || value == 0 {
			return fmt.Errorf("invalid TCP port")
		}
		o.port = uint16(value)
		return nil
	})
}

func (c *cli) check(ctx context.Context, args []string) int {
	flags := commandFlags("check")
	var opts checkFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if len(pos) > 1 || (len(pos) == 1 && !validTarget(pos[0])) || opts.timeout < time.Millisecond || opts.timeout > ctl.MaxPingTimeout {
		return c.usage("Invalid check target, port or timeout")
	}
	var target string
	if len(pos) == 1 {
		target = pos[0]
	}
	ctx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	result := checkResult{Version: ctl.Version, Target: target}
	if opts.port != 0 {
		if target == "" {
			return c.usage("check --tcp needs a peer")
		}
		return c.checkTCP(ctx, result, opts.port)
	}
	if target == "" {
		r := c.checkCall(ctx, ctl.Request{Op: ctl.StatusOp})
		if r.Error != nil {
			return c.report(r.Error)
		}
		if r.Status == nil {
			return c.report(missingCheckResult("Missing local status"))
		}
		result.Status = r.Status
		code := ctl.ExitOK
		if !r.Status.DataReady || len(r.Status.Issues) > 0 {
			code = ctl.ExitLocal
		} else if node.SystemDNSFailed(r.Status.SystemDNS) {
			code = ctl.ExitPartial
		}
		return c.printCheck(result, code)
	}

	r := c.checkCall(ctx, ctl.Request{Op: ctl.RoutePlanOp, Target: target})
	if r.Error != nil {
		return c.report(r.Error)
	}
	if r.RoutePlan == nil {
		return c.report(missingCheckResult("Missing local route plan"))
	}
	plan := r.RoutePlan
	resolvedTarget := strconv.Itoa(int(plan.Local.Destination))
	// Leave time for a local snapshot even when an ECHO consumes its budget.
	deadline, _ := ctx.Deadline()
	reserve := min(100*time.Millisecond, max(0, time.Until(deadline)/10))
	probeCtx, cancelProbes := context.WithDeadline(ctx, deadline.Add(-reserve))
	defer cancelProbes()
	ok := 0
	for _, size := range []uint16{wire.EchoShortSize, wire.EchoFullSize} {
		r := c.checkCall(probeCtx, ctl.Request{Op: ctl.PingOp, Target: resolvedTarget, Size: size})
		if r.Echo == nil && r.Error == nil {
			r.Error = missingCheckResult("Missing echo result")
		}
		if r.Echo != nil {
			ok++
		}
		result.Echoes = append(result.Echoes, checkEcho{Size: size, Echo: r.Echo, Error: r.Error})
	}

	// ECHO may establish a route. Use the initial plan only to resolve the
	// target and to retain estimates if the final snapshot is unavailable.
	r = c.checkCall(ctx, ctl.Request{Op: ctl.RoutePlanOp, Target: resolvedTarget})
	if r.Error == nil && r.RoutePlan == nil {
		r.Error = missingCheckResult("Missing local route plan")
	}
	if r.Error == nil {
		plan = r.RoutePlan
	} else {
		result.Forward = &checkPath{State: "incomplete", Hops: []checkHop{
			{From: plan.Self, Source: "unknown", Error: r.Error},
		}}
	}
	result.Candidates = plan.Candidates
	query := func(at, destination uint8) (*ctl.Route, *ctl.Problem) {
		r := c.checkCall(probeCtx, ctl.Request{Op: ctl.RouteOp, Target: strconv.Itoa(int(at)), Destination: destination})
		if r.Error == nil && (r.Route == nil || r.Route.Destination != destination) {
			return nil, missingCheckResult("Missing or mismatched route report")
		}
		return r.Route, r.Error
	}
	if result.Forward == nil {
		result.Forward = walkCheckPath(plan, plan.Self, plan.Local.Destination, plan.Forward, query)
	}
	result.Backward = walkCheckPath(plan, plan.Local.Destination, plan.Self, plan.Backward, query)
	result.Changed = checkPathChanged(result)
	code := ctl.ExitOK
	if ok == 0 {
		code = ctl.ExitNetwork
	} else if ok < len(result.Echoes) || result.Forward.State != "complete" || result.Backward.State != "complete" || result.Changed {
		code = ctl.ExitPartial
	}
	return c.printCheck(result, code)
}

func missingCheckResult(message string) *ctl.Problem {
	return &ctl.Problem{Code: "invalid_response", Message: message, Exit: ctl.ExitLocal}
}

func (c *cli) checkCall(ctx context.Context, req ctl.Request) ctl.Response {
	if err := ctx.Err(); err != nil {
		return ctl.Response{Error: ctl.Classify(err)}
	}
	if req.Op == ctl.PingOp || req.Op == ctl.RouteOp {
		// Keep each silence bounded within the absolute command deadline.
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
			req.Timeout = max(1, min(5*time.Second, time.Until(deadline)).Milliseconds())
		}
	}
	r, err := ctl.Call(ctx, c.socket, req, nil)
	if err != nil {
		r.Error = ctl.Classify(err)
	}
	return r
}

func walkCheckPath(plan *ctl.RoutePlan, from, dest uint8, estimate [256]uint8,
	query func(uint8, uint8) (*ctl.Route, *ctl.Problem)) *checkPath {
	path := &checkPath{State: "complete", Hops: make([]checkHop, 0, wire.MaxTTL)}
	var seen [256]bool
	for from != dest {
		if len(path.Hops) == wire.MaxTTL {
			path.State = "ttl_exceeded"
			break
		}
		if !plan.Visible[from] {
			path.State = "unknown_node"
			break
		}
		if seen[from] {
			path.State = "loop"
			break
		}
		seen[from] = true
		step := checkHop{From: from, Source: "snapshot"}
		if from == plan.Self && dest == plan.Local.Destination {
			step.Report = &plan.Local
		} else {
			step.Report, step.Error = query(from, dest)
		}
		if step.Report != nil {
			step.NextHop = step.Report.NextHop
			path.Hops = append(path.Hops, step)
			if step.Report.Revision != plan.Local.Revision {
				path.State = "different_roster"
				break
			}
			if len(path.Hops) > 1 && !step.Report.Relay {
				path.State = "transit_denied"
				break
			}
			if step.NextHop == 0 {
				path.State = "no_route"
				break
			}
		} else {
			step.Source, step.NextHop = "lsa", estimate[from]
			if step.NextHop == 0 || len(path.Hops) > 0 && !plan.Relays[from] {
				step.Source, step.NextHop = "unknown", 0
				path.Hops = append(path.Hops, step)
				path.State = "incomplete"
				break
			}
			path.Hops = append(path.Hops, step)
			path.State = "estimated"
		}
		from = step.NextHop
	}
	return path
}

func checkPathChanged(result checkResult) bool {
	generations := make(map[uint8]uint64, 2*wire.MaxTTL)
	for _, path := range []*checkPath{result.Forward, result.Backward} {
		for _, hop := range path.Hops {
			if hop.Report == nil {
				continue
			}
			generation := hop.Report.Generation
			if previous, ok := generations[hop.From]; ok && previous != generation {
				return true
			}
			generations[hop.From] = generation
		}
	}
	var prior *ctl.Echo
	for _, attempt := range result.Echoes {
		e := attempt.Echo
		if e == nil {
			continue
		}
		if prior != nil && pathsDiffer(prior, e) {
			return true
		}
		prior = e
		for i, path := range []*checkPath{result.Forward, result.Backward} {
			if len(path.Hops) == 0 || path.Hops[0].Report == nil {
				continue
			}
			first := [2]uint8{e.FirstHop, e.ReturnFirstHop}[i]
			if path.Hops[0].NextHop != first {
				return true
			}
		}
	}
	return false
}

func (c *cli) printCheck(result checkResult, code int) int {
	if c.json {
		return c.emit(result, code)
	}
	var text strings.Builder
	if result.TCP != nil {
		printTCPCheck(&text, result.TCP)
	} else if s := result.Status; s != nil {
		writeMeshStatus(&text, s)
		fmt.Fprintf(&text, "Roster: %d accepted\n", s.Accepted.Version)
		if s.SystemDNS != "" {
			fmt.Fprintf(&text, "System DNS: %s\n", strings.ReplaceAll(s.SystemDNS, "_", " "))
		}
	} else {
		if len(result.Candidates) != 0 {
			text.WriteString("Transport candidates\n")
			for _, candidate := range result.Candidates {
				printCandidate(&text, candidate)
			}
		}
		for _, attempt := range result.Echoes {
			if attempt.Echo != nil {
				fmt.Fprintf(&text, "ECHO %d bytes: RTT %s\n", attempt.Size, time.Duration(attempt.Echo.RTT))
			} else {
				fmt.Fprintf(&text, "ECHO %d bytes: %s\n", attempt.Size, attempt.Error.Message)
			}
		}
		for _, item := range []struct {
			name string
			path *checkPath
		}{{"Forward", result.Forward}, {"Return", result.Backward}} {
			fmt.Fprintf(&text, "%s path (%s)\n", item.name, strings.ReplaceAll(item.path.State, "_", " "))
			for _, hop := range item.path.Hops {
				if hop.NextHop == 0 {
					fmt.Fprintf(&text, "  %d: %s", hop.From, hop.Source)
				} else {
					fmt.Fprintf(&text, "  %d -> %d (%s)", hop.From, hop.NextHop, hop.Source)
				}
				if r := hop.Report; r != nil {
					if r.Transport != 0 {
						fmt.Fprintf(&text, " %s", transport(r.Transport))
					}
					if r.CostMS != 0 {
						fmt.Fprintf(&text, " cost=%dms", r.CostMS)
					}
					if r.RTTMicroseconds != 0 {
						fmt.Fprintf(&text, " rtt=%s (age %dms)", time.Duration(r.RTTMicroseconds)*time.Microsecond, r.RTTAgeMS)
					}
					switch r.MTU {
					case wire.RouteMTUConfirmed:
						fmt.Fprintf(&text, " mtu=%d (age %dms)", r.MTUSize, r.MTUAgeMS)
					case wire.RouteMTUStale:
						fmt.Fprintf(&text, " mtu=%d (stale, age %dms)", r.MTUSize, r.MTUAgeMS)
					}
				}
				if hop.Error != nil {
					fmt.Fprintf(&text, " [%s]", hop.Error.Message)
				}
				text.WriteByte('\n')
			}
		}
		if result.Changed {
			text.WriteString("Observed routes changed during the check\n")
		}
	}
	if output := c.print("%s", text.String()); output != ctl.ExitOK {
		return output
	}
	return code
}

func printCandidate(out *strings.Builder, c node.CandidateStatus) {
	fmt.Fprintf(out, "  %s", strings.ToUpper(string(c.Profile)))
	if c.IPFamily != 0 {
		fmt.Fprintf(out, " IPv%d", c.IPFamily)
	}
	if c.Name != "" {
		fmt.Fprintf(out, " %s", c.Name)
	}
	if c.Address.IsValid() {
		fmt.Fprintf(out, " %s", c.Address)
	} else if c.Host != "" {
		fmt.Fprintf(out, " %s", c.Host)
	}
	if c.Ready {
		out.WriteString(" [ready]")
	}
	if c.Latest == nil {
		out.WriteString(", untested\n")
		return
	}
	writeObservation := func(p *node.ProbeObservation) {
		fmt.Fprintf(out, "%s %s %s ago", strings.ReplaceAll(string(p.Stage), "_", " "),
			strings.ReplaceAll(string(p.Result), "_", " "), time.Duration(p.AgeMS)*time.Millisecond)
	}
	out.WriteString(", ")
	writeObservation(c.Latest)
	if p := c.LastFailure; p != nil && *p != *c.Latest {
		out.WriteString(" (previous ")
		writeObservation(p)
		out.WriteByte(')')
	}
	for _, proof := range []struct {
		name   string
		age    *uint32
		latest bool
	}{
		{"TLS", c.TLSAgeMS, false},
		{"Noise", c.NoiseAgeMS, c.Latest.Stage == node.ProbeNoise},
		{"full probe", c.FullAgeMS, c.Latest.Stage == node.ProbeUDPMTU || c.Latest.Stage == node.ProbeStream},
	} {
		if proof.age != nil && !(proof.latest && c.Latest.Result == node.ProbeOK && *proof.age == c.Latest.AgeMS) {
			fmt.Fprintf(out, ", last %s %s ago", proof.name, time.Duration(*proof.age)*time.Millisecond)
		}
	}
	if c.Comparison != nil {
		out.WriteString(", ")
		writeObservation(c.Comparison)
	}
	out.WriteByte('\n')
}
