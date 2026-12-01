package cli

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"time"

	"tam/internal/ctl"
	"tam/internal/wire"
)

type pingEvent struct {
	Version int          `json:"schema_version"`
	Event   string       `json:"event"`
	Target  string       `json:"target"`
	Seq     uint64       `json:"seq,omitempty"`
	Echo    *ctl.Echo    `json:"echo,omitempty"`
	Error   *ctl.Problem `json:"error,omitempty"`
	Summary *pingSummary `json:"summary,omitempty"`
}

type pingSummary struct {
	Sent    uint64 `json:"sent"`
	Replies uint64 `json:"replies"`
	Lost    uint64 `json:"lost"`
}

type pingFlags struct {
	count   uint64
	timeout time.Duration
	size    uint
}

func (o *pingFlags) register(fs *flag.FlagSet) {
	fs.Func("count", "stop after `N` requests (omit to run until interrupted)", func(raw string) error {
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || value == 0 {
			return fmt.Errorf("count must be a positive integer")
		}
		o.count = value
		return nil
	})
	fs.DurationVar(&o.timeout, "timeout", 5*time.Second, "per-request timeout")
	fs.UintVar(&o.size, "size", wire.EchoShortSize, "echo payload size in bytes: 64 or 1280")
}

func (c *cli) ping(ctx context.Context, args []string) int {
	flags := commandFlags("ping")
	var opts pingFlags
	opts.register(flags)
	pos, err := parseFlags(flags, args)
	if err != nil {
		return c.flagUsage(flags, err)
	}
	if opts.timeout < time.Millisecond || opts.timeout > ctl.MaxPingTimeout || opts.size != wire.EchoShortSize && opts.size != wire.EchoFullSize {
		return c.usage("Invalid ping count, timeout or size")
	}
	if len(pos) != 1 || !validTarget(pos[0]) {
		return c.usage("ping needs a peer name or node ID")
	}
	target := pos[0]
	count, limit := opts.count, &opts.timeout
	req := ctl.Request{Op: ctl.PingOp, Target: target, Size: uint16(opts.size), Timeout: limit.Milliseconds()}
	event := pingEvent{Version: ctl.Version, Event: "start", Target: target}
	if c.json && c.emit(event, ctl.ExitOK) != ctl.ExitOK {
		return ctl.ExitLocal
	}
	var summary pingSummary
	var previous *ctl.Echo
	var failure *ctl.Problem
	for ctx.Err() == nil && (count == 0 || summary.Sent < count) {
		started := time.Now()
		probe, done := context.WithTimeout(ctx, *limit+time.Second)
		r, err := ctl.Call(probe, c.socket, req, nil)
		done()
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			r.Error = ctl.Classify(err)
		}
		if r.Error == nil && r.Echo == nil {
			r.Error = &ctl.Problem{Code: "invalid_response", Message: "Missing echo result", Exit: ctl.ExitLocal}
		}
		if r.Error != nil && r.Error.Exit != ctl.ExitNetwork {
			failure = r.Error
			break
		}
		summary.Sent++
		event = pingEvent{Version: ctl.Version, Target: target, Seq: summary.Sent}
		output := ctl.ExitOK
		if r.Error != nil {
			event.Event, event.Error = "timeout", r.Error
			summary.Lost++
			if !c.json {
				output = c.print("%s: seq=%d timeout\n", target, summary.Sent)
			}
		} else {
			u := r.Echo
			if previous != nil && pathsDiffer(previous, u) {
				event.Event, event.Echo = "path_change", u
				if c.json && c.emit(event, ctl.ExitOK) != ctl.ExitOK {
					return ctl.ExitLocal
				}
			}
			previous = u
			event.Event, event.Echo = "reply", u
			summary.Replies++
			if !c.json {
				output = c.print("%s: seq=%d rtt=%s session_wait=%s budget_wait=%s out=%d/%s back=%d/%s\n", target, summary.Sent, time.Duration(u.RTT), time.Duration(u.SessionWait), time.Duration(u.BudgetWait), u.FirstHop, transport(u.Transport), u.ReturnFirstHop, transport(u.ReturnTransport))
			}
		}
		if c.json {
			output = c.emit(event, ctl.ExitOK)
		}
		if output != ctl.ExitOK {
			return output
		}
		if count != 0 && summary.Sent == count {
			break
		}
		timer := time.NewTimer(time.Until(started.Add(time.Second)))
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	code := ctl.ExitOK
	if failure != nil {
		code = failure.Exit
	} else if summary.Replies == 0 && summary.Sent > 0 {
		code = ctl.ExitNetwork
	} else if summary.Lost > 0 {
		code = ctl.ExitPartial
	}
	if c.json {
		return c.emit(pingEvent{Version: ctl.Version, Event: "summary", Target: target, Summary: &summary, Error: failure}, code)
	}
	if failure != nil {
		return c.report(failure)
	}
	if output := c.print("%s: sent=%d replies=%d lost=%d\n", target, summary.Sent, summary.Replies, summary.Lost); output != ctl.ExitOK {
		return output
	}
	return code
}

func pathsDiffer(a, b *ctl.Echo) bool {
	return a.FirstHop != b.FirstHop || a.Transport != b.Transport || a.ReturnFirstHop != b.ReturnFirstHop || a.ReturnTransport != b.ReturnTransport
}

func transport(id uint8) string {
	switch id {
	case wire.TransportUDP:
		return "udp"
	case wire.TransportTCP:
		return "tcp"
	case wire.TransportWSS:
		return "wss"
	}
	return strconv.FormatUint(uint64(id), 10)
}
