package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"tam/internal/ctl"
	"tam/internal/node"
)

func (c *cli) ipv4Route(ctx context.Context, args []string) int {
	var request ctl.Request
	switch {
	case len(args) == 1 && args[0] == "list":
		request.Op = ctl.StatusOp
	case len(args) >= 1 && args[0] == "set":
		for _, arg := range args[1:] {
			if arg == "--via" || strings.HasPrefix(arg, "--via=") {
				return c.usage(`Use "tam route set PREFIX via PEER"`)
			}
		}
		if len(args) != 4 || args[2] != "via" || !validTarget(args[3]) {
			return c.usage("Expected route set PREFIX via PEER")
		}
		request.Op, request.Target = ctl.RouteAddOp, args[3]
	case len(args) == 2 && args[0] == "rm":
		request.Op = ctl.RouteDelOp
	case len(args) >= 1 && args[0] == "add":
		return c.usage(`Use "tam route set PREFIX via PEER"`)
	case len(args) >= 1 && args[0] == "del":
		return c.usage(`Use "tam route rm PREFIX"`)
	default:
		return c.usage("Expected route list, route set PREFIX via PEER or route rm PREFIX")
	}
	timeout := 5 * time.Second
	if request.Op != ctl.StatusOp {
		prefix, err := netip.ParsePrefix(args[1])
		if err != nil || !prefix.Addr().Is4() || prefix.Bits() < 1 || prefix != prefix.Masked() {
			return c.report(ctl.Classify(node.ErrIPv4Route))
		}
		request.Prefix = prefix
		timeout = ctl.RouteEditTimeout + time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	response, err := ctl.Call(ctx, c.socket, request, nil)
	if err != nil {
		return c.report(ctl.Classify(err))
	}
	if response.Error != nil {
		return c.report(response.Error)
	}
	if request.Op != ctl.StatusOp {
		if c.json {
			return c.emit(response, ctl.ExitOK)
		}
		return ctl.ExitOK
	}
	if response.Status == nil {
		return c.failure(errors.New("missing status"))
	}
	if c.json {
		return c.emit(struct {
			Version int             `json:"schema_version"`
			Routes  []ctl.IPv4Route `json:"ipv4_routes"`
		}{response.Version, response.Status.IPv4Routes}, ctl.ExitOK)
	}
	var output strings.Builder
	writeIPv4Routes(&output, response.Status.IPv4Routes, "")
	return c.print("%s", output.String())
}

func writeIPv4Routes(output *strings.Builder, routes []ctl.IPv4Route, indent string) {
	for _, route := range routes {
		state := strings.ReplaceAll(route.State, "_", " ")
		if route.Via != 0 {
			via := cmp.Or(route.ViaName, fmt.Sprintf("node-%d", route.Via))
			fmt.Fprintf(output, "%s%s via %s (%s)\n", indent, route.Prefix, via, state)
			continue
		}
		fmt.Fprintf(output, "%s%s (%s)\n", indent, route.Prefix, state)
	}
}
