//go:build linux && integration

package integration

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// Capture state before another probe can change the flow. Keep the successful
// path free of extra socket queries or packet tracing.
func logUDPFailure(t *testing.T, hosts [2]*testHost, local string, endpoint netip.AddrPort) {
	t.Helper()
	for i, h := range hosts {
		r := h.request(t, hostCommand{Operation: "diagnostic"})
		t.Logf("node %d UDP diagnostic: %+v (query error: %q)", i+1, r.Diagnostic, r.Error)
		for _, device := range []string{"tam0", fmt.Sprintf("veth%d", i+1)} {
			logNamespaceCommand(t, h, "ip", "-s", "link", "show", "dev", device)
		}
		family := "ipv4"
		if endpoint.Addr().Is6() {
			family = "ipv6"
		}
		cmd := []string{"conntrack", "-L", "-f", family, "-p", "udp", "-d", endpoint.Addr().String(), "--dport", strconv.Itoa(int(endpoint.Port())), "-o", "extended,id"}
		if source, err := netip.ParseAddrPort(local); err == nil {
			cmd = append(cmd, "-s", source.Addr().String(), "--sport", strconv.Itoa(int(source.Port())))
		}
		logNamespaceCommand(t, h, cmd...)
	}
}

func logNamespaceCommand(t *testing.T, h *testHost, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	cmd := append([]string{"-t", strconv.Itoa(h.command.Process.Pid), "-n"}, args...)
	out, err := exec.CommandContext(ctx, "nsenter", cmd...).CombinedOutput()
	t.Logf("%v (%v)\n%s", args, err, out)
}
