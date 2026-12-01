//go:build linux && integration

package integration

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

func TestSelectiveConntrackCleanup(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, before := fixturePolicy(t)
	c := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0"}
	after := *before
	after.View.Outbound = append([]roster.Grant(nil), before.View.Outbound...)
	for i := range after.View.Outbound {
		after.View.Outbound[i].Rights.UDP = []roster.Interval{{4242, 4242}}
	}
	for _, ipv6 := range []bool{false, true} {
		source, _ := f.Service.Address(1, ipv6, false)
		destination, _ := f.Service.Address(2, ipv6, false)
		for _, port := range []int{4242, 4243} {
			for _, mark := range []int{netpolicy.AuthorizationMark, 12345} {
				args := []string{"-I", "-p", "udp", "-s", source.String(), "-d", destination.String(), "--sport", fmt.Sprint(10000 + port + mark%100), "--dport", fmt.Sprint(port), "--timeout", "120", "--mark", fmt.Sprint(mark)}
				if out, err := exec.Command("conntrack", args...).CombinedOutput(); err != nil {
					t.Fatalf("insert fixture flow: %v %s", err, out)
				}
			}
		}
	}
	if err := netpolicy.Cleanup(context.Background(), c, rostersync.PolicyChange{Before: before, After: &after}, false, nil, false); err != nil {
		t.Fatal(err)
	}
	list := func(mark int) string {
		t.Helper()
		var result string
		for _, family := range []string{"ipv4", "ipv6"} {
			out, err := exec.Command("conntrack", "-L", "-f", family, "-o", "extended", "--mark", fmt.Sprint(mark)).CombinedOutput()
			if err != nil {
				t.Fatalf("list flows: %v %s", err, out)
			}
			result += string(out)
		}
		return result
	}
	owned := list(netpolicy.AuthorizationMark)
	if strings.Contains(owned, "dport=4243") || strings.Count(owned, "dport=4242") != 2 {
		t.Fatal("cleanup did not preserve exactly the surviving IPv4/IPv6 flows", owned)
	}
	if foreign := list(12345); strings.Count(foreign, "dport=4243") != 2 {
		t.Fatal("cleanup changed foreign connections", foreign)
	}
	if err := netpolicy.Cleanup(context.Background(), c, rostersync.PolicyChange{After: &after}, true, nil, false); err != nil {
		t.Fatal(err)
	}
	if owned = list(netpolicy.AuthorizationMark); strings.Contains(owned, "dport=") {
		t.Fatal("recovery retained owned flow", owned)
	}
	if foreign := list(12345); strings.Count(foreign, "dport=4243") != 2 {
		t.Fatal("recovery changed foreign connections", foreign)
	}
}
