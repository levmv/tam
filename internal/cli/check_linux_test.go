package cli

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

func TestCheckDistinguishesSnapshotsAndEstimates(t *testing.T) {
	rev := ctl.Revision{Version: 5, Hash: "roster"}
	plan := ctl.RoutePlan{Self: 1, Local: ctl.Route{Destination: 4, NextHop: 3, Revision: rev}}
	for id := 1; id <= 4; id++ {
		plan.Visible[id] = true
	}
	plan.Relays[2], plan.Relays[3] = true, true
	// The locally installed hop was retained by hysteresis.
	plan.Forward[1], plan.Forward[3] = 2, 4
	plan.Backward[4], plan.Backward[2] = 3, 1
	query := func(at, dest uint8) (*ctl.Route, *ctl.Problem) {
		switch {
		case at == 3 && dest == 4:
			return nil, &ctl.Problem{Code: "timeout", Message: "No report"}
		case at == 4 && dest == 1:
			return &ctl.Route{Destination: 1, NextHop: 2, Revision: rev}, nil
		case at == 2 && dest == 1:
			return &ctl.Route{Destination: 1, NextHop: 1, Revision: rev, Relay: true, Generation: 7}, nil
		}
		t.Fatalf("unexpected reporter %d for %d", at, dest)
		return nil, nil
	}
	forward := walkCheckPath(&plan, 1, 4, plan.Forward, query)
	back := walkCheckPath(&plan, 4, 1, plan.Backward, query)
	if forward.State != "estimated" || len(forward.Hops) != 2 || forward.Hops[0].NextHop != 3 || forward.Hops[0].Source != "snapshot" ||
		forward.Hops[1].Source != "lsa" || forward.Hops[1].Report != nil || forward.Hops[1].Error.Code != "timeout" {
		t.Fatalf("forward: %+v", forward)
	}
	if back.State != "complete" || len(back.Hops) != 2 || back.Hops[0].NextHop != 2 || back.Hops[1].Report.Generation != 7 {
		t.Fatalf("return: %+v", back)
	}
	result := checkResult{Forward: forward, Backward: back, Echoes: []checkEcho{{Echo: &ctl.Echo{FirstHop: 3, ReturnFirstHop: 2}}}}
	if checkPathChanged(result) {
		t.Fatal("asymmetric paths were mistaken for a route change")
	}
	result.Echoes[0].Echo.FirstHop = 2
	if !checkPathChanged(result) {
		t.Fatal("different first hop during ECHO was not reported")
	}
}

func TestCheckStopsAtIncompatibleSnapshot(t *testing.T) {
	rev := ctl.Revision{Version: 2, Hash: "current"}
	plan := ctl.RoutePlan{Self: 1, Local: ctl.Route{Destination: 4, NextHop: 2, Revision: rev}}
	for id := 1; id <= 4; id++ {
		plan.Visible[id] = true
	}
	for _, test := range []struct {
		name string
		hop  uint8
		role bool
		rev  ctl.Revision
	}{
		{"loop", 1, true, rev},
		{"different_roster", 4, true, ctl.Revision{Version: 2, Hash: "other"}},
		{"transit_denied", 4, false, rev},
		{"no_route", 0, true, rev},
		{"unknown_node", 5, true, rev},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := walkCheckPath(&plan, 1, 4, plan.Forward, func(at, dest uint8) (*ctl.Route, *ctl.Problem) {
				if at != 2 {
					t.Fatalf("unexpected reporter %d", at)
				}
				return &ctl.Route{Destination: dest, NextHop: test.hop, Revision: test.rev, Relay: test.role}, nil
			})
			if path.State != test.name || len(path.Hops) != 2 {
				t.Fatalf("path: %+v", path)
			}
		})
	}
}

type checkDeadlineBackend struct {
	requests    chan node.ControlKind
	echoStarted atomic.Bool
}

func (b *checkDeadlineBackend) Control(ctx context.Context, c node.Control) (node.Action, error) {
	b.requests <- c.Kind
	switch c.Kind {
	case node.ControlRoutePlan:
		p := &node.RoutePlan{Self: 1, Local: wire.RouteReport{Target: 2, NextHop: 2, RosterVersion: 1, RosterHash: [32]byte{1}}}
		p.Visible[1], p.Visible[2], p.Backward[2] = true, true, 1
		if b.echoStarted.Load() {
			p.Candidates = []node.CandidateStatus{{Profile: roster.TCP, Latest: &node.ProbeObservation{Stage: node.ProbeConnect, Result: node.ProbeRefused}}}
		}
		return node.Action{Target: p}, nil
	case node.ControlPing:
		b.echoStarted.Store(true)
		<-ctx.Done()
		time.Sleep(10 * time.Millisecond)
		return node.Action{}, ctx.Err()
	}
	return node.Action{}, node.ErrUnsupported
}

func (*checkDeadlineBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func testCLIWithBackend(t *testing.T, backend ctl.Backend) (*cli, *bytes.Buffer) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "control.sock")
	server, err := ctl.Listen(path, os.Getegid(), 1, backend)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	out := new(bytes.Buffer)
	return &cli{out: out, errOut: io.Discard, json: true, socket: path}, out
}

func TestLocalCheckSystemDNS(t *testing.T) {
	check := func(name string, status node.Status, want int) {
		t.Run(name, func(t *testing.T) {
			c, out := testCLIWithBackend(t, statusBackend{Status: status})
			if code := c.check(t.Context(), nil); code != want {
				t.Fatalf("exit %d, want %d, output %s", code, want, out)
			}
			var result checkResult
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Status == nil || result.Status.SystemDNS != status.SystemDNS {
				t.Fatalf("missing DNS state in check output: %s", out)
			}
		})
	}
	check("unreported", node.Status{DataReady: true}, ctl.ExitOK)
	for _, state := range []string{"ready", "manual", "disabled", "pending"} {
		check(state, node.Status{DataReady: true, SystemDNS: state}, ctl.ExitOK)
	}
	for _, state := range []string{"resolved_unavailable", "domain_conflict", "setup_failed", "probe_failed"} {
		check(state, node.Status{DataReady: true, SystemDNS: state}, ctl.ExitPartial)
	}
	// A local failure takes precedence over an automatic DNS failure.
	check("mesh_unready", node.Status{SystemDNS: "setup_failed"}, ctl.ExitLocal)
	check("local_error", node.Status{DataReady: true, SystemDNS: "probe_failed", DNSErr: node.ErrExitDNSUpstream}, ctl.ExitLocal)
}

func TestCheckDoesNotRenewDeadlineForOtherProbes(t *testing.T) {
	b := &checkDeadlineBackend{requests: make(chan node.ControlKind, 4)}
	c, out := testCLIWithBackend(t, b)
	if code := c.check(t.Context(), []string{"2", "--timeout", "250ms"}); code != ctl.ExitNetwork {
		t.Fatalf("code %d, output %s", code, out)
	}
	var result checkResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Echoes) != 2 ||
		result.Echoes[1].Error == nil || result.Forward == nil || result.Forward.State != "complete" ||
		result.Backward == nil || result.Backward.State != "estimated" || len(result.Candidates) != 1 ||
		result.Candidates[0].Latest == nil || result.Candidates[0].Latest.Result != node.ProbeRefused {
		t.Fatalf("deadline result %s, %v", out, err)
	}
	// The time reserved for the final local snapshot cannot start a ROUTE.
	for {
		select {
		case kind := <-b.requests:
			if kind != node.ControlRoutePlan && kind != node.ControlPing {
				t.Fatalf("new operation %d started beyond the diagnostic budget", kind)
			}
		default:
			return
		}
	}
}

type coldCheckBackend struct {
	ready atomic.Bool
}

func (b *coldCheckBackend) Control(_ context.Context, c node.Control) (node.Action, error) {
	switch c.Kind {
	case node.ControlRoutePlan:
		p := &node.RoutePlan{Self: 1, Local: wire.RouteReport{Target: 2, RosterVersion: 1, RosterHash: [32]byte{1}}}
		p.Visible[1], p.Visible[2] = true, true
		if b.ready.Load() {
			p.Local.NextHop, p.Local.Transport = 2, wire.TransportUDP
		}
		return node.Action{Target: p}, nil
	case node.ControlPing:
		b.ready.Store(true)
		return node.Action{Echo: node.EchoResult{Peer: 2, Size: c.Size, RTT: node.Second / 100,
			FirstHop: 2, ReturnFirstHop: 1, Transport: wire.TransportUDP, ReturnTransport: wire.TransportUDP,
			Revision: node.Revision{Version: 1, Hash: [32]byte{1}}}}, nil
	case node.ControlRoute:
		return node.Action{Target: wire.RouteReport{Target: c.RouteTarget, NextHop: 1, Transport: wire.TransportUDP,
			RosterVersion: 1, RosterHash: [32]byte{1}}}, nil
	}
	return node.Action{}, node.ErrUnsupported
}

func (*coldCheckBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func TestCheckReportsPathEstablishedByEcho(t *testing.T) {
	c, out := testCLIWithBackend(t, new(coldCheckBackend))
	code := c.check(t.Context(), []string{"2"})
	var result checkResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || code != ctl.ExitOK || result.Changed ||
		result.Forward == nil || result.Forward.State != "complete" || len(result.Forward.Hops) != 1 || result.Forward.Hops[0].NextHop != 2 ||
		result.Backward == nil || result.Backward.State != "complete" {
		t.Fatalf("code %d, output %s, parse error %v", code, out, err)
	}
}

func TestCheckPrintsCurrentProbeAndEarlierStages(t *testing.T) {
	var out strings.Builder
	tls, noise, full := uint32(2500), uint32(2400), uint32(2300)
	printCandidate(&out, node.CandidateStatus{
		Name: "web", Profile: roster.WSS, IPFamily: 4, Host: "relay.example:443", Ready: true,
		Latest:      &node.ProbeObservation{Stage: node.ProbeReachability, Result: node.ProbeOK, AgeMS: 20},
		LastFailure: &node.ProbeObservation{Stage: node.ProbeUpgrade, Result: node.ProbeTimeout, AgeMS: 3100},
		TLSAgeMS:    &tls, NoiseAgeMS: &noise, FullAgeMS: &full,
	})
	want := "  WSS IPv4 web relay.example:443 [ready], reachability ok 20ms ago (previous upgrade timeout 3.1s ago), last TLS 2.5s ago, last Noise 2.4s ago, last full probe 2.3s ago\n"
	if out.String() != want {
		t.Fatalf("printed candidate %q", out.String())
	}
}
