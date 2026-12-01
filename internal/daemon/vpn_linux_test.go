package daemon

import (
	"encoding/json/v2"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
	"tam/internal/storage/memfs"
	"tam/internal/testnet"
)

const selfID = 1

var (
	exitA = roster.NodeRef{NodeID: 2, DHPublic: roster.Key{0xaa}}
	exitB = roster.NodeRef{NodeID: 3, DHPublic: roster.Key{0xbb}}
)

func TestConnectionExitsAcrossPause(t *testing.T) {
	deadline := time.Unix(1000, 0)
	off := node.VPNSettings{Exit: exitA}
	on := node.VPNSettings{On: true, Exit: exitA}
	active := connectionExits{defaultExit: exitA, tcp: exitA}
	paused := connectionExits{tcp: exitA}
	for _, tc := range []struct {
		name          string
		state         vpnState
		now           time.Time
		before, after connectionExits
	}{
		{"off retains TCP", vpnState{VPNSettings: off, Previous: &on, ResumeUntil: deadline}, deadline.Add(-time.Second), active, paused},
		{"on before deadline", vpnState{VPNSettings: on, Previous: &off, ResumeUntil: deadline}, deadline.Add(-time.Second), paused, active},
		{"on at deadline before cleanup ran", vpnState{VPNSettings: on, Previous: &off, ResumeUntil: deadline}, deadline,
			paused, connectionExits{defaultExit: exitA}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, after := tc.state.connectionExits(tc.now)
			if before != tc.before || after != tc.after {
				t.Fatalf("got before %+v after %+v, want before %+v after %+v", before, after, tc.before, tc.after)
			}
		})
	}
}

// A corrupted pause must fail closed: the daemon refuses the state instead of
// keeping connections through an exit it cannot name.
func TestLoadVPNStateValidatesPause(t *testing.T) {
	for _, tc := range []struct {
		name  string
		state vpnState
		good  bool
	}{
		{"off with pause", vpnState{VPNSettings: node.VPNSettings{Exit: exitA}, ResumeUntil: time.Unix(1, 0)}, true},
		{"on without pause", vpnState{VPNSettings: node.VPNSettings{On: true, Exit: exitA}}, true},
		{"off without pause", vpnState{VPNSettings: node.VPNSettings{Exit: exitA}}, true},
		{"pause without an exit", vpnState{ResumeUntil: time.Unix(1, 0)}, false},
		{"pause on the local node", vpnState{VPNSettings: node.VPNSettings{Exit: roster.NodeRef{NodeID: selfID, DHPublic: roster.Key{1}}}, ResumeUntil: time.Unix(1, 0)}, false},
		{"pause while on", vpnState{
			VPNSettings: node.VPNSettings{On: true, Exit: exitA},
			ResumeUntil: time.Unix(1, 0),
		}, false},
		{"pause across an exit change", vpnState{
			VPNSettings: node.VPNSettings{Exit: exitA},
			Previous:    &node.VPNSettings{Exit: exitB},
			ResumeUntil: time.Unix(1, 0),
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := memfs.New()
			raw, err := json.Marshal(tc.state)
			if err != nil {
				t.Fatal(err)
			}
			if err := storage.ReplaceFile(files, vpnStateFile, raw); err != nil {
				t.Fatal(err)
			}
			_, err = loadVPNState(files, selfID)
			if tc.good && err != nil {
				t.Fatalf("valid state rejected: %v", err)
			}
			if !tc.good && !errors.Is(err, storage.ErrCorrupt) {
				t.Fatalf("accepted invalid state, got %v", err)
			}
		})
	}
}

// The worker expires flows only in the settled off state. Edits keep their own
// deadline handling, and an on state never carries a pause.
func TestPauseExpiredOnlyInSettledOffState(t *testing.T) {
	deadline := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		state vpnState
		now   time.Time
		want  bool
	}{
		{"before the deadline", vpnState{VPNSettings: node.VPNSettings{Exit: exitA}, ResumeUntil: deadline}, deadline.Add(-time.Second), false},
		{"at the deadline", vpnState{VPNSettings: node.VPNSettings{Exit: exitA}, ResumeUntil: deadline}, deadline, true},
		{"after the deadline", vpnState{VPNSettings: node.VPNSettings{Exit: exitA}, ResumeUntil: deadline}, deadline.Add(time.Hour), true},
		{"no pause", vpnState{VPNSettings: node.VPNSettings{Exit: exitA}}, deadline.Add(time.Hour), false},
		{"edit in progress", vpnState{
			VPNSettings: node.VPNSettings{Exit: exitA},
			Previous:    &node.VPNSettings{On: true, Exit: exitA},
			ResumeUntil: deadline,
		}, deadline.Add(time.Hour), false},
		{"pause while on", vpnState{
			VPNSettings: node.VPNSettings{On: true, Exit: exitA},
			ResumeUntil: deadline,
		}, deadline.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.pauseExpired(tc.now); got != tc.want {
				t.Fatalf("pauseExpired = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestKeepConnectionsDropsIPv6WhenExitIPv6Disabled(t *testing.T) {
	f, err := testnet.New([32]byte{77}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[1].Functions = roster.Functions{Exit: true, ExitIPv6: true}
	clientRef, exitRef := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &clientRef},
		Destination: roster.Selector{Kind: "node", Node: &exitRef},
		Rights:      roster.Rights{Exit: true},
	}}
	publish := func(version uint64, parents []roster.Revision) *rostersync.Policy {
		raw, err := f.Publish(version, parents, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		local, err := rostersync.OpenLocal(doc, f.Service, f.Nodes[0])
		if err != nil || local.Policy == nil {
			t.Fatal(err, local)
		}
		return local.Policy
	}
	before := publish(1, nil)
	f.Source.Nodes[1].Functions.ExitIPv6 = false
	after := publish(2, []roster.Revision{before.Revision})

	exits := connectionExits{defaultExit: exitRef, tcp: exitRef}
	keep := (ipv4RouteState{}).keepConnections(rostersync.PolicyChange{Before: before, After: after}, exits, exits)
	if keep == nil {
		t.Fatal("keepConnections returned nil across ExitIPv6 change")
	}
	if !keep(netip.MustParseAddr("1.1.1.1"), unix.IPPROTO_TCP) {
		t.Fatal("disabling ExitIPv6 dropped an IPv4 VPN connection")
	}
	if keep(netip.MustParseAddr("2606:4700:4700::1111"), unix.IPPROTO_TCP) {
		t.Fatal("disabling ExitIPv6 retained an IPv6 VPN connection")
	}
}
