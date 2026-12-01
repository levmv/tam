package node

import (
	"errors"
	"testing"

	"tam/internal/roster"
)

func TestControlVPNOnWithExitIsAtomic(t *testing.T) {
	env, f := nodePolicy(t, 3, 0)
	env.SOCKS = true
	env.Policy.View.Self.Functions.Exit = true
	// Grant exit only to node 2 (not node 3).
	node2Ref := f.Source.Nodes[1].Identity.Ref()
	updated := false
	for i := range env.Policy.View.Outbound {
		if env.Policy.View.Outbound[i].Node == node2Ref {
			env.Policy.View.Outbound[i].Rights.Exit = true
			updated = true
			break
		}
	}
	if !updated {
		env.Policy.View.Outbound = append(env.Policy.View.Outbound, roster.Grant{
			Node:   node2Ref,
			Rights: roster.Rights{Exit: true},
		})
	}
	n := bootRosterNode(t, env)

	// Start with self selected for local proxy-only use.
	var out []Action
	n.Handle(1, Event{Kind: ControlRequest, Control: Control{ID: 1, Kind: ControlExitUse, Name: f.Source.Nodes[0].Name}}, &out)
	if len(out) != 1 || out[0].Kind != ApplyPolicy || out[0].VPNChange == nil ||
		out[0].VPNChange.On || out[0].VPNChange.Exit.NodeID != 1 {
		t.Fatalf("unexpected self exit selection: %+v", out)
	}
	op, rev := out[0].Op, out[0].Revision
	out = out[:0]
	n.Handle(2, Event{Kind: PolicyDone, Op: op, Revision: rev}, &out)
	if len(out) != 1 || out[0].Kind != ReplyControl || out[0].Err != nil || n.env.VPN.Exit.NodeID != 1 {
		t.Fatalf("self exit commit failed: %+v, vpn=%+v", out, n.env.VPN)
	}

	// Failed "vpn on --exit ..." attempts must leave the existing proxy exit untouched.
	for i, tc := range []struct {
		target string
		want   error
	}{
		{"", ErrVPNExit},                    // Self exit cannot be used for full-tunnel VPN.
		{f.Source.Nodes[0].Name, ErrPolicy}, // Explicit self exit.
		{f.Source.Nodes[2].Name, ErrPolicy}, // Peer without exit grant.
		{"unknown-peer", ErrUnknownPeer},    // Unknown peer.
	} {
		out = out[:0]
		n.Handle(Time(3+i), Event{Kind: ControlRequest, Control: Control{ID: uint64(2 + i), Kind: ControlVPNOn, Name: tc.target}}, &out)
		if len(out) != 1 || out[0].Kind != ReplyControl || !errors.Is(out[0].Err, tc.want) {
			t.Fatalf("target %q: got %+v, want %v", tc.target, out, tc.want)
		}
		if n.env.VPN.On || n.env.VPN.Exit.NodeID != 1 || n.roster.transition != nil {
			t.Fatalf("failed vpn on %q mutated state: vpn=%+v transition=%v", tc.target, n.env.VPN, n.roster.transition)
		}
	}

	// Valid "vpn on --exit host-002" enables VPN and selects node 2 in one transition.
	out = out[:0]
	n.Handle(10, Event{Kind: ControlRequest, Control: Control{ID: 10, Kind: ControlVPNOn, Name: f.Source.Nodes[1].Name}}, &out)
	if len(out) != 1 || out[0].Kind != ApplyPolicy || out[0].VPNChange == nil ||
		!out[0].VPNChange.On || out[0].VPNChange.Exit != node2Ref {
		t.Fatalf("atomic vpn on --exit produced unexpected action: %+v", out)
	}
	op, rev = out[0].Op, out[0].Revision
	out = out[:0]
	n.Handle(11, Event{Kind: PolicyDone, Op: op, Revision: rev}, &out)
	if len(out) == 0 || out[0].Kind != ReplyControl || out[0].Err != nil {
		t.Fatalf("atomic vpn on commit failed: %+v", out)
	}
	releaseActions(out[1:])
	if !n.env.VPN.On || n.env.VPN.Exit != node2Ref {
		t.Fatalf("atomic vpn on did not update env.VPN: %+v", n.env.VPN)
	}
}
