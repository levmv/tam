package node

import (
	"net/netip"

	"tam/internal/ipcheck"
	"tam/internal/roster"
)

// VPNSettings pins the default exit by identity even while VPN is off.
type VPNSettings struct {
	On   bool           `json:"on"`
	Exit roster.NodeRef `json:"exit,omitzero"`
}

func (s VPNSettings) ActiveExit() roster.NodeRef {
	if s.On {
		return s.Exit
	}
	return roster.NodeRef{}
}

// Scope leaves explicit routes and mesh traffic alone when the default changes.
func (s VPNSettings) Scope(next VPNSettings, mesh4, mesh6 netip.Prefix, routes []IPv4Route) ipcheck.IPv4Scope {
	if s.ActiveExit() == next.ActiveExit() && s.On == next.On {
		return ipcheck.IPv4Scope{}
	}
	scope := ipcheck.IPv4Scope{
		Prefix:     netip.PrefixFrom(netip.IPv4Unspecified(), 0),
		Except:     []netip.Prefix{mesh4},
		IPv6Except: mesh6,
	}
	for _, route := range routes {
		scope.Except = append(scope.Except, route.Prefix)
	}
	return scope
}

type VPNStatus struct {
	On        bool
	Applying  bool
	IPv6      bool
	Exit      uint8
	ExitName  string
	ExitState string
}

func (n *Node) connectVPN(resumed bool) {
	e := n.sessions
	if e == nil {
		return
	}
	peer := e.grantedExit(n.env.VPN.ActiveExit())
	if peer == nil {
		return
	}
	if resumed {
		// Confirm with the selected exit itself, including when the first
		// mesh hop belongs to a relay.
		e.resetE2E(peer, nil)
	} else if peer.e2e != nil && e.e2eCanSend(peer.e2e) {
		return
	}
	e.demandE2E(peer)
}

func (n *Node) controlVPN(c Control, out *[]Action) {
	reply := Action{Kind: ReplyControl, ControlID: c.ID}
	r, e := n.roster, n.sessions
	next := n.env.VPN
	switch {
	case c.Deadline != 0 && n.now >= c.Deadline:
		reply.Err = ErrTimeout
	case r == nil || e == nil || !n.dataReady() || r.transition != nil || r.accepted == nil:
		reply.Err = ErrBusy
	default:
		switch c.Kind {
		case ControlExitUse:
			id := e.knownID(c.Name)
			switch {
			case id == e.self && !next.On && n.env.SOCKS && e.policy.View.Self.Functions.Exit:
				next.Exit = e.policy.View.Self.Identity.Ref()
			case id == e.self:
				reply.Err = ErrPolicy
			case e.peers[id] == nil:
				reply.Err = ErrUnknownPeer
			case !e.exitGrants[id].outbound:
				reply.Err = ErrPolicy
			default:
				next.Exit = e.peers[id].identity.Ref()
			}
		case ControlVPNOn:
			if c.Name != "" {
				id := e.knownID(c.Name)
				switch {
				case id == e.self:
					reply.Err = ErrPolicy
				case e.peers[id] == nil:
					reply.Err = ErrUnknownPeer
				case !e.exitGrants[id].outbound:
					reply.Err = ErrPolicy
				default:
					next.Exit = e.peers[id].identity.Ref()
				}
			} else if !next.On && e.grantedExit(next.Exit) == nil {
				reply.Err = ErrVPNExit
			}
			if reply.Err == nil {
				next.On = true
			}
		case ControlVPNOff:
			next.On = false
		}
		if reply.Err == nil && next != n.env.VPN {
			scope := n.env.VPN.Scope(next, e.pins.IPv4, e.pins.IPv6, n.env.IPv4Routes)
			r.transition = &policyTransition{local: r.accepted, branches: r.records.Branches, step: applyGoal,
				vpnChange: &next, routeScope: scope, editControl: c.ID, timeout: Never, retry: n.now}
			e.discardRoutePackets(scope)
			r.drivePolicy(out)
			return
		}
	}
	*out = append(*out, reply)
}

func (n *Node) vpnStatus() VPNStatus {
	settings := n.env.VPN
	var applying bool
	if r := n.roster; r != nil && r.transition != nil && r.transition.vpnChange != nil {
		settings, applying = *r.transition.vpnChange, true
	}
	status := VPNStatus{On: settings.On, Exit: settings.Exit.NodeID, ExitName: n.sessions.knownName(settings.Exit), Applying: applying || settings.On && !n.dataReady()}
	if !settings.On {
		return status
	}
	if n.sessions != nil {
		if peer := n.sessions.grantedExit(settings.Exit); peer != nil {
			status.IPv6 = n.sessions.grantedIPv6Exit(settings.Exit) != nil
			status.ExitState = "unconfirmed"
			if s := peer.e2e; s != nil {
				switch {
				case !status.Applying && n.sessions.e2eCanSend(s) && n.sessions.routeLink(peer) != nil:
					status.ExitState = "reachable"
				case s.pending != nil || s.recoveryNeeded || n.now < s.wantedUntil:
					status.ExitState = "connecting"
				}
			}
			return status
		}
	}
	status.ExitState = "exit_denied"
	return status
}
