package sim

import (
	"errors"
	"net/netip"
	"testing"

	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestJoinBootstrapsLatestRoster(t *testing.T) {
	for _, tc := range []struct {
		name      string
		direction join.Direction
		wantErr   error
		delayed   bool
		refresh   bool
		blocked   uint8 // Node whose INIT packets are dropped, or zero.
	}{
		{"dial", join.Dial, nil, false, false, 0},
		{"listen", join.Listen, nil, false, false, 0},
		{"firewall opened late", join.Listen, nil, true, false, 0},
		{"both, peer cannot initiate", join.Both, nil, false, false, 1},
		{"both, new node cannot initiate", join.Both, nil, false, false, 2},
		{"unrelated history", join.Dial, roster.ErrHistory, false, false, 0},
		{"refresh on the same branch", join.Dial, nil, false, true, 0},
		{"refresh on another branch", join.Dial, roster.ErrHistory, false, true, 0},
		{"different signing key", join.Dial, rostersync.ErrRevoked, false, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testBootstrap(t, tc.direction, tc.wantErr, tc.delayed, tc.refresh, tc.blocked)
		})
	}
}

func testBootstrap(t *testing.T, direction join.Direction, wantErr error, delayed, refresh bool, blocked uint8) {
	t.Helper()
	f, err := testnet.New([32]byte{99}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if !delayed {
		f.Source.Groups[1].Members = append(f.Source.Groups[1].Members, f.Source.Nodes[1].Identity.Ref())
	}
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Addresses: []netip.AddrPort{sessionAddress(i)}}}
	}
	if delayed {
		f.Source.Nodes[0].Endpoints[0].Addresses = nil
	}
	limits := roster.DefaultLimits()
	var history [][]byte
	var parents []roster.Revision
	var invitationAnchor, latest roster.Revision
	var raw []byte
	for version := uint64(1); version <= 3; version++ {
		if version == 3 && wantErr == rostersync.ErrRevoked {
			other := keys.DeriveNode([32]byte{40})
			public := roster.Key(other.SignPublic())
			other.Close()
			f.Source.Nodes[1].Identity.SignPublic = public
			f.Service.Members[1].SignHash = roster.KeyHash(public)
		}
		raw, err = f.Publish(version, parents, limits)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		latest = doc.Revision()
		parents = []roster.Revision{latest}
		if version == 2 {
			invitationAnchor = latest
		}
		if version != 3 {
			history = append(history, doc.HeaderBytes())
		}
	}
	var original roster.Revision
	if refresh {
		original = invitationAnchor
		invitationAnchor = latest
		if wantErr == roster.ErrHistory {
			genesis, err := roster.ParseSignedHeader(history[0], f.Service.NetPublic, limits)
			if err != nil {
				t.Fatal(err)
			}
			_, other := branchDocument(t, rosterWorld{f: f}, genesis.Revision())
			original = other.Revision()
		}
	} else if wantErr == roster.ErrHistory {
		invitationAnchor.Hash[0] ^= 1
	}
	i := join.Invite{RequestHash: roster.Key{3}, NetPublic: f.Service.NetPublic, NodeID: 2, Anchor: invitationAnchor,
		Bootstrap: join.Bootstrap{PeerID: 1, PeerKey: roster.Key(f.Nodes[0].DHPublic())}}
	if direction&join.Dial != 0 {
		i.Bootstrap.DialTo = sessionAddress(0)
	}
	if direction&join.Listen != 0 {
		i.Bootstrap.ListenAt = sessionAddress(1)
	}
	w := testWorld(t, 601, Options{})
	if blocked != 0 {
		if err := w.SetPath(sessionAddress(int(blocked-1)), sessionAddress(int(2-blocked)), Path{LossPermille: 1000, LossKind: wire.KindInit}); err != nil {
			t.Fatal(err)
		}
	}
	peer, err := w.AddRoster(sessionAddress(0), RosterHost{Keys: f.Nodes[0], Initial: raw, History: history,
		Config: node.RosterConfig{Pins: f.Service, Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := w.AddRoster(sessionAddress(1), RosterHost{Keys: f.Nodes[1],
		Config: node.RosterConfig{Invite: &i, Anchor: original, JoinBinds: [2]netip.AddrPort{sessionAddress(1)}, Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	if blocked != 0 {
		if err := w.Crash(id); err != nil {
			t.Fatal(err)
		}
	}
	public := netip.MustParseAddrPort("203.0.113.41:50555")
	if direction == join.Listen {
		if err := w.SetNAT(peer, sessionAddress(0), public); err != nil {
			t.Fatal(err)
		}
		if err := w.SetNATIdleTimeout(peer, sessionAddress(0), node.Second/100); err != nil {
			t.Fatal(err)
		}
	}
	if direction&join.Listen != 0 {
		if delayed {
			if err := w.SetPath(public, sessionAddress(1), Path{LossPermille: 1000}); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.RunUntil(node.Second / 20); err != nil {
			t.Fatal(err)
		}
		if err := w.Control(peer, node.Control{Kind: node.ControlBootstrap, Peer: 2, Revision: latest,
			PeerKey: roster.Key(f.Nodes[1].DHPublic())}); err != nil {
			t.Fatal(err)
		}
		if blocked != 0 {
			// The inviting node can already be sending before the invitation
			// is pasted on the joining node.
			if err := w.RunUntil(node.Second / 10); err != nil {
				t.Fatal(err)
			}
			if err := w.Restart(id); err != nil {
				t.Fatal(err)
			}
			if err := w.RunUntil(15 * node.Second); err != nil {
				t.Fatal(err)
			}
			if status := w.Engine(id).(*node.Node).Status(); !status.DataReady || status.Accepted != latest {
				t.Fatalf("bootstrap did not use the available direction: %+v", status)
			}
			return
		}
		if delayed {
			// The single bootstrap request must outlast the time needed to open the port.
			if err := w.RunUntil(250 * node.Second); err != nil {
				t.Fatal(err)
			}
			if status := w.Engine(id).(*node.Node).Status(); status.Target.Version != 0 {
				t.Fatal("received a roster while the firewall was closed")
			}
			if err := w.SetPath(public, sessionAddress(1), Path{MinDelay: 1, MaxDelay: 1}); err != nil {
				t.Fatal(err)
			}
			if err := w.RunUntil(295 * node.Second); err != nil {
				t.Fatal(err)
			}
			status := w.Engine(id).(*node.Node).Status()
			if !status.DataReady || status.Accepted != latest {
				t.Fatalf("join did not finish after opening the port: %+v", status)
			}
			return
		}
	}
	if err := w.PlanPolicy(id, PolicyPlan{Delay: 2 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if err := w.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	status := w.Engine(id).(*node.Node).Status()
	if wantErr != nil {
		if status.DataReady || status.Target.Version != 0 || !errors.Is(status.RosterErr, wantErr) {
			t.Fatalf("expected rejection (%v): %+v", wantErr, status)
		}
		return
	}
	if status.DataReady || status.Accepted.Version != 0 || status.Target != latest || !status.PolicyPending {
		t.Fatalf("first policy should still be pending: %+v", status)
	}
	if err := w.InjectTun(id, meshPacket(t, f.Service, 2, 1, 64, false)); err != nil {
		t.Fatal(err)
	}
	if err := w.RunUntil(node.Second + node.Second/10); err != nil {
		t.Fatal(err)
	}
	if got := w.Engine(id).(*node.Node).Status(); got.Counters.PolicyPaused != status.Counters.PolicyPaused+1 || len(w.Tun(peer)) != 0 {
		t.Fatalf("bootstrap allowed ordinary traffic: %+v", got)
	}
	if err := w.Crash(id); err != nil {
		t.Fatal(err)
	}
	if err := w.Restart(id); err != nil {
		t.Fatal(err)
	}
	if err := w.PlanPolicy(id, PolicyPlan{Delay: 2 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if err := w.RunUntil(w.Now() + node.Second); err != nil {
		t.Fatal(err)
	}
	if engine := w.Engine(id).(*node.Node); engine.Policy() != nil || !engine.Status().PolicyPending || engine.Status().DataReady {
		t.Fatal("restart opened ordinary sessions during recovery", engine.Status())
	}
	if err := w.RunUntil(10 * node.Second); err != nil {
		t.Fatal(err)
	}
	status = w.Engine(id).(*node.Node).Status()
	if !status.DataReady || status.Accepted != latest || status.PolicyPending || status.BootEpoch != 2 {
		t.Fatalf("join did not finish after restart: %+v", status)
	}
	for _, h := range history {
		ancestor, err := roster.ParseSignedHeader(h, f.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Store(id).backend.SignedHeader(ancestor.Revision()); err != nil {
			t.Fatalf("missing durable ancestor %v: %v", ancestor.Revision().Version, err)
		}
	}
}

func TestJoinDualStackBootstrapFailsOverAcrossFamilies(t *testing.T) {
	for _, tc := range []struct {
		name           string
		blockIPv4      bool
		blockIPv6      bool
		bindJoinerIPv6 bool
	}{
		{"ipv4 blocked falls over to ipv6", true, false, true},
		{"ipv6 blocked uses ipv4", false, true, true},
		{"ipv4-only host skips ipv6 bind", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := testnet.New([32]byte{103}, 2, false)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			peerV6 := netip.MustParseAddrPort("[2001:db8::1]:7778")
			joinerV6 := netip.MustParseAddrPort("[2001:db8::2]:7778")
			f.Source.Nodes[0].Functions.Relay = true
			f.Source.Nodes[0].Endpoints = []roster.Endpoint{
				{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Addresses: []netip.AddrPort{sessionAddress(0)}, Envelope: envelope.KeySet{Current: envelope.Secret{1}}},
				{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::]:7778"), Addresses: []netip.AddrPort{peerV6}, Envelope: envelope.KeySet{Current: envelope.Secret{2}}},
			}
			f.Source.Nodes[1].Endpoints = []roster.Endpoint{
				{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Envelope: envelope.KeySet{Current: envelope.Secret{3}}},
				{Name: "udp6", Profile: roster.UDP, Listen: netip.MustParseAddrPort("[::]:7778"), Addresses: []netip.AddrPort{joinerV6}, Envelope: envelope.KeySet{Current: envelope.Secret{4}}},
			}
			limits := roster.DefaultLimits()
			raw, err := f.Publish(1, nil, limits)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
			if err != nil {
				t.Fatal(err)
			}
			peerView, err := doc.OpenView(1, f.Nodes[0])
			if err != nil {
				t.Fatal(err)
			}
			joinerView, err := doc.OpenView(2, f.Nodes[1])
			if err != nil {
				t.Fatal(err)
			}
			bootstrap, err := join.DialBootstrap(*joinerView, *peerView)
			if err != nil {
				t.Fatal(err)
			}
			if bootstrap.DialTo != sessionAddress(0) || bootstrap.DialToAlt != peerV6 {
				t.Fatalf("expected both families in bootstrap, got %+v", bootstrap)
			}
			invite := join.Invite{
				RequestHash: roster.Key{7},
				NetPublic:   f.Service.NetPublic,
				NodeID:      2,
				Anchor:      doc.Revision(),
				Bootstrap:   bootstrap,
			}
			w := testWorld(t, 611, Options{})
			if tc.blockIPv4 {
				if err := w.SetPath(sessionAddress(1), sessionAddress(0), Path{LossPermille: 1000}); err != nil {
					t.Fatal(err)
				}
			}
			if tc.blockIPv6 {
				if err := w.SetPath(joinerV6, peerV6, Path{LossPermille: 1000}); err != nil {
					t.Fatal(err)
				}
			}
			peer, err := w.AddRoster(sessionAddress(0), RosterHost{
				Keys:    f.Nodes[0],
				Initial: raw,
				Config:  node.RosterConfig{Pins: f.Service, Limits: limits},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Bind(peer, peerV6); err != nil {
				t.Fatal(err)
			}
			binds := [2]netip.AddrPort{sessionAddress(1)}
			if tc.bindJoinerIPv6 {
				binds[1] = joinerV6
			}
			joiner, err := w.AddRoster(sessionAddress(1), RosterHost{
				Keys:   f.Nodes[1],
				Config: node.RosterConfig{Invite: &invite, JoinBinds: binds, Limits: limits},
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.bindJoinerIPv6 {
				if err := w.Bind(joiner, joinerV6); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.RunUntil(5 * node.Second); err != nil {
				t.Fatal(err)
			}
			status := w.Engine(joiner).(*node.Node).Status()
			if !status.DataReady || status.Accepted != doc.Revision() {
				t.Fatalf("dual-stack bootstrap did not complete: %+v", status)
			}
		})
	}
}
