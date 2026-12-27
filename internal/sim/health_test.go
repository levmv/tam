package sim

import (
	"errors"
	"testing"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestPeerHealthOverRelay(t *testing.T) {
	var world *World
	var suspended time.Duration
	var mobileErr error
	wallNow := func() time.Time {
		elapsed := suspended
		if world != nil {
			elapsed += time.Duration(world.Now())
		}
		return time.Unix(wallOriginUnix, 0).Add(elapsed)
	}
	s := newRosterWorldWith(t, 3, func(f *testnet.Network) {
		transitEndpoints(f)
		relay := f.Source.Nodes[1].Identity.Ref()
		for _, i := range []int{0, 2} {
			f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{relay}}
		}
	}, func(env node.Env, state node.LoadedState) node.Engine {
		env.WallNow = wallNow
		return node.New(env, state)
	}, nil, func(env node.Env, state node.LoadedState) node.Engine {
		env.WallNow = wallNow
		env.StatusIssues = func(status *node.Status) {
			status.DNSErr = node.ErrExitDNSUpstream
			status.MobileErr = mobileErr
		}
		return node.New(env, state)
	})
	world = s.w
	counters := wire.InterfaceTraffic{Name: "eth0", RXBytes: 320_000_000_000, TXBytes: 180_000_000_000}
	world.get(s.hosts[2]).interfaceTraffic = []wire.InterfaceTraffic{counters}
	s.run(t, 4*node.Second)
	request := func(c node.Control) Response {
		t.Helper()
		c.Deadline = s.w.Now() + node.Second
		if err := s.w.Control(s.hosts[0], c); err != nil {
			t.Fatal(err)
		}
		s.run(t, c.Deadline)
		for _, reply := range s.w.Responses(s.hosts[0]) {
			if reply.ID == c.ID {
				return reply
			}
		}
		t.Fatalf("missing response to control request %d", c.ID)
		return Response{}
	}
	before := request(node.Control{ID: 1, Kind: node.ControlStatus, Name: "3"})
	if len(before.Peers) != 1 || before.Peers[0].NextHop != 2 || before.Peers[0].LastReplyAge != 0 {
		t.Fatalf("topology announced a route but did not prove recent contact: %+v", before.Peers)
	}
	query := func(id uint64, signer [32]byte, expires int64) Response {
		t.Helper()
		signature, err := s.f.Keys.Sign(wire.HealthPermitMessage(signer, expires))
		if err != nil {
			t.Fatal(err)
		}
		return request(node.Control{ID: id, Kind: node.ControlHealth, Peer: 3, Base: s.initial,
			Health: &wire.HealthPermit{Expires: expires, Signature: signature}})
	}
	if reply := query(2, s.f.Nodes[0].DHPublic(), wallOriginUnix+60); reply.Err != nil || reply.Health == nil ||
		reply.Health.Issues != wire.HealthDNS || len(reply.Health.Traffic) != 1 || reply.Health.Traffic[0] != counters {
		t.Fatalf("missing verified health report from the endpoint: %+v", reply)
	}
	seen := request(node.Control{ID: 3, Kind: node.ControlStatus, Name: "3"})
	if len(seen.Peers) != 1 || seen.Peers[0].LastReplyAge <= 0 {
		t.Fatalf("the health reply did not update the endpoint's last-seen age: %+v", seen.Peers)
	}
	if reply := query(4, s.f.Nodes[1].DHPublic(), wallOriginUnix+60); reply.Err != node.ErrTimeout || reply.Health != nil {
		t.Fatalf("permit granted to the relay was accepted from another node: %+v", reply)
	}
	if reply := query(5, s.f.Nodes[0].DHPublic(), wallOriginUnix+3); reply.Err != node.ErrTimeout || reply.Health != nil {
		t.Fatalf("expired permit was accepted: %+v", reply)
	}
	after := request(node.Control{ID: 6, Kind: node.ControlStatus, Name: "3"})
	if len(after.Peers) != 1 || after.Peers[0].LastReplyAge <= seen.Peers[0].LastReplyAge {
		t.Fatalf("unanswered requests refreshed the last-seen age: %+v", after.Peers)
	}
	suspended = 2 * time.Hour
	wake := request(node.Control{ID: 7, Kind: node.ControlStatus, Name: "3"})
	if len(wake.Peers) != 1 || wake.Peers[0].LastReplyAge < node.Time(suspended) {
		t.Fatalf("last-seen age omitted suspended time: %+v", wake.Peers)
	}
	mobileErr = errors.New("mobile listener unavailable")
	if reply := query(8, s.f.Nodes[0].DHPublic(), wallNow().Add(time.Minute).Unix()); reply.Err != nil || reply.Health == nil ||
		reply.Health.Issues != wire.HealthDNS|wire.HealthProxy || len(reply.Health.Traffic) != 1 || reply.Health.Traffic[0] != counters {
		t.Fatalf("unexpected endpoint health after suspend: %+v", reply.Health)
	}
}
