package sim

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

type sessionWorld struct {
	world    *World
	fixture  *testnet.Network
	policies []*node.Policy
	hosts    []HostID
	nodes    []*node.Node
	sent     [][]sentPacket
	metrics  []linkMetrics
}

type linkMetrics struct {
	pending, operations, usable int
	lastReady                   node.Time
}

type sentPacket struct {
	at, expires   node.Time
	local, remote netip.AddrPort
	data          []byte
	stream        bool
}
type recordingNode struct {
	*node.Node
	packets *[]sentPacket
	metrics *linkMetrics
}

func (r *recordingNode) Handle(now node.Time, ev node.Event, out *[]node.Action) {
	start := len(*out)
	r.Node.Handle(now, ev, out)
	if r.packets == nil {
		return
	}
	s := r.Node.Status()
	r.metrics.pending = max(r.metrics.pending, s.PendingLinks)
	r.metrics.operations = max(r.metrics.operations, s.Pending)
	if s.UsableLinks > r.metrics.usable {
		r.metrics.usable = s.UsableLinks
		r.metrics.lastReady = now
	}
	for _, a := range (*out)[start:] {
		if a.Kind == node.Send && len(*r.packets) < 2048 {
			*r.packets = append(*r.packets, sentPacket{at: now, expires: a.Expires, local: a.Packet.Local, remote: a.Packet.Remote,
				data: bytes.Clone(a.Packet.Buffer.Bytes()), stream: a.Packet.Stream != nil})
		}
	}
}

func newSessionWorld(t testing.TB, seed uint64, both bool) sessionWorld {
	return newSessionWorldN(t, seed, 2, both)
}
func newSessionWorldN(t testing.TB, seed uint64, count int, both bool, configure ...func(*testnet.Network)) sessionWorld {
	t.Helper()
	return newSessionWorldWithOptions(t, seed, count, both, Options{}, configure...)
}

func newSessionWorldWithOptions(t testing.TB, seed uint64, count int, both bool, options Options, configure ...func(*testnet.Network)) sessionWorld {
	t.Helper()
	f, err := testnet.New([32]byte{73}, count, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	for i := range f.Source.Nodes {
		n := &f.Source.Nodes[i]
		n.Functions.Relay = true
		if i > 0 && !both {
			n.ConnectRelays = roster.RelaySelection{}
		}
		n.Endpoints = []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Addresses: []netip.AddrPort{sessionAddress(i)}}}
	}
	for _, change := range configure {
		change(f)
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if count > 64 {
		options.MaxEvents = 16384
		options.MaxTrace = 1_000_000
	}
	w := testWorld(t, seed, options)
	s := sessionWorld{world: w, fixture: f, nodes: make([]*node.Node, count), sent: make([][]sentPacket, count), metrics: make([]linkMetrics, count)}
	for i, key := range f.Nodes {
		view, err := doc.OpenView(uint8(i+1), key)
		if err != nil {
			t.Fatal(err)
		}
		policy := &node.Policy{Service: doc.Service(), View: *view, Revision: doc.Revision()}
		s.policies = append(s.policies, policy)
		h, err := w.Add(sessionAddress(i), node.LoadedState{}, func(env node.Env, st node.LoadedState) node.Engine {
			env.Keys, env.Policy = key, policy
			s.nodes[i] = node.New(env, st)
			return &recordingNode{Node: s.nodes[i], packets: &s.sent[i], metrics: &s.metrics[i]}
		})
		if err != nil {
			t.Fatal(err)
		}
		s.hosts = append(s.hosts, h)
	}
	return s
}

func sessionAddress(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 7777)
}

func (s sessionWorld) link(i int) node.LinkStatus {
	return s.nodes[i].Link(uint8(2-i), false)
}

func TestLinkHandshakeConfirmationAndMTU(t *testing.T) {
	for _, both := range []bool{false, true} {
		s := newSessionWorld(t, 101, both)
		if err := s.world.RunUntil(node.Second / 10); err != nil {
			t.Fatal(err)
		}
		for i := range s.hosts {
			status := s.nodes[i].Status()
			l := s.link(i)
			if !l.Usable || l.Pending || l.PeerEpoch != 1 || status.BootEpoch != 1 {
				t.Fatalf("host %d: link=%+v status=%+v", i, l, status)
			}
		}
	}
}

func TestLinkResponseBeforeSendCompletion(t *testing.T) {
	s := newSessionWorld(t, 102, false)
	if err := s.world.PlanSend(s.hosts[0], SendPlan{CompletionDelay: node.Second / 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable || !s.link(1).Usable {
		t.Fatal("early response did not complete the exchange", s.link(0), s.link(1))
	}
	index := s.link(0).Index
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if s.link(0).Index != index || s.link(0).Pending {
		t.Fatal("late SendDone restarted a completed stage")
	}
}

func packetsOfKind(packets []sentPacket, kind wire.Kind) []sentPacket {
	var result []sentPacket
	for _, p := range packets {
		m, err := wire.DecodeLink(p.data)
		if err == nil && m.Kind == kind {
			result = append(result, p)
		}
	}
	return result
}

func TestLinkLossRetransmitsOriginalHandshake(t *testing.T) {
	for _, lostInit := range []bool{false, true} {
		s := newSessionWorld(t, 201, lostInit)
		source, dest := addressB, addressA
		if lostInit {
			source, dest = dest, source
		}
		if err := s.world.SetPath(source, dest, Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(node.Second * 3 / 2); err != nil {
			t.Fatal(err)
		}
		sender, kind := 1, wire.KindResp
		if lostInit {
			sender, kind = 0, wire.KindInit
		}
		packets := packetsOfKind(s.sent[sender], kind)
		if len(packets) < 2 {
			t.Fatalf("no retry for %v: %+v", kind, packets)
		}
		if !bytes.Equal(packets[0].data, packets[1].data) {
			t.Fatal("retry changed handshake bytes")
		}
		if !lostInit && packets[1].at-packets[0].at < node.Second {
			t.Fatal("cached response exceeded its rate")
		}
		if err := s.world.SetPath(source, dest, Path{}); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(4 * node.Second); err != nil {
			t.Fatal(err)
		}
		if !s.link(0).Usable || !s.link(1).Usable {
			t.Fatal("loss recovery did not finish", s.link(0), s.link(1))
		}
		old := packetsOfKind(s.sent[0], wire.KindInit)[0].data
		before := len(packetsOfKind(s.sent[1], wire.KindResp))
		if err := s.world.InjectUDP(addressA, addressB, old); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(4*node.Second + 1); err != nil {
			t.Fatal(err)
		}
		if after := len(packetsOfKind(s.sent[1], wire.KindResp)); after != before {
			t.Fatal("completed responder retained its INIT cache")
		}
	}
}

func TestLinkChangedResponseEnvelopePreservesAttempt(t *testing.T) {
	s := newSessionWorld(t, 202, false)
	if err := s.world.SetPath(addressB, addressA, Path{MinDelay: node.Second / 10, MaxDelay: node.Second / 10}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second / 20); err != nil {
		t.Fatal(err)
	}
	responses := packetsOfKind(s.sent[1], wire.KindResp)
	if len(responses) != 1 {
		t.Fatal("missing delayed response")
	}
	bad := bytes.Clone(responses[0].data)
	binary.LittleEndian.PutUint32(bad[4:8], binary.LittleEndian.Uint32(bad[4:8])^1)
	if binary.LittleEndian.Uint32(bad[4:8]) == 0 {
		binary.LittleEndian.PutUint32(bad[4:8], 2)
	}
	if err := s.world.InjectUDP(addressB, addressA, bad); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second * 3 / 50); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Pending || s.link(0).PeerEpoch != 0 {
		t.Fatal("tampered response changed attempt or peer epoch", s.link(0))
	}
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable {
		t.Fatal("the original valid response no longer worked", s.link(0))
	}
}

func TestLinkLongRTTDoesNotReplaceWaitingAttempt(t *testing.T) {
	for _, rtt := range []node.Time{node.Second * 6 / 5, node.Second * 99 / 10} {
		s := newSessionWorld(t, 203, false)
		path := Path{MinDelay: rtt / 2, MaxDelay: rtt / 2}
		if err := s.world.SetPath(addressA, addressB, path); err != nil {
			t.Fatal(err)
		}
		if err := s.world.SetPath(addressB, addressA, path); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(4 * rtt); err != nil {
			t.Fatal(err)
		}
		if !s.link(0).Usable || !s.link(1).Usable {
			t.Fatal("long RTT did not finish", rtt, s.link(0), s.link(1))
		}
		requests := packetsOfKind(s.sent[0], wire.KindInit)
		for _, p := range requests {
			if !bytes.Equal(requests[0].data, p.data) {
				t.Fatal("RTT triggered fresh attempts instead of retries")
			}
		}
	}
}

func TestLinkRekeyAndPreviousGenerationExpiry(t *testing.T) {
	s := newSessionWorld(t, 204, false)
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	old := [2]uint32{s.link(0).Index, s.link(1).Index}
	if err := s.world.RunUntil(132 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i := range s.hosts {
		l := s.link(i)
		if !l.Confirmed || l.Index == old[i] || l.PreviousIndex != old[i] {
			t.Fatal("rekey did not rotate generations", i, l)
		}
	}
	if err := s.world.RunUntil(162 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i := range s.hosts {
		if s.link(i).PreviousIndex != 0 {
			t.Fatal("previous generation exceeded its grace period", s.link(i))
		}
	}
}

func TestLinkMTUFailureKeepsShortProbesInsufficient(t *testing.T) {
	s := newSessionWorld(t, 205, false)
	if err := s.world.SetPath(addressA, addressB, Path{MaxDatagram: wire.MaxLinkMessage - 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(5 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i := range s.hosts {
		if !s.link(i).Confirmed || s.link(i).Usable {
			t.Fatal("short handshake admitted a path without full MTU", s.link(i))
		}
	}
	initial := [2]uint32{s.link(0).Index, s.link(1).Index}
	if err := s.world.RunUntil(100 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i, index := range initial {
		link := s.link(i)
		if !link.Confirmed || link.Index != index || link.Usable {
			t.Fatalf("node %d changed its confirmed link after full-probe losses: was %d, now %+v", i+1, index, link)
		}
	}
	if err := s.world.RunUntil(340 * node.Second); err != nil {
		t.Fatal(err)
	}
	// This side can send full probes, but the other side's replies are lost.
	// Include several rekeys to make sure they preserve the retry cadence.
	var last node.Time
	var probes int
	for _, packet := range s.sent[1] {
		if packet.at < 150*node.Second || len(packet.data) != wire.MaxLinkMessage {
			continue
		}
		if last != 0 && packet.at-last < 54*node.Second {
			t.Fatalf("persistent MTU failure retried after %s", time.Duration(packet.at-last))
		}
		last = packet.at
		probes++
	}
	if probes < 3 || probes > 4 {
		t.Fatalf("expected 3 or 4 full probes in 190 seconds, got %d", probes)
	}
	if err := s.world.SetPath(addressA, addressB, Path{}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(401 * node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable || !s.link(1).Usable {
		t.Fatal("restored MTU did not recover", s.link(0), s.link(1))
	}
}

func TestLinkNATRebindingValidatesAddressWithoutRekey(t *testing.T) {
	s := newSessionWorld(t, 206, false)
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	old := s.link(1).Index
	public := netip.MustParseAddrPort("203.0.113.99:43210")
	if err := s.world.SetNAT(s.hosts[0], addressA, public); err != nil {
		t.Fatal(err)
	}
	if s.link(1).Endpoint != addressA {
		t.Fatal("mapping change directly changed the peer endpoint")
	}
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if s.link(1).Endpoint != public || s.link(1).Index != old || !s.link(1).Usable {
		t.Fatal("address validation failed or created a new link", s.link(1))
	}
}

func TestLinkRestartLearnsNewPeerEpoch(t *testing.T) {
	for _, restart := range []int{0, 1} {
		s := newSessionWorld(t, 301, false)
		path := Path{MinDelay: node.Second / 40, MaxDelay: node.Second / 40}
		_ = s.world.SetPath(addressA, addressB, path)
		_ = s.world.SetPath(addressB, addressA, path)
		if err := s.world.RunUntil(node.Second); err != nil {
			t.Fatal(err)
		}
		if err := s.world.Crash(s.hosts[restart]); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(2 * node.Second); err != nil {
			t.Fatal(err)
		}
		if err := s.world.Restart(s.hosts[restart]); err != nil {
			t.Fatal(err)
		}
		for step := 0; step < 20; step++ {
			if err := s.world.Control(s.hosts[0], node.Control{ID: uint64(step + 1), Kind: node.ControlConnect, Peer: 2}); err != nil {
				t.Fatal(err)
			}
			if err := s.world.RunUntil(2*node.Second + node.Time(step+1)*node.Second/10); err != nil {
				t.Fatal(err)
			}
		}
		if !s.link(0).Usable || !s.link(1).Usable {
			t.Fatal("restarted link did not recover within two seconds", restart, s.link(0), s.link(1))
		}
		if s.link(1-restart).PeerEpoch != 2 || s.nodes[restart].Status().BootEpoch != 2 {
			t.Fatal("peer restart epoch was not retained")
		}
	}
}

func TestLinkStolenFreshPacketDoesNotMoveEndpoint(t *testing.T) {
	s := newSessionWorld(t, 302, false)
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetPath(addressA, addressB, Path{MinDelay: node.Second / 10, MaxDelay: node.Second / 10}); err != nil {
		t.Fatal(err)
	}
	before := len(s.sent[0])
	if err := s.world.hosts[0].loop.PushControl(node.Event{Kind: node.NetworkChanged}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	if len(s.sent[0]) <= before {
		t.Fatal("no fresh packet captured")
	}
	stolen := s.sent[0][before].data
	attacker := netip.MustParseAddrPort("203.0.113.77:59999")
	if err := s.world.InjectUDP(attacker, addressB, stolen); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second * 3 / 20); err != nil {
		t.Fatal(err)
	}
	if s.link(1).Endpoint != addressA {
		t.Fatal("one withheld authenticated packet redirected the link")
	}
	if err := s.world.hosts[0].loop.PushControl(node.Event{Kind: node.NetworkChanged}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second / 2); err != nil {
		t.Fatal(err)
	}
	if s.link(1).Endpoint != addressA || !s.link(1).Usable {
		t.Fatal("fresh original path failed to cancel the candidate", s.link(1))
	}
}

func TestLinkPolicyRevocationClosesPendingAndCurrent(t *testing.T) {
	s := newSessionWorld(t, 303, false)
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	// Keep the identities for LSA, while transport/session admission is removed.
	view := s.policies[1].View
	view.Admissions = nil
	view.Inbound = nil
	view.Outbound = nil
	view.Background = nil
	view.Dial = nil
	view.LSAGrants = nil
	policy := &node.Policy{Service: s.policies[1].Service, View: view, Revision: s.policies[1].Revision}
	policy.Revision.Version++
	if err := s.world.hosts[1].loop.PushControl(node.Event{Kind: node.PolicyChanged, Policy: policy}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if s.link(1).Confirmed || s.link(1).Pending || s.nodes[1].Status().SessionErr != nil {
		t.Fatal("technical peer identity retained session permission")
	}
	oldResponses := len(packetsOfKind(s.sent[1], wire.KindResp))
	requests := packetsOfKind(s.sent[0], wire.KindInit)
	if err := s.world.InjectUDP(addressA, addressB, requests[0].data); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second + 1); err != nil {
		t.Fatal(err)
	}
	if len(packetsOfKind(s.sent[1], wire.KindResp)) != oldResponses {
		t.Fatal("revoked peer received a cached response")
	}
}

func TestLinkUnrelatedPolicyChangePreservesAttempt(t *testing.T) {
	s := newSessionWorld(t, 304, false)
	_ = s.world.SetPath(addressB, addressA, Path{MinDelay: node.Second / 5, MaxDelay: node.Second / 5})
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	policy := *s.policies[0]
	policy.Revision.Version++
	policy.View.Self.Name = "renamed-host"
	policy.View.Names = append([]roster.Name(nil), policy.View.Names...)
	for i := range policy.View.Names {
		if policy.View.Names[i].NodeID == 1 {
			policy.View.Names[i].Name = policy.View.Self.Name
		}
	}
	if err := s.world.hosts[0].loop.PushControl(node.Event{Kind: node.PolicyChanged, Policy: &policy}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable || len(packetsOfKind(s.sent[0], wire.KindInit)) != 1 {
		t.Fatal("unrelated policy change restarted the attempt", s.link(0))
	}
}

func TestLinkMassStartKeepsPendingBounded(t *testing.T) {
	t.Parallel()
	s := newSessionWorldN(t, 305, 254, false)
	if err := s.world.RunUntil(12 * node.Second); err != nil {
		t.Fatal(err)
	}
	root := s.nodes[0].Status()
	if root.UsableLinks != 253 || root.PendingLinks != 0 {
		t.Fatal("mass startup starved peers", root)
	}
	persists := make(map[HostID]int, len(s.hosts))
	for _, entry := range s.world.Trace() {
		if entry.Kind == TraceAction && node.ActionKind(entry.Code) == node.Persist {
			persists[entry.Host]++
		}
	}
	for i, n := range s.nodes {
		if s.metrics[i].pending > node.MaxPendingLinks || s.metrics[i].operations > node.MaxOperations {
			t.Fatal("resource limits exceeded")
		}
		if persists[s.hosts[i]] != 1 || n.Status().BootEpoch != 1 {
			t.Fatal("handshake traffic wrote durable state")
		}
	}
	t.Logf("nodes=254 links=%d all_ready_ns=%d peak_pending=%d peak_operations=%d", root.UsableLinks, s.metrics[0].lastReady, s.metrics[0].pending, s.metrics[0].operations)
	old := make([]uint32, 254)
	for peer := 2; peer <= 254; peer++ {
		old[peer-1] = s.nodes[0].Link(uint8(peer), false).Index
	}
	if err := s.world.RunUntil(138 * node.Second); err != nil {
		t.Fatal(err)
	}
	for peer := 2; peer <= 254; peer++ {
		if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlConnect, Peer: uint8(peer)}); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(s.world.Now() + node.Second/100); err != nil {
			t.Fatal(err)
		}
		s.world.ClearCaptures(s.hosts[0])
	}
	if err := s.world.RunUntil(s.world.Now() + node.Second); err != nil {
		t.Fatal(err)
	}
	root = s.nodes[0].Status()
	if root.UsableLinks != 253 || root.PendingLinks != 0 || s.metrics[0].pending > node.MaxPendingLinks || s.metrics[0].operations > node.MaxOperations {
		t.Fatal("mass rekey starved peers or exceeded limits", root)
	}
	for peer := 2; peer <= 254; peer++ {
		l := s.nodes[0].Link(uint8(peer), false)
		if l.Index == old[peer-1] || l.PreviousIndex != old[peer-1] {
			t.Fatal("mass rekey did not retain exactly the previous generation", l)
		}
	}
	t.Logf("rekey_at_ns=%d links=%d peak_pending=%d peak_operations=%d", s.world.Now(), root.UsableLinks, s.metrics[0].pending, s.metrics[0].operations)
}

func TestLinkFailedRekeyRetainsWorkingKeysUntilTheirLimits(t *testing.T) {
	s := newSessionWorld(t, 401, false)
	if err := s.world.RunUntil(119 * node.Second); err != nil {
		t.Fatal(err)
	}
	old := [2]uint32{s.link(0).Index, s.link(1).Index}
	path := Path{LossPermille: 1000, LossKind: wire.KindInit}
	_ = s.world.SetPath(addressA, addressB, path)
	_ = s.world.SetPath(addressB, addressA, path)
	if err := s.world.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlConnect, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(140 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i := range s.hosts {
		if s.link(i).Index != old[i] || i == 0 && !s.link(i).Usable {
			t.Fatal("failed rekey discarded usable current keys", s.link(i))
		}
	}
	if err := s.world.Control(s.hosts[0], node.Control{ID: 2, Kind: node.ControlConnect, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(179 * node.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.world.Control(s.hosts[0], node.Control{ID: 3, Kind: node.ControlConnect, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(179*node.Second + node.Second/2); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable {
		t.Fatal("old generation stopped sending before 180 seconds", s.link(0))
	}
	if err := s.world.RunUntil(181 * node.Second); err != nil {
		t.Fatal(err)
	}
	if s.link(0).Usable || s.link(1).Usable {
		t.Fatal("generation exceeded send lifetime")
	}
	if err := s.world.RunUntil(211 * node.Second); err != nil {
		t.Fatal(err)
	}
	if s.link(0).Index != 0 || s.link(1).Index != 0 {
		t.Fatal("generation exceeded receive lifetime")
	}
}

func TestLinkDirectoryChangeFallsBackFromLearnedAddress(t *testing.T) {
	s := newSessionWorld(t, 402, false)
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	replacement := netip.MustParseAddrPort("203.0.113.88:7777")
	if err := s.world.SetNAT(s.hosts[1], addressB, replacement); err != nil {
		t.Fatal(err)
	}
	// Lose packets carrying the new mapping until the initiator has started its
	// own recovery. The accepted directory is the only way to find the new path.
	_ = s.world.SetPath(replacement, addressA, Path{LossPermille: 1000})
	policy := *s.policies[0]
	policy.Revision.Version++
	policy.View.Dial = append([]roster.Dial(nil), policy.View.Dial...)
	policy.View.Dial[0].Endpoints = append([]roster.DialEndpoint(nil), policy.View.Dial[0].Endpoints...)
	policy.View.Dial[0].Endpoints[0].Addresses = []netip.AddrPort{replacement}
	if err := s.world.hosts[0].loop.PushControl(node.Event{Kind: node.PolicyChanged, Policy: &policy}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.Control(s.hosts[0], node.Control{ID: 1, Kind: node.ControlConnect, Peer: 2}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(3 * node.Second); err != nil {
		t.Fatal(err)
	}
	_ = s.world.SetPath(replacement, addressA, Path{})
	if err := s.world.RunUntil(6 * node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable || s.link(0).Endpoint != replacement {
		t.Fatal("cached learned address hid the updated directory", s.link(0))
	}
}

func TestLinkDualStackHasIndependentLinksAndSharedFreshness(t *testing.T) {
	ipv6 := []netip.AddrPort{netip.MustParseAddrPort("[2001:db8::1]:7777"), netip.MustParseAddrPort("[2001:db8::2]:7777")}
	s := newSessionWorldN(t, 501, 2, true, func(f *testnet.Network) {
		protectUDP(f)
		for i := range f.Source.Nodes {
			f.Source.Nodes[i].Endpoints = append(f.Source.Nodes[i].Endpoints, roster.Endpoint{Name: "udp6", Profile: roster.UDP,
				Listen: netip.MustParseAddrPort("[::]:7777"), Addresses: []netip.AddrPort{ipv6[i]},
				Envelope: envelope.KeySet{Current: envelope.Secret{byte(i + 3)}}})
		}
	})
	for i, h := range s.hosts {
		if err := s.world.Bind(h, ipv6[i]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.world.RunUntil(2 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i, n := range s.nodes {
		v4, v6 := n.Link(uint8(2-i), false), n.Link(uint8(2-i), true)
		if !v4.Usable || !v6.Usable || v4.Index == v6.Index || v4.PeerEpoch != v6.PeerEpoch || v6.Endpoint != ipv6[1-i] {
			t.Fatal("IP families did not establish independent generations", v4, v6)
		}
		if s.metrics[i].pending > 2 {
			t.Fatal("duplicate candidate attempts")
		}
	}
}

func TestLinkMultipleAddressesUseOneAttemptPerFamily(t *testing.T) {
	missing := netip.MustParseAddrPort("192.0.2.19:7777")
	s := newSessionWorldN(t, 502, 2, false, func(f *testnet.Network) {
		f.Source.Nodes[1].Endpoints[0].Addresses = []netip.AddrPort{missing, addressB}
	})
	if err := s.world.RunUntil(9 * node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Pending || s.metrics[0].pending != 1 {
		t.Fatal("addresses created parallel attempts", s.link(0))
	}
	for _, p := range packetsOfKind(s.sent[0], wire.KindInit) {
		if p.remote != missing {
			t.Fatal("candidate changed inside a pending attempt")
		}
	}
	if err := s.world.RunUntil(12 * node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable || s.link(0).Endpoint != addressB || s.metrics[0].pending != 1 {
		t.Fatal("next directory address did not recover the link", s.link(0))
	}
}

func TestLinkRebindingLostChallengeAndMTU(t *testing.T) {
	for _, failure := range []string{"challenge", "mtu"} {
		t.Run(failure, func(t *testing.T) {
			s := newSessionWorld(t, 503, false)
			if err := s.world.RunUntil(node.Second / 10); err != nil {
				t.Fatal(err)
			}
			before := s.link(0)
			public := netip.MustParseAddrPort("203.0.113.91:45678")
			path := Path{LossPermille: 1000}
			if failure == "mtu" {
				path = Path{MaxDatagram: wire.MaxLinkMessage - 1}
			}
			_ = s.world.SetPath(addressA, public, path)
			if err := s.world.SetNAT(s.hosts[1], addressB, public); err != nil {
				t.Fatal(err)
			}
			if err := s.world.RunUntil(node.Second / 2); err != nil {
				t.Fatal(err)
			}
			if s.link(0).Endpoint != addressB || s.link(0).Index != before.Index {
				t.Fatal("unproven path replaced the endpoint", s.link(0))
			}
			_ = s.world.SetPath(addressA, public, Path{})
			// A failed full-MTU check must expire without polling an elapsed
			// retry time. Fresh traffic then gets a new bounded path check.
			for at := node.Second; at <= 6*node.Second; at += node.Second / 5 {
				if err := s.world.hosts[1].loop.PushControl(node.Event{Kind: node.NetworkChanged}); err != nil {
					t.Fatal(err)
				}
				if err := s.world.RunUntil(at); err != nil {
					t.Fatal(err)
				}
			}
			if !s.link(0).Usable || s.link(0).Endpoint != public || s.link(0).Index != before.Index {
				t.Fatal("path did not recover after loss", s.link(0))
			}
		})
	}
}

func TestLinkConfirmationLossUsesFreshCountersWithoutNewINIT(t *testing.T) {
	for _, lostRequest := range []bool{false, true} {
		s := newSessionWorld(t, 504, false)
		from, to := addressB, addressA
		if lostRequest {
			from, to = addressA, addressB
		}
		_ = s.world.SetPath(from, to, Path{LossPermille: 1000, LossKind: wire.KindData})
		if err := s.world.RunUntil(node.Second * 8 / 10); err != nil {
			t.Fatal(err)
		}
		requests := packetsOfKind(s.sent[0], wire.KindData)
		if len(requests) < 3 || s.link(0).Confirmed {
			t.Fatal("confirmation was not retried while waiting")
		}
		var last uint64
		for i, p := range requests {
			m, _ := wire.DecodeLink(p.data)
			if i > 0 && m.Counter <= last {
				t.Fatal("confirmation retry reused a counter")
			}
			last = m.Counter
		}
		_ = s.world.SetPath(from, to, Path{})
		if err := s.world.RunUntil(2 * node.Second); err != nil {
			t.Fatal(err)
		}
		if !s.link(0).Usable || !s.link(1).Usable || len(packetsOfKind(s.sent[0], wire.KindInit)) != 1 {
			t.Fatal("confirmation loss restarted Noise instead of retrying", s.link(0), s.link(1))
		}
	}
}

func TestLinkEarlyConfirmationDoesNotRearmCompletedStages(t *testing.T) {
	s := newSessionWorld(t, 505, false)
	// Delay the responder's RESP completion and the initiator's confirmation
	// completion. The actual datagrams and their replies arrive first.
	_ = s.world.PlanSend(s.hosts[1], SendPlan{CompletionDelay: node.Second / 2})
	_ = s.world.PlanSend(s.hosts[0], SendPlan{})
	_ = s.world.PlanSend(s.hosts[0], SendPlan{CompletionDelay: node.Second / 2})
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	old := [2]uint32{s.link(0).Index, s.link(1).Index}
	if !s.link(0).Usable || !s.link(1).Usable {
		t.Fatal("confirmation waited for local completion delivery")
	}
	if err := s.world.RunUntil(11 * node.Second); err != nil {
		t.Fatal(err)
	}
	for i := range s.hosts {
		if s.link(i).Pending || s.link(i).Index != old[i] {
			t.Fatal("late write completion reopened or expired an activated stage", s.link(i))
		}
	}
}

func TestLinkSessionTraceIsDeterministicWithLossAndReordering(t *testing.T) {
	var hashes [2][32]byte
	for i := range hashes {
		s := newSessionWorld(t, 507, true)
		path := Path{LossPermille: 100, DuplicatePermille: 200, MinDelay: node.Second / 1000, MaxDelay: node.Second / 20}
		_ = s.world.SetPath(addressA, addressB, path)
		_ = s.world.SetPath(addressB, addressA, path)
		if err := s.world.RunUntil(6 * node.Second); err != nil {
			t.Fatal(err)
		}
		if !s.link(0).Usable || !s.link(1).Usable {
			t.Fatal("loss/reordering did not leave usable links")
		}
		hashes[i] = s.world.TraceHash()
	}
	if hashes[0] != hashes[1] {
		t.Fatal("the same seed changed a session trace")
	}
}

func TestLinkRevocationCancelsDelayedResponse(t *testing.T) {
	s := newSessionWorld(t, 508, false)
	_ = s.world.SetPath(addressB, addressA, Path{MinDelay: node.Second / 2, MaxDelay: node.Second / 2})
	if err := s.world.RunUntil(node.Second / 10); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Pending {
		t.Fatal("missing pending attempt")
	}
	policy := *s.policies[0]
	policy.Revision.Version++
	policy.View.Admissions, policy.View.Inbound, policy.View.Outbound = nil, nil, nil
	policy.View.Background, policy.View.Dial, policy.View.LSAGrants = nil, nil, nil
	policy.View.Names = []roster.Name{{NodeID: policy.View.Self.Identity.NodeID, Name: policy.View.Self.Name}}
	if err := s.world.hosts[0].loop.PushControl(node.Event{Kind: node.PolicyChanged, Policy: &policy}); err != nil {
		t.Fatal(err)
	}
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if s.link(0).Pending || s.link(0).Confirmed || s.nodes[0].Status().SessionErr != nil || len(packetsOfKind(s.sent[0], wire.KindInit)) != 1 {
		t.Fatal("revoked pending attempt accepted a delayed response", s.link(0), s.nodes[0].Status())
	}
}

func TestLinkRekeyRetainsKnownPathRTT(t *testing.T) {
	s := newSessionWorld(t, 509, false)
	path := Path{MinDelay: node.Second * 6 / 10, MaxDelay: node.Second * 6 / 10}
	_ = s.world.SetPath(addressA, addressB, path)
	_ = s.world.SetPath(addressB, addressA, path)
	if err := s.world.RunUntil(119 * node.Second); err != nil {
		t.Fatal(err)
	}
	old := s.link(0).Index
	if s.link(0).RTT != node.Second*12/10 {
		t.Fatal("ordinary probes did not learn the path RTT", s.link(0))
	}
	for at := 119 * node.Second; at <= 135*node.Second; at += node.Second / 10 {
		if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlConnect, Peer: 2}); err != nil {
			t.Fatal(err)
		}
		if err := s.world.RunUntil(at); err != nil {
			t.Fatal(err)
		}
		s.world.ClearCaptures(s.hosts[0])
	}
	if s.link(0).Index == old || !s.link(0).Confirmed || s.link(0).RTT != node.Second*12/10 {
		t.Fatal("rekey lost the known path RTT", s.link(0))
	}
	if !s.link(0).Usable {
		t.Fatal("rekey did not complete its full MTU check", s.link(0))
	}
}

func TestLinkRTTIncreaseDuringActiveRekeyRecovers(t *testing.T) {
	s := newSessionWorld(t, 510, false)
	path := Path{MinDelay: node.Second / 20, MaxDelay: node.Second / 20}
	_ = s.world.SetPath(addressA, addressB, path)
	_ = s.world.SetPath(addressB, addressA, path)
	if err := s.world.RunUntil(119 * node.Second); err != nil {
		t.Fatal(err)
	}
	path = Path{MinDelay: node.Second * 6 / 10, MaxDelay: node.Second * 6 / 10}
	_ = s.world.SetPath(addressA, addressB, path)
	_ = s.world.SetPath(addressB, addressA, path)
	for at := 119 * node.Second; at <= 136*node.Second; at += node.Second / 10 {
		for i := range 2 {
			if err := s.world.Control(s.hosts[i], node.Control{Kind: node.ControlConnect, Peer: uint8(2 - i)}); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.world.RunUntil(at); err != nil {
			t.Fatal(err)
		}
		s.world.ClearCaptures(s.hosts[0])
		s.world.ClearCaptures(s.hosts[1])
	}
	a, b := s.link(0), s.link(1)
	if !a.Usable || !b.Usable {
		t.Fatal("links did not recover after the RTT increase", a, b)
	}
	// The smoothed estimate can still be converging at the end of the run.
	const wantRTT = 1200 * node.Second / 1000
	const tolerance = node.Second / 1000
	if a.RTT < wantRTT-tolerance || a.RTT > wantRTT+tolerance {
		t.Fatalf("recovered link RTT %v, want %v ± %v", a.RTT, wantRTT, tolerance)
	}
}

func TestLinkPendingConfirmationDoesNotResendINITBeforeCompletion(t *testing.T) {
	s := newSessionWorld(t, 511, false)
	_ = s.world.PlanSend(s.hosts[0], SendPlan{CompletionDelay: 2 * node.Second})
	_ = s.world.SetPath(addressB, addressA, Path{LossPermille: 1000, LossKind: wire.KindData})
	if err := s.world.RunUntil(node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Pending || len(packetsOfKind(s.sent[0], wire.KindInit)) != 1 || len(packetsOfKind(s.sent[0], wire.KindData)) < 2 {
		t.Fatal("confirmation waiting retried INIT before its late completion")
	}
	_ = s.world.SetPath(addressB, addressA, Path{})
	if err := s.world.RunUntil(3 * node.Second); err != nil {
		t.Fatal(err)
	}
	if !s.link(0).Usable || len(packetsOfKind(s.sent[0], wire.KindInit)) != 1 {
		t.Fatal("late INIT completion reopened the earlier stage")
	}
}
