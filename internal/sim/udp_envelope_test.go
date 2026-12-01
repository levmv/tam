package sim

import (
	"bytes"
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func protectUDP(f *testnet.Network) {
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints[0].Envelope.Current = envelope.Secret{byte(i + 1)}
	}
}

func TestUDPEnvelopeRequiresFullDatagram(t *testing.T) {
	s := newRosterWorldWith(t, 2, protectUDP)
	setMTU := func(size int) {
		t.Helper()
		for _, pair := range [][2]int{{0, 1}, {1, 0}} {
			if err := s.w.SetPath(sessionAddress(pair[0]), sessionAddress(pair[1]), Path{MaxDatagram: size}); err != nil {
				t.Fatal(err)
			}
		}
		for _, host := range s.hosts {
			if err := s.w.get(host).loop.PushControl(node.Event{Kind: node.NetworkChanged}); err != nil {
				t.Fatal(err)
			}
		}
	}
	setMTU(envelope.MaxDatagram - 1)
	s.run(t, 3*node.Second)
	src := s.w.Engine(s.hosts[0]).(*node.Node)
	if link := src.Link(2, false); !link.Confirmed || link.Usable {
		t.Fatalf("unexpected link state below the full envelope size: %+v", link)
	}
	dropped := false
	for _, event := range s.w.Trace() {
		dropped = dropped || event.Kind == TraceDrop && event.Code == DropMTU && event.Size == envelope.MaxDatagram
	}
	if !dropped {
		t.Fatal("the MTU probe did not use the full envelope size")
	}
	setMTU(envelope.MaxDatagram)
	s.run(t, 5*node.Second)
	packet := meshPacket(t, s.f.Service, 1, 2, wire.MaxPacket, false)
	if err := s.w.InjectTun(s.hosts[0], packet); err != nil {
		t.Fatal(err)
	}
	s.run(t, 7*node.Second)
	got := s.w.Tun(s.hosts[1])
	if !src.Link(2, false).Usable || len(got) != 1 || !bytes.Equal(got[0].Data[:got[0].Size], packet) {
		dst := s.w.Engine(s.hosts[1]).(*node.Node)
		t.Fatalf("full DATA did not pass after the envelope fit: links=%+v/%+v e2e=%+v/%+v deliveries=%d", src.Link(2, false), dst.Link(1, false), src.E2E(2), dst.E2E(1), len(got))
	}
}

func TestUDPEnvelopeRotationKeepsSinglePath(t *testing.T) {
	s := newRosterWorldWith(t, 2, protectUDP)
	s.sendData(t, 0)
	s.run(t, 4*node.Second)
	src := s.w.Engine(s.hosts[0]).(*node.Node)
	session := src.E2E(2).Index
	if session == 0 || len(s.w.Tun(s.hosts[1])) != 1 {
		t.Fatal("initial protected exchange did not complete")
	}
	const until = 12
	key := &s.f.Source.Nodes[1].Endpoints[0].Envelope
	previous := key.Current
	*key = envelope.KeySet{Current: envelope.Secret{9}, Previous: previous, PreviousUntil: wallOriginUnix + until}
	raw, revision := s.publish(t, 2, s.initial)
	// The dialer learns the new key while the only responder remains on the
	// old roster until its delayed persistence completion.
	if err := s.w.PlanStorage(s.hosts[1], StoragePlan{CompletionDelay: 2 * node.Second}); err != nil {
		t.Fatal(err)
	}
	advanceRoster(t, s, raw)
	s.w.ClearCaptures(s.hosts[1])
	s.sendData(t, 0)
	s.run(t, 5*node.Second)
	if s.status(0).Accepted != revision || s.status(1).Accepted != s.initial ||
		len(s.w.Tun(s.hosts[1])) != 1 || src.E2E(2).Index != session {
		t.Fatal("rotation interrupted the only path while the responder was on the old roster")
	}
	s.run(t, 7*node.Second)
	if s.status(1).Accepted != revision {
		t.Fatal("the responder did not learn the new roster through the old key")
	}

	oldCodec, err := envelope.NewDatagram(previous)
	if err != nil {
		t.Fatal(err)
	}
	// An authentic envelope around an invalid inner Kind distinguishes
	// opening with the previous key from rejecting the envelope itself.
	var buf [envelope.MaxDatagram]byte
	record, err := oldCodec.Seal(buf[:], []byte{255, 255, 255, 255}, 0, bytes.NewReader(bytes.Repeat([]byte{17}, envelope.DatagramNonceSize)))
	if err != nil {
		t.Fatal(err)
	}
	restartAndCheck := func(when node.Time, accepted bool) {
		t.Helper()
		s.run(t, when)
		if err := s.w.Crash(s.hosts[1]); err != nil {
			t.Fatal(err)
		}
		if err := s.w.Restart(s.hosts[1]); err != nil {
			t.Fatal(err)
		}
		s.run(t, when+node.Second)
		before := s.status(1).Counters
		if err := s.w.InjectUDP(sessionAddress(0), sessionAddress(1), record); err != nil {
			t.Fatal(err)
		}
		s.run(t, s.w.Now()+node.Second/10)
		after := s.status(1).Counters
		if accepted && after.InvalidPacket != before.InvalidPacket+1 ||
			!accepted && after.Authentication != before.Authentication+1 {
			t.Fatalf("previous key accepted=%v, counters before=%+v after=%+v", accepted, before, after)
		}
	}
	restartAndCheck(8*node.Second, true)
	restartAndCheck(until*node.Second, false)
}

func TestUDPEnvelopeReplayLeavesNoiseUnconfirmedAfterRestart(t *testing.T) {
	s := newSessionWorldN(t, 54, 2, false, protectUDP)
	run := func(until node.Time) {
		t.Helper()
		if err := s.world.RunUntil(until); err != nil {
			t.Fatal(err)
		}
	}
	run(node.Second)
	init := packetsOfKind(s.sent[0], wire.KindInit)
	oldProbe := packetsOfKind(s.sent[0], wire.KindData)
	if len(init) == 0 || len(oldProbe) == 0 || !s.link(1).Usable {
		t.Fatal("initial link did not confirm")
	}
	codec, err := envelope.NewDatagram(envelope.Secret{2})
	if err != nil {
		t.Fatal(err)
	}
	seal := func(data []byte, nonce byte, pad int) []byte {
		t.Helper()
		record, err := codec.Seal(make([]byte, envelope.MaxDatagram), data, pad,
			bytes.NewReader(bytes.Repeat([]byte{nonce}, envelope.DatagramNonceSize)))
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	oldINIT := seal(init[0].data, 111, envelope.HandshakePadTo)
	confirmation := seal(oldProbe[0].data, 112, 0)
	inject := func(record []byte) {
		t.Helper()
		if err := s.world.InjectUDP(sessionAddress(0), sessionAddress(1), record); err != nil {
			t.Fatal(err)
		}
	}
	before := len(packetsOfKind(s.sent[1], wire.KindResp))
	inject(oldINIT)
	run(2 * node.Second)
	if len(packetsOfKind(s.sent[1], wire.KindResp)) != before {
		t.Fatal("completed responder answered a repeated INIT")
	}
	for _, host := range s.hosts {
		if err := s.world.Crash(host); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.world.Restart(s.hosts[1]); err != nil {
		t.Fatal(err)
	}
	run(3 * node.Second)
	inject(oldINIT)
	run(3*node.Second + node.Second/10)
	if len(packetsOfKind(s.sent[1], wire.KindResp)) != before+1 || !s.link(1).Pending {
		t.Fatal("restarted listener did not issue a fresh response")
	}
	inject(confirmation)
	run(3*node.Second + node.Second/5)
	if s.link(1).Confirmed || s.link(1).Usable {
		t.Fatal("recorded probe confirmed new Noise keys")
	}

	// Keep the recorded envelope key valid while withdrawing the sender's
	// link admission. The outer tag can still pass; Noise must deny it.
	for i := range s.fixture.Source.Nodes {
		s.fixture.Source.Nodes[i].ConnectRelays = roster.RelaySelection{}
	}
	s.fixture.Source.Rules = nil
	s.fixture.Source.Nodes[1].Endpoints[0].Envelope = envelope.KeySet{
		Current: envelope.Secret{7}, Previous: envelope.Secret{2}, PreviousUntil: wallOriginUnix + 60,
	}
	raw, err := s.fixture.Publish(2, []roster.Revision{s.policies[1].Revision}, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, s.fixture.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, err := doc.OpenView(2, s.fixture.Nodes[1])
	if err != nil {
		t.Fatal(err)
	}
	policy := &node.Policy{Service: doc.Service(), View: *view, Revision: doc.Revision()}
	if err := s.world.get(s.hosts[1]).loop.PushControl(node.Event{Kind: node.PolicyChanged, Policy: policy}); err != nil {
		t.Fatal(err)
	}
	run(4 * node.Second)
	denied := s.nodes[1].Status().Counters.Denied
	inject(oldINIT)
	run(5 * node.Second)
	if s.nodes[1].Status().Counters.Denied != denied+1 || len(packetsOfKind(s.sent[1], wire.KindResp)) != before+1 {
		t.Fatal("the previous envelope key bypassed current Noise admission")
	}
}

func TestUDPEnvelopeWireProfile(t *testing.T) {
	s := newSessionWorldN(t, 63, 2, false, protectUDP)
	const delay = node.Second / 40
	for _, pair := range [][2]int{{0, 1}, {1, 0}} {
		if err := s.world.SetPath(sessionAddress(pair[0]), sessionAddress(pair[1]), Path{MinDelay: delay, MaxDelay: delay}); err != nil {
			t.Fatal(err)
		}
	}
	codec, err := envelope.NewDatagram(envelope.Secret{2})
	if err != nil {
		t.Fatal(err)
	}
	var scratch [envelope.MaxDatagram]byte
	var initAt, mtuAt []int64
	sizes := make(map[int]int)
	var sequence uint64
	// Each delivery stays in the heap long enough to observe the exact
	// datagram emitted by the adapter. Observe only sends from node 1.
	const step = node.Second / 100
	for until := step; until <= 160*node.Second; until += step {
		if err := s.world.RunUntil(until); err != nil {
			t.Fatal(err)
		}
		seen := sequence
		for _, ev := range s.world.heap {
			if ev.kind != deliverDatagram || ev.sequence <= sequence || ev.action.Packet.Remote != sessionAddress(1) {
				continue
			}
			seen = max(seen, ev.sequence)
			raw := ev.event.Packet.Buffer.Bytes()
			plain, err := codec.Open(scratch[:], raw)
			if err != nil {
				t.Fatal(err)
			}
			m, err := wire.DecodeLink(plain)
			if err != nil {
				t.Fatal(err)
			}
			sizes[len(raw)]++
			ms := int64((ev.at - delay) / (node.Second / 1000))
			if m.Kind == wire.KindInit {
				initAt = append(initAt, ms)
			}
			if len(raw) == envelope.MaxDatagram {
				mtuAt = append(mtuAt, ms)
			}
		}
		sequence = seen
	}
	if len(initAt) < 2 || len(mtuAt) == 0 || sizes[envelope.HandshakePadTo+envelope.DatagramOverhead] < 2 {
		t.Fatalf("missing startup, rekey or full probes: sizes=%v INIT=%v MTU=%v", sizes, initAt, mtuAt)
	}
	t.Logf("UDP payload sizes (bytes: count) %v, INIT at %v ms, full probes at %v ms", sizes, initAt, mtuAt)
}

func TestMaskedDATAAuthenticatesBeforeDelivery(t *testing.T) {
	s := newSessionWorldN(t, 490, 2, false, protectUDP)
	runSession(t, s, node.Second)
	const size = 907
	packet := meshPacket(t, s.policies[0].Service, 1, 2, size, false)
	push := func() {
		t.Helper()
		if err := s.world.InjectTun(s.hosts[0], packet); err != nil {
			t.Fatal(err)
		}
	}
	push()
	runSession(t, s, 2*node.Second)
	if len(s.world.Tun(s.hosts[1])) != 1 {
		t.Fatal("masked DATA did not establish the path")
	}
	s.world.ClearCaptures(s.hosts[1])
	from, to := sessionAddress(0), sessionAddress(1)
	if err := s.world.SetPath(from, to, Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	start := len(s.sent[0])
	push()
	push()
	runSession(t, s, 2*node.Second+node.Second/10)
	var links [][]byte
	for _, sent := range packetsOfKind(s.sent[0][start:], wire.KindData) {
		if len(sent.data) == size+wire.MaxLinkMessage-wire.MaxPacket {
			links = append(links, sent.data)
		}
	}
	if len(links) != 2 || len(s.world.Tun(s.hosts[1])) != 0 {
		t.Fatal("the fixture must record both link messages without delivering them")
	}
	if err := s.world.SetPath(from, to, Path{}); err != nil {
		t.Fatal(err)
	}
	codec, err := envelope.NewDatagram(envelope.Secret{2})
	if err != nil {
		t.Fatal(err)
	}
	const overhead = envelope.DatagramOverhead
	link := links[0]
	sealed, err := codec.MaskData(make([]byte, envelope.MaxDatagram), link,
		bytes.NewReader(bytes.Repeat([]byte{91}, envelope.DatagramNonceSize)))
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != len(link)+overhead || !bytes.Equal(sealed[overhead+wire.LinkHeaderSize:], link[wire.LinkHeaderSize:]) {
		t.Fatal("wire profile must keep the original link ciphertext and size")
	}
	inject := func(data []byte) {
		t.Helper()
		if err := s.world.InjectUDP(from, to, data); err != nil {
			t.Fatal(err)
		}
		runSession(t, s, s.world.Now()+node.Second/100)
	}
	b := s.nodes[1].Status()
	for _, offset := range []int{0, envelope.DatagramNonceSize, overhead + wire.LinkHeaderSize - 1, len(sealed) - 1} {
		changed := bytes.Clone(sealed)
		changed[offset] ^= 1
		inject(changed)
	}
	inject(sealed[:len(sealed)-1])
	inject(append(bytes.Clone(sealed), 1))
	a := s.nodes[1].Status()
	if len(s.world.Tun(s.hosts[1])) != 0 || a.Counters.Authentication < b.Counters.Authentication+6 {
		t.Fatalf("invalid nonce, marker, header, length or ciphertext reached DATA: before=%+v after=%+v", b.Counters, a.Counters)
	}
	full, err := codec.Seal(make([]byte, envelope.MaxDatagram), links[1], 0,
		bytes.NewReader(bytes.Repeat([]byte{92}, envelope.DatagramNonceSize)))
	if err != nil {
		t.Fatal(err)
	}
	inject(full)
	if len(s.world.Tun(s.hosts[1])) != 0 || s.nodes[1].Status().Counters.InvalidPacket != a.Counters.InvalidPacket+1 {
		t.Fatal("protected DATA must use the header mask")
	}
	inject(sealed)
	inject(sealed)
	got := s.world.Tun(s.hosts[1])
	if len(got) != 1 || !bytes.Equal(got[0].Data[:got[0].Size], packet) || s.nodes[1].Status().Counters.Replay != a.Counters.Replay+1 {
		t.Fatal("corruption changed the replay window or masked DATA was delivered twice")
	}
}

func TestDualStackUnadvertisedUDPEnvelopes(t *testing.T) {
	f, err := testnet.New([32]byte{107}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Node 1 is unadvertised (both udp4 and udp6 outbound-only).
	// Node 2 advertises only udp6; node 3 advertises only udp4 and omits its
	// IPv6 socket binding to mirror a host where the daemon skipped an
	// unsupported optional udp6 listener (for example, ipv6.disable=1).
	addr6 := [3]netip.AddrPort{
		netip.MustParseAddrPort("[2001:db8::1]:7778"),
		netip.MustParseAddrPort("[2001:db8::2]:7778"),
		netip.MustParseAddrPort("[2001:db8::3]:7778"),
	}
	for i := range f.Source.Nodes {
		n := &f.Source.Nodes[i]
		n.Functions.Relay = i > 0
		n.Endpoints = []roster.Endpoint{
			{
				Name:     "udp4",
				Profile:  roster.UDP,
				Listen:   netip.MustParseAddrPort("0.0.0.0:7777"),
				Envelope: envelope.KeySet{Current: envelope.Secret{byte(10 + i)}},
			},
			{
				Name:     "udp6",
				Profile:  roster.UDP,
				Listen:   netip.MustParseAddrPort("[::]:7778"),
				Envelope: envelope.KeySet{Current: envelope.Secret{byte(20 + i)}},
			},
		}
	}
	f.Source.Nodes[1].Endpoints[1].Addresses = []netip.AddrPort{addr6[1]}
	f.Source.Nodes[2].Endpoints[0].Addresses = []netip.AddrPort{sessionAddress(2)}

	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	w := testWorld(t, 411, Options{MaxTrace: 1_000_000})
	hosts := make([]HostID, 3)
	for i, key := range f.Nodes {
		h, err := w.AddRoster(sessionAddress(i), RosterHost{
			Keys:    key,
			Config:  node.RosterConfig{Pins: f.Service, Limits: roster.DefaultLimits()},
			Initial: raw,
		})
		if err != nil {
			t.Fatal(err)
		}
		hosts[i] = h
		// Bind IPv6 on nodes 1 and 2, and omit it on node 3 to mirror a host
		// where the daemon skipped an unsupported optional IPv6 listener.
		if i < 2 {
			if err := w.Bind(h, addr6[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.RunUntil(4 * node.Second); err != nil {
		t.Fatal(err)
	}
	n1 := w.Engine(hosts[0]).(*node.Node)
	if !n1.Link(2, true).Usable || n1.Link(2, false).Usable {
		t.Fatalf("unadvertised dual-stack node did not establish UDP6-only link to IPv6-only peer: v4=%+v v6=%+v",
			n1.Link(2, false), n1.Link(2, true))
	}
	if !n1.Link(3, false).Usable {
		t.Fatalf("unadvertised dual-stack node did not establish UDP4 link to peer without IPv6 socket: v4=%+v v6=%+v",
			n1.Link(3, false), n1.Link(3, true))
	}
	p12 := meshPacket(t, f.Service, 1, 2, 128, false)
	p13 := meshPacket(t, f.Service, 1, 3, 128, false)
	if err := w.InjectTun(hosts[0], p12); err != nil {
		t.Fatal(err)
	}
	if err := w.InjectTun(hosts[0], p13); err != nil {
		t.Fatal(err)
	}
	if err := w.RunUntil(7 * node.Second); err != nil {
		t.Fatal(err)
	}
	got2 := w.Tun(hosts[1])
	got3 := w.Tun(hosts[2])
	if len(got2) != 1 || !bytes.Equal(got2[0].Data[:got2[0].Size], p12) {
		t.Fatalf("IPv6-only advertised peer did not receive data over UDP6: deliveries=%d", len(got2))
	}
	if len(got3) != 1 || !bytes.Equal(got3[0].Data[:got3[0].Size], p13) {
		t.Fatalf("IPv4-only host did not receive data over UDP4: deliveries=%d", len(got3))
	}
}
