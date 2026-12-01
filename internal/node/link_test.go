package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"tam/internal/buffer"
	"tam/internal/roster"
	"tam/internal/session/noise"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func nodePolicy(t testing.TB, count, self int) (Env, *testnet.Network) {
	t.Helper()
	f, err := testnet.New([32]byte{87}, count, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	for i := range f.Source.Nodes {
		src := &f.Source.Nodes[i]
		src.Functions.Relay = true
		src.ConnectRelays = roster.RelaySelection{}
		if i == 0 {
			src.ConnectRelays.Mode = roster.RelayAll
		}
		src.Endpoints = []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Addresses: []netip.AddrPort{unitAddress(i)}}}
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, err := doc.OpenView(uint8(self+1), f.Nodes[self])
	if err != nil {
		t.Fatal(err)
	}
	pool, err := buffer.NewPool(256, wire.MaxLinkMessage)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 64<<10)
	for i := 0; i < len(data); i += 32 {
		h := sha256.Sum256([]byte{byte(i), byte(i >> 8), byte(i >> 16)})
		copy(data[i:], h[:])
	}
	return Env{Rand: bytes.NewReader(data), Pool: pool, Instance: 1, Keys: f.Nodes[self], Policy: &Policy{Service: doc.Service(), View: *view, Revision: doc.Revision()}}, f
}

func unitAddress(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 7777)
}

func bootNode(t testing.TB, env Env) (*Node, []Action) {
	t.Helper()
	n := New(env, LoadedState{})
	t.Cleanup(n.Close)
	var out []Action
	n.Handle(0, Event{Kind: Tick}, &out)
	if len(out) != 1 || out[0].Kind != Persist {
		t.Fatalf("missing boot write: %+v", out)
	}
	op := out[0].Op
	out = out[:0]
	n.Handle(0, Event{Kind: StorageDone, Op: op}, &out)
	return n, out
}

func releaseActions(out []Action) {
	for _, a := range out {
		a.Packet.Buffer.Release()
	}
}

func injectLink(n *Node, now Time, local, remote netip.AddrPort, raw []byte, out *[]Action) {
	injectLinkAt(n, now, now, local, remote, raw, out)
}

func injectLinkAt(n *Node, handledAt, arrivedAt Time, local, remote netip.AddrPort, raw []byte, out *[]Action) {
	b, ok := n.env.Pool.Acquire()
	if !ok {
		panic("test packet pool exhausted")
	}
	b = b.Window(0, len(raw))
	copy(b.Bytes(), raw)
	n.Handle(handledAt, Event{Kind: ReceiveUDP, At: arrivedAt, Packet: Packet{Buffer: b, Local: local, Remote: remote}}, out)
}

func forgedInit(t testing.TB, f *testnet.Network, from, to int, epoch uint64, seq, index uint32, tag byte) []byte {
	t.Helper()
	private, err := f.Nodes[from].DHPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	h, err := noise.New(noise.Config{Context: noise.Context{NetID: [16]byte(f.Service.NetID), Layer: noise.Link}, Initiator: true, LocalPrivate: private, PeerPublic: f.Nodes[to].DHPublic(), Random: bytes.NewReader(bytes.Repeat([]byte{tag}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Abort()
	var payload [20]byte
	_, _ = wire.EncodeInitPayload(payload[:], wire.InitPayload{MinVersion: wire.Version, MaxVersion: wire.Version, SenderIndex: index, BootEpoch: epoch, InitSeq: seq})
	message, _, err := h.Write(make([]byte, 0, wire.NoiseInitSize), payload[:])
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 8+len(message))
	if _, err := wire.EncodeLink(raw, wire.LinkMessage{Kind: wire.KindInit, SenderIndex: index, Payload: message}); err != nil {
		t.Fatal(err)
	}
	return raw
}

func forgedResponse(t testing.TB, f *testnet.Network, raw []byte, index uint32, tag byte) []byte {
	response, _ := forgedResponseKeys(t, f, raw, index, tag)
	return response
}

func forgedResponseKeys(t testing.TB, f *testnet.Network, raw []byte, index uint32, tag byte) ([]byte, *noise.Keys) {
	t.Helper()
	m, err := wire.DecodeLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	private, err := f.Nodes[1].DHPrivate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private[:])
	h, err := noise.New(noise.Config{Context: noise.Context{NetID: [16]byte(f.Service.NetID), Layer: noise.Link}, LocalPrivate: private, Random: bytes.NewReader(bytes.Repeat([]byte{tag}, 32))})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Abort()
	if _, _, err := h.Read(m.Payload); err != nil {
		t.Fatal(err)
	}
	var payload [20]byte
	_, _ = wire.EncodeRespPayload(payload[:], wire.RespPayload{SelectedVersion: wire.Version, SenderIndex: index, ReceiverIndex: m.SenderIndex, BootEpoch: 1})
	message, keys, err := h.Write(make([]byte, 0, wire.NoiseRespSize), payload[:])
	if err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 12+len(message))
	_, err = wire.EncodeLink(response, wire.LinkMessage{Kind: wire.KindResp, SenderIndex: index, ReceiverIndex: m.SenderIndex, Payload: message})
	if err != nil {
		t.Fatal(err)
	}
	return response, keys
}

type fixedIndexReader struct {
	io.Reader
	calls int
	zero  bool
}

func (r *fixedIndexReader) Read(p []byte) (int, error) {
	if len(p) == 4 {
		r.calls++
		value := uint32(123)
		if r.zero {
			value = 0
		}
		binary.LittleEndian.PutUint32(p, value)
		return 4, nil
	}
	return r.Reader.Read(p)
}

func TestLinkIndexExhaustionAndSequenceStop(t *testing.T) {
	env, _ := nodePolicy(t, 2, 0)
	r := &fixedIndexReader{Reader: env.Rand, zero: true}
	env.Rand = r
	n, out := bootNode(t, env)
	defer releaseActions(out)
	if len(out) != 0 || r.calls != 16 || n.Status().SessionErr != ErrIndex || n.NextDeadline() <= 0 {
		t.Fatal("index allocation did not stop after sixteen draws", r.calls, n.Status())
	}
	_, _ = n.sessions.issuer.Next(^uint32(0))
	n.Handle(Second, Event{Kind: Tick}, &out)
	if !n.sessions.initStopped || n.NextDeadline() != Never {
		t.Fatal("sequence exhaustion spun or restarted initiation")
	}
}

func TestHandshakeIDExhaustionStopsInitiation(t *testing.T) {
	for _, layer := range []string{"link", "e2e"} {
		t.Run(layer, func(t *testing.T) {
			env, _ := nodePolicy(t, 2, 0)
			n, out := bootNode(t, env)
			defer releaseActions(out)
			e, p := n.sessions, n.sessions.peers[2]
			link := p.links[0]
			e.cancel(link, false)
			s := e.ensureE2E(p)
			sequence := p.sequence
			e.serial = ^uint64(0)
			if layer == "link" {
				e.begin(link)
			} else {
				e.beginE2E(p)
			}
			if !e.initStopped || n.Status().SessionErr != ErrOperation || p.sequence != sequence || link.pending != nil || s.pending != nil {
				t.Fatal("attempt identity exhaustion did not stop initiation before allocating an INIT sequence")
			}
			n.changePolicy(env.Policy)
			if n.Status().SessionErr != ErrOperation {
				t.Fatal("policy refresh changed the exhaustion error", n.Status().SessionErr)
			}
		})
	}
}

func TestLinkOldResponseAfterReceiveIndexReuse(t *testing.T) {
	env, f := nodePolicy(t, 2, 0)
	env.Rand = &fixedIndexReader{Reader: env.Rand}
	n, out := bootNode(t, env)
	if len(out) != 1 || out[0].Kind != Send {
		t.Fatal("missing INIT")
	}
	oldOp := out[0].Op
	oldResponse := forgedResponse(t, f, out[0].Packet.Buffer.Bytes(), 456, 11)
	releaseActions(out)
	out = nil
	l := n.sessions.peers[2].links[0]
	n.sessions.cancel(l, false)
	n.sessions.begin(l)
	if l.pending == nil || l.pending.index != 123 || l.pending.sequence != 2 {
		t.Fatal("index was not reused for a fresh attempt")
	}
	second := l.pending
	freshResponse := forgedResponse(t, f, second.init[:], 457, 12)
	injectLink(n, 1, unitAddress(0), unitAddress(1), oldResponse, &out)
	releaseActions(out)
	out = nil
	if l.pending != second || second.generation != nil || l.peer.epoch != 0 {
		t.Fatal("old response changed the new attempt")
	}
	n.Handle(2, Event{Kind: SendDone, Op: oldOp, At: 0}, &out)
	releaseActions(out)
	out = nil
	if l.pending != second {
		t.Fatal("cancelled write completion changed a reused index")
	}
	injectLink(n, 3, unitAddress(0), unitAddress(1), freshResponse, &out)
	defer releaseActions(out)
	if l.pending == nil || l.pending.generation == nil || l.pending.generation.remoteIndex != 457 {
		t.Fatal("fresh response was not accepted")
	}
}

func TestLinkDeniedBudgetPreservesAuthenticatedEpochAndWindow(t *testing.T) {
	env, f := nodePolicy(t, 2, 1)
	n, out := bootNode(t, env)
	releaseActions(out)
	out = nil
	p := n.sessions.peers[1]
	p.linkIncoming.credit = 0
	raw := forgedInit(t, f, 0, 1, 999, 1234, 700, 31)
	injectLink(n, 1, unitAddress(1), unitAddress(0), raw, &out)
	if len(out) != 0 || p.epoch != 0 || n.sessions.linkPending != 0 {
		t.Fatal("budget refusal changed protocol state")
	}
	if epoch, high := p.replay[0].Highest(); epoch != 0 || high != 0 {
		t.Fatal("budget refusal moved the replay window")
	}
	p.linkIncoming.credit = Second
	injectLink(n, 2, unitAddress(1), unitAddress(0), raw, &out)
	defer releaseActions(out)
	if p.epoch != 999 || n.sessions.linkPending != 1 {
		t.Fatal("refused INIT was incorrectly remembered")
	}
}

func TestLinkTechnicalIdentityDoesNotAuthorizeSession(t *testing.T) {
	env, f := nodePolicy(t, 3, 1)
	n, out := bootNode(t, env)
	releaseActions(out)
	out = nil
	if len(env.Policy.View.Peers) != 2 || n.sessions.peers[3] != nil {
		t.Fatal("fixture did not retain a technical-only identity")
	}
	injectLink(n, 1, unitAddress(1), unitAddress(2), forgedInit(t, f, 2, 1, 1, 1, 701, 32), &out)
	defer releaseActions(out)
	if len(out) != 0 || n.sessions.peers[3] != nil || n.sessions.linkPending != 0 || n.Status().Counters.Denied == 0 {
		t.Fatal("LSA key created session permission")
	}
}

func TestLinkRejectsUndersizedPacketPool(t *testing.T) {
	env, _ := nodePolicy(t, 2, 0)
	pool, err := buffer.NewPool(8, wire.MaxLinkMessage-1)
	if err != nil {
		t.Fatal(err)
	}
	env.Pool = pool
	n := New(env, LoadedState{})
	t.Cleanup(n.Close)
	if n.Status().Phase != Failed || n.Status().Err != ErrEnvironment {
		t.Fatal("undersized pool reached packet construction")
	}
}

func FuzzUDPLinkInput(f *testing.F) {
	env, fixture := nodePolicy(f, 2, 1)
	seed := forgedInit(f, fixture, 0, 1, 1, 1, 701, 33)
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{3, 0, 0, 0})
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > wire.MaxLinkMessage {
			return
		}
		pool, err := buffer.NewPool(16, wire.MaxLinkMessage)
		if err != nil {
			t.Fatal(err)
		}
		local := env
		local.Pool = pool
		entropy := make([]byte, 4096)
		for i := 0; i < len(entropy); i += 32 {
			h := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
			copy(entropy[i:], h[:])
		}
		local.Rand = bytes.NewReader(entropy)
		n, out := bootNode(t, local)
		releaseActions(out)
		out = nil
		injectLink(n, 1, unitAddress(1), unitAddress(0), src, &out)
		releaseActions(out)
		n.Close()
		if pool.InUse() != 0 {
			t.Fatal("packet input leaked a buffer lease")
		}
		if n.ops.Pending() > MaxOperations || n.sessions.linkPending > MaxPendingLinks {
			t.Fatal("packet input exceeded state limits")
		}
	})
}

func TestLinkDelayedWriteCompletionUsesOriginalNetworkDeadline(t *testing.T) {
	env, _ := nodePolicy(t, 2, 0)
	n, out := bootNode(t, env)
	if len(out) != 1 {
		t.Fatal("missing initial send")
	}
	op := out[0].Op
	releaseActions(out)
	out = nil
	n.Handle(11*Second, Event{Kind: SendDone, Op: op, At: 0}, &out)
	defer releaseActions(out)
	if len(out) != 0 || n.sessions.peers[2].links[0].pending != nil || n.Status().Counters.Timeout != 1 || n.NextDeadline() <= 11*Second {
		t.Fatal("late completion emitted an expired INIT or extended its deadline")
	}
}

func TestLinkPeerFloodLeavesAuthenticationBudgetForOtherPeers(t *testing.T) {
	env, f := nodePolicy(t, 32, 0)
	n, out := bootNode(t, env)
	releaseActions(out)
	out = nil
	for seq := uint32(1); seq <= 100; seq++ {
		raw := forgedInit(t, f, 1, 0, 1, seq, seq, byte(seq))
		injectLink(n, 0, unitAddress(0), unitAddress(1), raw, &out)
		releaseActions(out)
		out = nil
	}
	other := forgedInit(t, f, 2, 0, 1, 1, 1, 201)
	injectLink(n, 0, unitAddress(0), unitAddress(2), other, &out)
	defer releaseActions(out)
	_, floodHigh := n.sessions.peers[2].replay[0].Highest()
	_, otherHigh := n.sessions.peers[3].replay[0].Highest()
	if floodHigh != 4 || otherHigh != 1 || n.Status().Counters.Budget != 96 {
		t.Fatal("one source exhausted other peers' computation budget", floodHigh, otherHigh, n.Status())
	}
	t.Logf("requests=100 flood_accepted=%d flood_budget_drops=%d other_peer_accepted=%d pending=%d", floodHigh, n.Status().Counters.Budget, otherHigh, n.sessions.linkPending)
}

// confirmedUnitLink gives the test the remote keys, allowing authenticated
// packet injection without bypassing the receiving engine's replay checks.
func confirmedUnitLink(t testing.TB) (*Node, *noise.Keys, *linkState) {
	t.Helper()
	env, f := nodePolicy(t, 2, 0)
	n, out := bootNode(t, env)
	init := bytes.Clone(out[0].Packet.Buffer.Bytes())
	op := out[0].Op
	releaseActions(out)
	out = nil
	n.Handle(0, Event{Kind: SendDone, Op: op}, &out)
	response, remote := forgedResponseKeys(t, f, init, 456, 222)
	injectLink(n, 0, unitAddress(0), unitAddress(1), response, &out)
	releaseActions(out)
	l := n.sessions.peers[2].links[0]
	g := l.pending.generation
	p := g.confirmation
	reply := wire.Probe{ID: p.id, Stamp: p.stamp, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash), Observed: unitAddress(0)}
	body := make([]byte, wire.ProbeHeaderSize)
	if _, err := wire.EncodeProbe(body, reply, true); err != nil {
		t.Fatal(err)
	}
	out = nil
	injectLink(n, 0, unitAddress(0), unitAddress(1), remoteLinkFrame(t, remote, g.index, wire.TypeProbeReply, body), &out)
	releaseActions(out)
	if l.current != g {
		t.Fatal("unit link did not confirm")
	}
	return n, remote, l
}

func remoteLinkFrame(t testing.TB, keys *noise.Keys, index uint32, typ wire.Type, body []byte) []byte {
	t.Helper()
	plain := make([]byte, wire.FrameHeaderSize+len(body))
	if _, err := wire.EncodeFrame(plain, wire.Frame{Header: wire.Header{Type: typ, TTL: 1, Src: 2, Dst: 1}, Body: body}); err != nil {
		t.Fatal(err)
	}
	counter, err := keys.Send.NextCounter()
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, wire.LinkHeaderSize, wire.LinkHeaderSize+len(plain)+wire.TagSize)
	_ = wire.EncodeLinkDataHeader(raw, index, counter)
	raw, err = keys.Send.Seal(raw, counter, raw, plain)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLinkPathChecksBoundCandidatesAndAmplification(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	var out []Action
	body := make([]byte, wire.ProbeHeaderSize)
	_, _ = wire.EncodeProbe(body, wire.Probe{ID: 123, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash)}, false)
	for i := 0; i < 20; i++ {
		source := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 5555)
		raw := remoteLinkFrame(t, keys, l.current.index, wire.TypeProbe, body)
		injectLink(n, 0, unitAddress(0), source, raw, &out)
		for _, a := range out {
			if a.Kind == Send && a.Packet.Buffer.Len() > len(raw)*3 {
				t.Fatal("unvalidated address received an amplified reply")
			}
		}
		releaseActions(out)
		out = nil
	}
	if n.sessions.pathCount != 2 || l.current.endpoint != unitAddress(1) {
		t.Fatal("unvalidated addresses exceeded candidate cap or changed endpoint")
	}
	// Repeating the captured encrypted bytes contributes no new allowance.
	raw := remoteLinkFrame(t, keys, l.current.index, wire.TypeProbe, body)
	source := l.paths[0].remote
	injectLink(n, 0, unitAddress(0), source, raw, &out)
	releaseActions(out)
	out = nil
	credit := l.paths[0].credit
	for range 50 {
		injectLink(n, 0, unitAddress(0), source, raw, &out)
	}
	if l.paths[0].credit != credit || len(out) != 0 {
		t.Fatal("replayed packet increased amplification allowance")
	}
	for at := Second / 10; at < 3*Second; at += Second / 10 {
		n.Handle(at, Event{Kind: Tick}, &out)
		releaseActions(out)
		out = nil
		for _, c := range l.paths {
			if c != nil && c.sent > c.credit*3 {
				t.Fatal("challenge retries exceeded total allowance", c.sent, c.credit)
			}
		}
	}
}

func TestLinkPathResponseThroughOtherSourceProvesChallengeTarget(t *testing.T) {
	n, keys, l := confirmedUnitLink(t)
	var out []Action
	body := make([]byte, wire.ProbeHeaderSize)
	_, _ = wire.EncodeProbe(body, wire.Probe{ID: 123, RosterVersion: 1, RosterHash: [32]byte(n.sessions.policy.Revision.Hash)}, false)
	candidate := netip.MustParseAddrPort("203.0.113.8:6000")
	injectLink(n, 0, unitAddress(0), candidate, remoteLinkFrame(t, keys, l.current.index, wire.TypeProbe, body), &out)
	releaseActions(out)
	out = nil
	token := l.paths[0].token
	other := netip.MustParseAddrPort("203.0.113.9:7000")
	injectLink(n, 0, unitAddress(0), other, remoteLinkFrame(t, keys, l.current.index, wire.TypePathResponse, token[:]), &out)
	defer releaseActions(out)
	if n.sessions.pathCount != 1 || !l.paths[0].verified || l.paths[0].remote != candidate || l.current.endpoint != unitAddress(1) {
		t.Fatal("response source replaced challenge target or skipped full MTU")
	}
	full := 0
	for _, a := range out {
		if a.Kind == Send && a.Packet.Remote == candidate && a.Packet.Buffer.Len() == wire.MaxLinkMessage {
			full++
		}
	}
	if full != 1 {
		t.Fatal("validated challenge target did not receive a full MTU check")
	}
	// Tokens from an expired check cannot create a candidate or move the path.
	n.sessions.clearPaths(l)
	out = nil
	injectLink(n, Second, unitAddress(0), other, remoteLinkFrame(t, keys, l.current.index, wire.TypePathResponse, token[:]), &out)
	releaseActions(out)
	if n.sessions.pathCount != 0 || l.current.endpoint != unitAddress(1) {
		t.Fatal("late token revived a path check")
	}
}

func TestLinkLateEnableRechecksPacketCapacity(t *testing.T) {
	env, _ := nodePolicy(t, 2, 0)
	policy := env.Policy
	env.Policy = nil
	env.Pool, _ = buffer.NewPool(4, 100)
	n, out := bootNode(t, env)
	defer releaseActions(out)
	n.Handle(0, Event{Kind: PolicyChanged}, &out)
	n.Handle(0, Event{Kind: PolicyChanged, Policy: policy}, &out)
	if n.Status().SessionErr != ErrEnvironment || n.sessions.policy != nil || len(out) != 0 {
		t.Fatal("late policy installation bypassed packet slot validation")
	}
}

func TestLinkProbeCompletionRequiresGenerationObject(t *testing.T) {
	n, _, l := confirmedUnitLink(t)
	var operation OpID
	var record linkSend
	for op, s := range n.sessions.linkSends {
		if s.purpose == sendMTU {
			operation, record = op, s
			break
		}
	}
	if operation.Seq == 0 {
		t.Fatal("missing probe operation")
	}
	// Even both numeric identifiers colliding cannot transfer an old adapter
	// result to a new generation. No keys are needed for this local completion.
	fresh := &linkGeneration{index: l.current.index, removeAt: Never, rekeyAt: After(n.now, 120*Second), mtu: [3]probeExchange{{id: record.probe, inFlight: true, deadline: Never}}}
	l.current = fresh
	var out []Action
	n.Handle(0, Event{Kind: SendDone, Op: operation, Err: io.ErrUnexpectedEOF}, &out)
	defer releaseActions(out)
	if l.down || !fresh.mtu[0].inFlight || fresh.mtu[0].id != record.probe {
		t.Fatal("old completion changed a reused generation index")
	}
}
