package sim

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestDataQueueProfile(t *testing.T) {
	for _, size := range []int{64, wire.MaxPacket} {
		for _, codel := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/codel=%t", size, codel), func(t *testing.T) {
				options := Options{MaxTrace: 300_000, DisableDataCoDel: !codel}
				s := newSessionWorldWithOptions(t, 556, 2, false, options, tcpOnly)
				w, from, to := s.world, s.hosts[0], s.hosts[1]
				packet := meshPacket(t, s.fixture.Service, 1, 2, size, false)
				runSession(t, s, node.Second)
				if err := w.InjectTun(from, packet); err != nil {
					t.Fatal(err)
				}
				const start = 2 * node.Second
				runSession(t, s, start)
				if len(w.Tun(to)) != 1 {
					t.Fatal("TCP E2E session did not open")
				}
				w.ClearCaptures(to)
				s.sent[0], s.sent[1] = s.sent[0][:0], s.sent[1][:0]
				const step = node.Second / 1000
				const offered = 4000
				const payloadOffset = 28 // IPv4 and UDP headers in meshPacket.
				recordSize := size + wire.MaxLinkMessage - wire.MaxPacket
				if err := w.SetStreamPath(from, to, roster.TCP, StreamPath{Delay: 10 * step, BytesPerSecond: uint64(630 * recordSize)}); err != nil {
					t.Fatal(err)
				}
				if err := w.SetStreamDelay(to, from, roster.TCP, 10*step); err != nil {
					t.Fatal(err)
				}
				var queued, delivered []node.Time
				var peak int
				capture := func() {
					for _, p := range s.sent[0] {
						if p.stream && len(p.data) == recordSize && p.expires >= start+3*node.Second {
							queued = append(queued, p.at-(p.expires-3*node.Second))
						}
					}
					for _, p := range w.Tun(to) {
						seq := binary.BigEndian.Uint32(p.Data[payloadOffset:])
						delivered = append(delivered, p.At-(start+node.Time(seq)*step))
					}
					peak = max(peak, s.nodes[0].Status().QueuedPackets)
					w.ClearCaptures(to)
					s.sent[0], s.sent[1] = s.sent[0][:0], s.sent[1][:0]
				}
				for i := range offered {
					binary.BigEndian.PutUint32(packet[payloadOffset:], uint32(i))
					if err := w.InjectTun(from, packet); err != nil {
						t.Fatal(err)
					}
					runSession(t, s, start+node.Time(i+1)*step)
					capture()
				}
				for range 20 {
					runSession(t, s, w.Now()+node.Second/10)
					capture()
				}
				stats := s.nodes[0].Status().Counters
				p95 := func(samples []node.Time) time.Duration {
					if len(samples) == 0 {
						t.Fatal("missing latency samples")
					}
					slices.Sort(samples)
					return time.Duration(samples[(95*len(samples)-1)/100]).Round(time.Microsecond)
				}
				t.Logf("%d offered, %d delivered, peak=%d packets, queue p95=%s, delivery p95=%s, full=%d codel=%d expired=%d",
					offered, len(delivered), peak, p95(queued), p95(delivered), stats.QueueFull, stats.QueueCoDel, stats.QueueExpired)
				if peak > 64 || stats.QueueFull == 0 || (stats.QueueCoDel > 0) != codel || stats.QueueExpired != 0 ||
					len(delivered)+int(stats.QueueFull+stats.QueueCoDel) != offered {
					t.Fatal("overload did not stay within its queue and drop budgets")
				}
			})
		}
	}
}

func TestTransitDataQueueServesHonestNeighbor(t *testing.T) {
	const relay, target = 2, 3
	s := newRosterWorldWith(t, 4, func(f *testnet.Network) {
		ref := f.Source.Nodes[relay].Identity.Ref()
		f.Source.Groups[1].Members = []roster.NodeRef{f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[target].Identity.Ref()}
		for i := range f.Source.Nodes {
			n := &f.Source.Nodes[i]
			n.Functions.Relay = i == relay
			n.ConnectRelays = roster.RelaySelection{}
			if i != relay {
				n.ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{ref}}
				n.Endpoints[0].Addresses = nil
			}
		}
		f.Source.Nodes[target].Endpoints = nil
		address := netip.AddrPortFrom(sessionAddress(relay).Addr(), 7778)
		f.Source.Nodes[relay].Endpoints = append([]roster.Endpoint{{Name: "tcp4", Profile: roster.TCP,
			Listen: netip.MustParseAddrPort("0.0.0.0:7778"), Addresses: []netip.AddrPort{address}, Envelope: envelope.KeySet{Current: envelope.Secret{25}}}},
			f.Source.Nodes[relay].Endpoints...)
	})
	w := s.w
	if err := w.SetStreamPath(s.hosts[relay], s.hosts[target], roster.TCP, StreamPath{Delay: 5 * node.Second / 1000, BytesPerSecond: 120_000}); err != nil {
		t.Fatal(err)
	}
	bulk := meshPacket(t, s.f.Service, 1, 4, 1280, false)
	honest := meshPacket(t, s.f.Service, 2, 4, 64, false)
	push := func(i int, packet []byte) {
		t.Helper()
		if err := w.InjectTun(s.hosts[i], packet); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 4*node.Second)
	push(0, bulk)
	push(1, honest)
	const start = 5 * node.Second
	s.run(t, start)
	dst := s.hosts[target]
	if len(w.Tun(dst)) != 2 {
		t.Fatalf("relay fixture did not establish both flows: %d deliveries", len(w.Tun(dst)))
	}
	w.ClearCaptures(dst)
	var delays []node.Time
	var peak, bulkReceives int
	const step = 2 * node.Second / 1000
	const offered = 2000
	capture := func() {
		for _, p := range w.Tun(dst) {
			if p.Size == len(honest) {
				at := start + node.Time(binary.BigEndian.Uint32(p.Data[28:]))*step
				delays = append(delays, p.At-at)
			} else {
				bulkReceives++
			}
		}
		w.ClearCaptures(dst)
		peak = max(peak, s.status(relay).QueuedPackets)
	}
	for i := range offered {
		binary.BigEndian.PutUint16(bulk[20:], uint16(1000+i)) // Distinct bulk flows in one authenticated share.
		push(0, bulk)
		if i%25 == 0 {
			binary.BigEndian.PutUint32(honest[28:], uint32(i))
			push(1, honest)
		}
		s.run(t, start+node.Time(i+1)*step)
		capture()
	}
	for range 20 {
		s.run(t, w.Now()+node.Second/10)
		capture()
	}
	var enqueued []node.Time
	recordSize := uint16(len(honest) + wire.MaxLinkMessage - wire.MaxPacket)
	for _, event := range w.Trace() {
		if event.Host == s.hosts[relay] && event.At >= start && event.Kind == TraceAction && event.Code == uint8(node.Send) && event.Size == recordSize {
			arrival := start + node.Time(len(enqueued)*25)*step
			enqueued = append(enqueued, event.At-arrival)
		}
	}
	slices.Sort(delays)
	if len(delays) != offered/25 || len(enqueued) != len(delays) || bulkReceives == 0 || s.status(relay).Counters.QueueFull == 0 || peak > 65 {
		t.Fatalf("relay overload: honest sent=%d delivered=%d, bulk=%d, peak=%d, full drops=%d", len(enqueued), len(delays), bulkReceives, peak, s.status(relay).Counters.QueueFull)
	}
	slices.Sort(enqueued)
	t.Logf("honest %d/%d delivered, enqueue p95=%s, delivery p95=%s max=%s, bulk %d/%d delivered, relay queue peak=%d, full drops=%d",
		len(delays), offered/25, time.Duration(enqueued[(95*len(enqueued)-1)/100]).Round(time.Microsecond),
		time.Duration(delays[(95*len(delays)-1)/100]).Round(time.Microsecond), time.Duration(delays[len(delays)-1]).Round(time.Microsecond),
		bulkReceives, offered, peak, s.status(relay).Counters.QueueFull)
}
