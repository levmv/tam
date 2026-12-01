package sim

import (
	"os"
	"slices"
	"testing"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

func TestStreamWindowProfile(t *testing.T) {
	if os.Getenv("TAM_MEASURE_STREAM_WINDOW") != "1" {
		t.Skip("set TAM_MEASURE_STREAM_WINDOW=1 to run the profile")
	}
	for _, network := range []struct {
		rtt, batch node.Time
		both       bool
	}{
		{30 * node.Second / 1000, 0, false}, {80 * node.Second / 1000, 0, false}, {200 * node.Second / 1000, 0, false},
		{80 * node.Second / 1000, 25 * node.Second / 1000, false}, {80 * node.Second / 1000, 0, true},
	} {
		for _, mode := range []struct {
			name     string
			window   uint64
			ackDelay node.Time
		}{{"fixed-32KiB", 32 << 10, 0}, {"adaptive-256KiB", 256 << 10, 0}, {"adaptive-128KiB", 128 << 10, 0},
			{"adaptive-128KiB-20ms", 128 << 10, 20 * node.Second / 1000}} {
			pattern := "/one-way"
			if network.both {
				pattern = "/both-ways"
			}
			t.Run(mode.name+"/"+time.Duration(network.rtt).String()+"/batch-"+time.Duration(network.batch).String()+pattern, func(t *testing.T) {
				s := newSessionWorldWithOptions(t, 542, 2, false, Options{StreamWindowCap: mode.window, StreamAckDelay: mode.ackDelay}, tcpOnly)
				w, from, to := s.world, s.hosts[0], s.hosts[1]
				const fullRate = 4_000_000
				setRates := func(rate uint64) {
					t.Helper()
					if err := w.SetStreamPath(from, to, roster.TCP, StreamPath{Delay: network.rtt / 2, BytesPerSecond: rate}); err != nil {
						t.Fatal(err)
					}
					reverse := StreamPath{Delay: network.rtt / 2, DeliveryBatch: network.batch}
					if network.both {
						reverse.BytesPerSecond = rate
					}
					if err := w.SetStreamPath(to, from, roster.TCP, reverse); err != nil {
						t.Fatal(err)
					}
				}
				setRates(fullRate)
				runSession(t, s, 2*node.Second)
				senders := 1
				if network.both {
					senders = 2
				}
				var payloads [2][]byte
				for i := range senders {
					payloads[i] = meshPacket(t, s.fixture.Service, uint8(i+1), uint8(2-i), wire.MaxPacket, false)
					if err := w.InjectTun(s.hosts[i], payloads[i]); err != nil {
						t.Fatal(err)
					}
				}
				runSession(t, s, 4*node.Second)
				if len(w.Tun(to)) != 1 {
					t.Fatal("warmup exchange did not reach TUN")
				}
				var pingID uint64
				pingTimes := make(map[uint64]node.Time)
				measure := func(name string, seconds node.Time) {
					t.Helper()
					const step = node.Second / 200
					start := w.Now()
					var bytes [2]int
					missed := 0
					var latencies []node.Time
					before := s.nodes[0].Status().Counters.QueueExpired + s.nodes[1].Status().Counters.QueueExpired
					for now := start; now < start+seconds*node.Second; now += step {
						w.ClearTrace()
						w.ClearCaptures(from)
						w.ClearCaptures(to)
						for i := range senders {
							for range max(0, 28-s.nodes[i].Status().QueuedPackets) {
								if err := w.InjectTun(s.hosts[i], payloads[i]); err != nil {
									t.Fatal(err)
								}
							}
						}
						// The normal per-peer diagnostic quota permits one request per
						// second. Keep its wait out of the transport comparison.
						if (now-start)%(5*node.Second/4) == 0 {
							pingID++
							pingTimes[pingID] = now
							if err := w.Control(from, node.Control{ID: pingID, Kind: node.ControlPing, Peer: 2, Size: wire.EchoShortSize}); err != nil {
								t.Fatal(err)
							}
						}
						runSession(t, s, now+step)
						for i := range senders {
							for _, packet := range w.Tun(s.hosts[1-i]) {
								bytes[i] += packet.Size
							}
						}
						for _, r := range w.Responses(from) {
							at, ok := pingTimes[r.ID]
							delete(pingTimes, r.ID)
							if !ok || at < start {
								continue
							}
							if r.Err == nil {
								latencies = append(latencies, r.At-at)
							} else {
								missed++
							}
						}
					}
					slices.Sort(latencies)
					p95 := node.Time(0)
					if n := len(latencies); n != 0 {
						p95 = latencies[(95*n+99)/100-1]
					}
					after := s.nodes[0].Status().Counters.QueueExpired + s.nodes[1].Status().Counters.QueueExpired
					pending := 0
					for _, at := range pingTimes {
						if at >= start {
							pending++
						}
					}
					factor := 8 / (1e6 * float64(seconds))
					t.Logf("%s goodput=%.2f/%.2f Mbit/s forward/reverse echo_p95=%s echo_ok=%d echo_err=%d echo_pending=%d queue_expired=%d", name,
						float64(bytes[0])*factor, float64(bytes[1])*factor, time.Duration(p95).Round(time.Millisecond), len(latencies), missed, pending, after-before)
				}
				measure("steady", 10)
				setRates(fullRate / 10)
				measure("rate-down", 10)
				runSession(t, s, w.Now()+3*node.Second)
				setRates(fullRate)
				measure("after-idle", 5)
			})
		}
	}
}
