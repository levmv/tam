package sim

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"slices"
	"testing"
	"time"
	"unsafe"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
)

type timedMeshNode struct {
	*node.Node
	measure bool
	tick    []time.Duration
	udp     []time.Duration
}

func (n *timedMeshNode) Handle(now node.Time, ev node.Event, out *[]node.Action) {
	if !n.measure {
		n.Node.Handle(now, ev, out)
		return
	}
	start := time.Now()
	n.Node.Handle(now, ev, out)
	elapsed := time.Since(start)
	switch ev.Kind {
	case node.Tick:
		n.tick = append(n.tick, elapsed)
	case node.ReceiveUDP:
		n.udp = append(n.udp, elapsed)
	}
}

func TestMeshScaleProfile(t *testing.T) {
	dir := os.Getenv("TAM_SCALE_PROFILE_DIR")
	if dir == "" {
		t.Skip("set TAM_SCALE_PROFILE_DIR to write scale measurements")
	}
	for _, count := range []int{6, 64, 254} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			profileMesh(t, dir, count)
		})
	}
}

func profileMesh(t *testing.T, dir string, count int) {
	runtime.GC()
	var before, memory runtime.MemStats
	runtime.ReadMemStats(&before)
	f, err := testnet.New([32]byte{60}, count, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	relay := f.Source.Nodes[1].Identity.Ref()
	for i := range f.Source.Nodes {
		n := &f.Source.Nodes[i]
		n.Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777")}}
		n.Functions.Relay = i == 1
		n.ConnectRelays = roster.RelaySelection{}
		if n.Functions.Relay {
			n.Endpoints[0].Addresses = []netip.AddrPort{sessionAddress(i)}
		} else {
			n.ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{relay}}
		}
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	w, err := New(92, Options{MaxEvents: 16384, MaxTrace: 262144})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var center *timedMeshNode
	hosts := make([]HostID, 0, count)
	for i, key := range f.Nodes {
		host := RosterHost{Keys: key, Config: node.RosterConfig{Pins: f.Service, Limits: roster.DefaultLimits()}, Initial: raw}
		if i == 1 {
			host.Factory = func(env node.Env, state node.LoadedState) node.Engine {
				center = &timedMeshNode{Node: node.New(env, state)}
				return center
			}
		}
		id, err := w.AddRoster(sessionAddress(i), host)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, id)
	}
	start := time.Now()
	var peak uint64
	for until := node.Second / 10; ; until += node.Second / 10 {
		if err := w.RunUntil(until); err != nil {
			t.Fatal(err)
		}
		w.trace = w.trace[:0]
		runtime.ReadMemStats(&memory)
		peak = max(peak, memory.HeapAlloc)
		if center.Status().UsableLinks == count-1 && center.LinkStateGraph().Size() == count &&
			lsaRoutes(w, hosts[0], 1)[uint8(count)].NodeID == 2 {
			break
		}
		if until >= 40*node.Second {
			t.Fatalf("only %d links ready, graph has %d vertices", center.Status().UsableLinks, center.LinkStateGraph().Size())
		}
	}
	startup := time.Since(start)
	startupPeakEvents := w.peakEvents
	runtime.GC()
	runtime.ReadMemStats(&memory)
	t.Logf("startup: %d ms virtual, %s wall, heap live delta=%d KiB, sampled heap peak delta=%d KiB, queued events peak=%d (slot %d B)",
		w.Now()/(node.Second/1000), startup, (int64(memory.HeapAlloc)-int64(before.HeapAlloc))/1024,
		(int64(peak)-int64(before.HeapAlloc))/1024, startupPeakEvents, unsafe.Sizeof(scheduled{}))
	file, err := os.Create(filepath.Join(dir, fmt.Sprintf("heap-%d.pprof", count)))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(pprof.WriteHeapProfile(file), file.Close()); err != nil {
		t.Fatal(err)
	}
	packet := [2][]byte{meshPacket(t, f.Service, 1, uint8(count), 1280, false), meshPacket(t, f.Service, uint8(count), 1, 64, false)}
	ends := [2]HostID{hosts[0], hosts[count-1]}
	inject := func() {
		for i, id := range ends {
			if err := w.InjectTun(id, packet[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	inject()
	if err := w.RunUntil(w.Now() + node.Second); err != nil {
		t.Fatal(err)
	}
	for _, id := range ends {
		if len(w.Tun(id)) != 1 {
			t.Fatal("startup did not establish bidirectional DATA")
		}
		w.ClearCaptures(id)
	}
	w.peakEvents = len(w.heap)
	center.measure = true
	graph := center.LinkStateGraph()
	var delivered [2]int
	for round := range 400 {
		if round == 100 {
			delay := 10 * node.Second / 1000
			if err := w.SetPath(sessionAddress(0), sessionAddress(1), Path{MinDelay: delay, MaxDelay: delay}); err != nil {
				t.Fatal(err)
			}
		}
		inject()
		if err := w.RunUntil(w.Now() + node.Second/100); err != nil {
			t.Fatal(err)
		}
		for i, id := range ends {
			delivered[i] += len(w.Tun(id))
			w.ClearCaptures(id)
		}
		w.trace = w.trace[:0]
	}
	if graph == center.LinkStateGraph() || min(delivered[0], delivered[1]) < 390 {
		t.Fatalf("graph did not update under working traffic: delivered %v", delivered)
	}
	t.Logf("DATA during cost change: delivered %v, events peak=%d", delivered, w.peakEvents)
	logEventLatency(t, "Tick", center.tick)
	logEventLatency(t, "ReceiveUDP", center.udp)
}

func logEventLatency(t *testing.T, kind string, times []time.Duration) {
	t.Helper()
	if len(times) == 0 {
		t.Fatal("no timing samples", kind)
	}
	slices.Sort(times)
	t.Logf("%s handler: n=%d, p50=%s, p99=%s, max=%s", kind, len(times), times[(len(times)-1)/2],
		times[(99*len(times)+99)/100-1], times[len(times)-1])
}

func BenchmarkMeshData(b *testing.B) {
	for _, hops := range []int{1, 2} {
		for _, size := range []int{64, 1280} {
			b.Run(fmt.Sprintf("hops=%d/size=%d", hops, size), func(b *testing.B) {
				s := newRosterWorldWith(b, hops+1, func(f *testnet.Network) {
					if hops == 2 {
						transitEndpoints(f)
						relay := f.Source.Nodes[1].Identity.Ref()
						for _, i := range []int{0, 2} {
							f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{relay}}
						}
					}
				})
				dest := uint8(hops + 1)
				ids := [2]HostID{s.hosts[0], s.hosts[hops]}
				packets := [2][]byte{meshPacket(b, s.f.Service, 1, dest, size, false), meshPacket(b, s.f.Service, dest, 1, size, false)}
				step := func(elapsed node.Time) {
					for i, id := range ids {
						if err := s.w.InjectTun(id, packets[i]); err != nil {
							b.Fatal(err)
						}
					}
					s.run(b, s.w.Now()+elapsed)
					for _, id := range ids {
						if len(s.w.Tun(id)) != 1 {
							b.Fatal("missing DATA delivery", id)
						}
						s.w.ClearCaptures(id)
					}
					s.w.trace = s.w.trace[:0]
				}
				step(2 * node.Second)
				b.SetBytes(int64(2 * size))
				b.ReportAllocs()
				for b.Loop() {
					step(20)
				}
			})
		}
	}
}
