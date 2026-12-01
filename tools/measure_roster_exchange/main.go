// Command measure_roster_exchange checks transfer deadlines in virtual time and
// can prepare the same documents for a Linux run. Both active nodes have small,
// valid views. Padding in the other sections isolates transfer from view costs.
package main

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/sim"
	"tam/internal/testnet"
	"tam/internal/wire"
)

type measured struct {
	*node.Node
	goal                                                     *roster.Revision
	accepted                                                 node.Time
	reads, writes, packets, bytes, peakOps, failedAssemblies int
}

func (m *measured) Handle(now node.Time, ev node.Event, out *[]node.Action) {
	start := len(*out)
	if ev.Kind == node.ReceiveUDP {
		m.packets++
		m.bytes += ev.Packet.Buffer.Len()
	}
	m.Node.Handle(now, ev, out)
	status := m.Status()
	if m.accepted == 0 && status.Accepted == *m.goal && m.goal.Version != 0 {
		m.accepted = now
	}
	m.peakOps = max(m.peakOps, status.Pending)
	for _, a := range (*out)[start:] {
		if a.Kind != node.RosterWork {
			continue
		}
		switch a.Roster.Kind {
		case rostersync.ReadChunk:
			m.reads++
		case rostersync.WriteChunk:
			m.writes++
		case rostersync.Discard:
			if status.Accepted != *m.goal {
				m.failedAssemblies++
			}
		}
	}
}

func main() {
	bodyBytes := flag.Int("body-bytes", roster.MaxBodyBytes, "target signed body size (up to 64 MiB)")
	rtt := flag.Duration("rtt", 100*time.Millisecond, "symmetric network RTT")
	loss := flag.Int("loss", 0, "datagram loss in permille in each direction")
	fixtureDir := flag.String("linux-fixture", "", "write daemon state and an update bundle instead of running the simulation")
	flag.Parse()
	if err := run(*bodyBytes, *rtt, *loss, *fixtureDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(bodyBytes int, rtt time.Duration, loss int, fixtureDir string) error {
	if bodyBytes < 1 || bodyBytes > roster.MaxBodyBytes || rtt < 0 || loss < 0 || loss > 1000 {
		return fmt.Errorf("invalid transfer scenario")
	}
	f, err := testnet.New([32]byte{103}, 4, false)
	if err != nil {
		return err
	}
	defer f.Close()
	addresses := [2]netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:7777"), netip.MustParseAddrPort("198.51.100.2:7777")}
	for i := range 2 {
		n := &f.Source.Nodes[i]
		n.Functions.Relay = true
		n.ConnectRelays = roster.RelaySelection{Mode: roster.RelayList, Nodes: []roster.NodeRef{f.Source.Nodes[1-i].Identity.Ref()}}
		n.Endpoints = []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Addresses: []netip.AddrPort{addresses[i]}}}
	}
	initialVersion := uint64(1)
	if fixtureDir != "" {
		// The Linux archive must exceed a single document's size limit.
		initialVersion = 10
	}
	var initial []byte
	var headers [][]byte
	var parents []roster.Revision
	for version := uint64(1); version <= initialVersion; version++ {
		raw, err := f.Publish(version, parents, roster.DefaultLimits())
		if err != nil {
			return err
		}
		doc, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
		if err != nil {
			return err
		}
		if version == initialVersion {
			initial = raw
		} else {
			headers = append(headers, doc.HeaderBytes())
		}
		parents = []roster.Revision{doc.Revision()}
	}
	f.Source.Nodes[0].Name = "updated"
	base, err := f.Publish(initialVersion+1, parents, roster.DefaultLimits())
	if err != nil {
		return err
	}
	d2, err := roster.ParseDocument(base, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		return err
	}
	large, err := pad(f, d2, bodyBytes)
	if err != nil {
		return err
	}
	if fixtureDir != "" {
		return writeLinuxFixture(fixtureDir, f, headers, initial, large)
	}
	fmt.Printf("clock=virtual go=%s os=%s arch=%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range build.Deps {
			fmt.Printf("module=%s version=%s\n", dep.Path, dep.Version)
		}
	}
	d2, err = roster.ParseDocument(large, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		return err
	}
	goal := d2.Revision()
	w, err := sim.New(903, sim.Options{MaxTrace: 100000, MaxSteps: 10000000})
	if err != nil {
		return err
	}
	defer w.Close()
	var hosts [2]sim.HostID
	var engines [2]*measured
	for i := range 2 {
		hosts[i], err = w.AddRoster(addresses[i], sim.RosterHost{Keys: f.Nodes[i], Config: node.RosterConfig{Pins: f.Service, Limits: roster.DefaultLimits()}, Initial: initial, Factory: func(env node.Env, st node.LoadedState) node.Engine {
			engines[i] = &measured{Node: node.New(env, st), goal: &goal}
			return engines[i]
		}})
		if err != nil {
			return err
		}
		if err := w.SetPath(addresses[i], addresses[1-i], sim.Path{MinDelay: node.Time(rtt / 2), MaxDelay: node.Time(rtt / 2), LossPermille: uint16(loss)}); err != nil {
			return err
		}
	}
	if err := w.RunUntil(5 * node.Second); err != nil {
		return err
	}
	w.ClearTrace()
	start := w.Now()
	for _, m := range engines {
		m.reads, m.writes, m.packets, m.bytes, m.peakOps, m.failedAssemblies = 0, 0, 0, 0, 0, 0
	}
	if _, err := w.ImportRoster(hosts[0], large); err != nil {
		return err
	}
	deadline := 30*node.Second + node.Time((uint64(len(large))*uint64(node.Second)+32767)/32768)
	for until := start + node.Second; until <= node.After(start, deadline+10*node.Second); until += node.Second {
		if err := w.RunUntil(until); err != nil {
			return err
		}
		w.ClearTrace()
		if engines[1].accepted != 0 {
			fmt.Printf("body_bytes=%d document_bytes=%d chunk_bytes=%d window=%d rtt=%s loss_permille=%d\n", bodyBytes, len(large), wire.RosterChunkBytes, wire.RosterWindow, rtt, loss)
			fmt.Printf("accepted_after=%s deadline=%s failed_assemblies=%d sender_reads=%d receiver_writes=%d receiver_datagrams=%d receiver_wire_bytes=%d peak_operations=%d\n", time.Duration(engines[1].accepted-start), time.Duration(deadline), engines[1].failedAssemblies, engines[0].reads, engines[1].writes, engines[1].packets, engines[1].bytes, max(engines[0].peakOps, engines[1].peakOps))
			if engines[1].failedAssemblies != 0 {
				return fmt.Errorf("assembly exceeded its first deadline")
			}
			return nil
		}
	}
	return fmt.Errorf("transfer did not finish: sender_reads=%d receiver_writes=%d receiver_datagrams=%d sender=%+v receiver=%+v", engines[0].reads, engines[1].writes, engines[1].packets, engines[0].Status(), engines[1].Status())
}

func pad(f *testnet.Network, d *roster.Document, target int) ([]byte, error) {
	headerBytes := len(d.HeaderBytes())
	remaining := int64(target) - (d.Size() - int64(headerBytes))
	if remaining < 0 {
		return nil, fmt.Errorf("body target is smaller than the fixture")
	}
	body := roster.Body{Service: d.Service()}
	source, err := d.ReadSection(0, roster.SourceSection)
	if err != nil {
		return nil, err
	}
	body.Sections = append(body.Sections, source)
	for _, member := range d.Service().Members {
		section, err := d.ReadSection(member.NodeID, roster.NodeViewSection)
		if err != nil {
			return nil, err
		}
		if member.NodeID > 2 && remaining > 0 {
			extra := min(remaining, int64(roster.MaxViewBytes)-int64(section.PlainLength))
			section.PlainLength += uint32(extra)
			section.Ciphertext = make([]byte, int(section.PlainLength)+16)
			remaining -= extra
		}
		body.Sections = append(body.Sections, section)
	}
	if remaining != 0 {
		return nil, fmt.Errorf("fixture cannot fit requested body size")
	}
	limits := roster.DefaultLimits()
	limits.View = roster.MaxViewBytes
	return roster.SignDocument(f.Keys, d.Revision().Version, d.Parents(), body, limits)
}
