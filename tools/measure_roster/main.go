// Command measure_roster measures a publisher and a separate file-backed receiver.
// Fixture files contain only predictable test data; output reports resource
// counters and sizes, never keys or invitations.
package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"tam/internal/acl"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func main() {
	count := flag.Int("nodes", 2, "number of nodes (2..254)")
	scenario := flag.String("scenario", "broad", "broad, endpoints, intervals, fanout, dense, rule-limit, distinct, unique-rules or max-labels")
	mode := flag.String("mode", "publish", "publish, receive or prepare-rejection")
	dir := flag.String("fixtures", "", "directory for prepared test documents and receiver inputs")
	limits := roster.DefaultLimits()
	flag.IntVar(&limits.ViewIntervals, "view-intervals", limits.ViewIntervals, "stored interval budget for measurement fixtures")
	flag.Parse()
	var err error
	switch *mode {
	case "publish":
		err = publish(*count, *scenario, *dir, limits)
	case "receive":
		err = receive(*dir, limits)
	case "prepare-rejection":
		err = prepareRejection(*dir)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func publish(count int, scenario, dir string, limits roster.Limits) error {
	if count < 2 || count > roster.MaxMembers {
		return fmt.Errorf("nodes must be in 2..254")
	}
	n, err := testnet.New([32]byte{73}, count, true)
	if err != nil {
		return err
	}
	defer n.Close()
	if err := configure(n, scenario); err != nil {
		return err
	}
	if err := writeReceiverInputs(dir, n); err != nil {
		return err
	}
	printEnvironment("publish", limits)
	fmt.Printf("nodes=%d scenario=%s\n", count, scenario)
	var parent roster.Revision
	for branch := 0; branch < 3; branch++ {
		if branch > 0 {
			for i := range n.Source.Nodes {
				n.Source.Nodes[i].Name = fmt.Sprintf("branch-%d-host-%03d", branch, i+1)
				n.Source.Nodes[i].Functions.Lan = branch == 1
			}
		}
		var raw []byte
		if err := measure(fmt.Sprintf("publish_%d", branch), func() error {
			var parents []roster.Revision
			version := uint64(1)
			if branch > 0 {
				parents, version = []roster.Revision{parent}, 2
			}
			var err error
			raw, err = n.Publish(version, parents, limits)
			return err
		}); err != nil {
			if errors.Is(err, roster.ErrSize) {
				fmt.Printf("result=budget_rejection error=%q\n", err)
				return nil
			}
			return err
		}
		d, err := roster.ParseDocument(raw, n.Service.NetPublic, limits)
		if err != nil {
			return err
		}
		if branch == 0 {
			parent = d.Revision()
			maxView, sumView := 0, 0
			for _, m := range d.Service().Members {
				info, _ := d.Section(m.NodeID, roster.NodeViewSection)
				maxView, sumView = max(maxView, int(info.PlainLength)), sumView+int(info.PlainLength)
			}
			source, _ := d.Section(0, roster.SourceSection)
			fmt.Printf("source_bytes=%d max_view_bytes=%d sum_view_bytes=%d\n", source.PlainLength, maxView, sumView)
		}
		fmt.Printf("document_%d_bytes=%d\n", branch, len(raw))
		if dir != "" {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("document-%d", branch)), raw, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeReceiverInputs(dir string, n *testnet.Network) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	public := n.Service.NetPublic
	if err := os.WriteFile(filepath.Join(dir, "network-public"), public[:], 0600); err != nil {
		return err
	}
	// Predictable test material, never printed or included in measurement logs.
	return os.WriteFile(filepath.Join(dir, "node-secret"), n.NodeSecrets[0][:], 0600)
}

// prepareRejection deliberately bypasses policy compilation for one malformed
// own payload. The common signed container is valid, permitting a receiver-only
// probe of refusal before loading the oversized ciphertext. This is a negative
// fixture generator, not an administrative publishing path.
func prepareRejection(dir string) error {
	if dir == "" {
		return fmt.Errorf("prepare-rejection requires -fixtures")
	}
	n, err := testnet.New([32]byte{73}, 2, true)
	if err != nil {
		return err
	}
	defer n.Close()
	if err := writeReceiverInputs(dir, n); err != nil {
		return err
	}
	limits := roster.DefaultLimits()
	p, err := acl.Compile(n.Service, n.Source, limits)
	if err != nil {
		return err
	}
	source, err := roster.EncodeSource(n.Source, n.Service, limits)
	if err != nil {
		return err
	}
	view, _ := p.View(2)
	encoded, err := roster.EncodeView(*view, n.Service, limits)
	if err != nil {
		return err
	}
	plain := []roster.PlainSection{
		{Recipient: 0, Type: roster.SourceSection, PayloadVersion: roster.SourceVersion, Public: n.Service.AdminPublic, Plain: source},
		{Recipient: 1, Type: roster.NodeViewSection, PayloadVersion: roster.PayloadVersion, Public: n.Source.Nodes[0].Identity.DHPublic, Plain: make([]byte, limits.View+1)},
		{Recipient: 2, Type: roster.NodeViewSection, PayloadVersion: roster.PayloadVersion, Public: n.Source.Nodes[1].Identity.DHPublic, Plain: encoded},
	}
	limits.View = roster.MaxViewBytes
	// Unique public test inputs for each section's key and ephemeral material.
	entropy := make([]byte, 64*len(plain))
	for i := range len(plain) * 2 {
		h := sha256.Sum256([]byte(fmt.Sprintf("tam/measure/rejection/%d", i)))
		copy(entropy[i*32:], h[:])
	}
	raw, err := roster.SignPayloads(roster.LocalNetworkKey{Network: n.Keys}, 1, nil, n.Service, plain, bytes.NewReader(entropy), limits)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "document-0"), raw, 0600); err != nil {
		return err
	}
	fmt.Printf("prepared_negative_fixture_bytes=%d own_plain_bytes=%d\n", len(raw), len(plain[1].Plain))
	return nil
}

func receive(dir string, limits roster.Limits) error {
	if dir == "" {
		return fmt.Errorf("receive requires -fixtures")
	}
	publicBytes, err := os.ReadFile(filepath.Join(dir, "network-public"))
	if err != nil {
		return err
	}
	secretBytes, err := os.ReadFile(filepath.Join(dir, "node-secret"))
	if err != nil {
		return err
	}
	defer clear(secretBytes)
	if len(publicBytes) != 32 || len(secretBytes) != 32 {
		return fmt.Errorf("invalid receiver fixture keys")
	}
	node := keys.DeriveNode([32]byte(secretBytes))
	defer node.Close()
	printEnvironment("receive", limits)
	var docs [3]*roster.Document
	var own [2]*roster.NodeView
	for i := range docs {
		f, err := os.Open(filepath.Join(dir, fmt.Sprintf("document-%d", i)))
		if err != nil {
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if err := measure(fmt.Sprintf("verify_%d", i), func() error {
			var err error
			docs[i], err = roster.ReadDocument(f, info.Size(), roster.Key(publicBytes), limits)
			return err
		}); err != nil {
			return err
		}
		if i < len(own) {
			if err := measure(fmt.Sprintf("open_own_%d", i), func() error {
				var err error
				own[i], err = docs[i].OpenView(1, node)
				return err
			}); err != nil {
				if errors.Is(err, roster.ErrSize) {
					fmt.Printf("result=own_budget_rejection error=%q\n", err)
					return nil
				}
				return err
			}
			fmt.Printf("own_%d_stored_intervals=%d\n", i, storedIntervals(own[i]))
		}
	}
	// Three saved revisions and old/new own policies coexist. Conflict detection
	// and Linux policy application are deliberately outside this isolated probe.
	runtime.GC()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	fmt.Printf("retained_heap_bytes=%d\n", mem.HeapAlloc)
	runtime.KeepAlive(docs)
	runtime.KeepAlive(own)
	return nil
}

func storedIntervals(v *roster.NodeView) int {
	seen := make(map[*roster.Interval]bool)
	count := 0
	for _, grants := range [][]roster.Grant{v.Inbound, v.Outbound} {
		for _, g := range grants {
			for _, ps := range [][]roster.Interval{g.Rights.TCP, g.Rights.UDP} {
				if len(ps) != 0 && !seen[&ps[0]] {
					seen[&ps[0]] = true
					count += len(ps)
				}
			}
		}
	}
	return count
}

func printEnvironment(mode string, limits roster.Limits) {
	fmt.Printf("go=%s os=%s arch=%s mode=%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, mode)
	fmt.Printf("limits source=%d view=%d module=%d body=%d inbound_intervals=%d stored_view_intervals=%d\n", limits.Source, limits.View, limits.Module, limits.Body, roster.MaxInboundIntervals, limits.ViewIntervals)
}

var observedPeakRSS uint64

func measure(label string, f func() error) error {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	err := f()
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	status, statusErr := os.ReadFile("/proc/self/status")
	if statusErr != nil {
		return statusErr
	}
	var peak uint64
	for line := range strings.SplitSeq(string(status), "\n") {
		if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "VmHWM:" {
			peak, statusErr = strconv.ParseUint(fields[1], 10, 64)
			if statusErr != nil {
				return statusErr
			}
		}
	}
	if peak == 0 {
		return fmt.Errorf("missing VmHWM in /proc/self/status")
	}
	observedPeakRSS = max(observedPeakRSS, peak)
	fmt.Printf("%s ms=%.3f allocated_bytes=%d heap_bytes=%d process_peak_rss_kib=%d\n", label, float64(elapsed.Microseconds())/1000, after.TotalAlloc-before.TotalAlloc, after.HeapAlloc, observedPeakRSS)
	return err
}

func configure(n *testnet.Network, scenario string) error {
	n.Source.Rules = nil
	n.Source.Groups = nil
	for i := range n.Source.Nodes {
		n.Source.Nodes[i].ConnectRelays = roster.RelaySelection{}
		n.Source.Nodes[i].Functions = roster.Functions{Relay: i < 2, Exit: true, Lan: true}
	}
	switch scenario {
	case "broad", "dense", "endpoints", "max-labels":
		n.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "members"}, Destination: roster.Selector{Kind: "members"}, Rights: roster.Rights{
			TCP: []roster.Interval{{1, 65535}}, UDP: []roster.Interval{{1, 65535}}, Echo: true, Exit: true, Lan: true}}}
		for i := range n.Source.Nodes {
			if scenario == "dense" {
				n.Source.Nodes[i].Functions.Relay = true
				continue
			}
			// Two UDP families; endpoints exercises the maximum candidate count.
			for family := 4; family <= 6; family += 2 {
				ep := roster.Endpoint{Name: fmt.Sprintf("public-%d", family), Profile: roster.UDP}
				if family == 4 {
					ep.Listen = netip.MustParseAddrPort("0.0.0.0:40123")
				} else {
					ep.Listen = netip.MustParseAddrPort("[::]:40123")
				}
				candidates := 1
				if scenario == "endpoints" || scenario == "max-labels" {
					candidates = 16
				}
				for j := 1; j <= candidates; j++ {
					address := netip.AddrFrom4([4]byte{198, 51, byte(i + 1), byte(j)})
					if family == 6 {
						address = netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::%x", i+1, j))
					}
					ep.Addresses = append(ep.Addresses, netip.AddrPortFrom(address, 40123))
				}
				n.Source.Nodes[i].Endpoints = append(n.Source.Nodes[i].Endpoints, ep)
			}
			if scenario == "max-labels" {
				node := &n.Source.Nodes[i]
				prefix := fmt.Sprintf("host-%03d-", i+1)
				node.Name = prefix + strings.Repeat("x", 63-len(prefix))
				for j := range node.Endpoints {
					prefix := node.Endpoints[j].Name + "-"
					node.Endpoints[j].Name = prefix + strings.Repeat("x", 63-len(prefix))
				}
			}
		}
	case "intervals", "fanout":
		senders := min(len(n.Nodes)-1, 32)
		if scenario == "fanout" {
			senders = 1
		}
		perProtocol := roster.MaxInboundIntervals / senders / 2
		for offset := 0; offset < perProtocol; offset += roster.MaxRuleIntervals {
			group := roster.Group{Name: fmt.Sprintf("senders-%04d", offset)}
			for _, node := range n.Source.Nodes[:senders] {
				group.Members = append(group.Members, node.Identity.Ref())
			}
			n.Source.Groups = append(n.Source.Groups, group)
			var ports []roster.Interval
			for j := offset; j < min(offset+roster.MaxRuleIntervals, perProtocol); j++ {
				port := uint16(57345 + j*2)
				ports = append(ports, roster.Interval{port, port})
			}
			n.Source.Rules = append(n.Source.Rules, roster.Rule{Source: roster.Selector{Kind: "group", Group: group.Name}, Destination: roster.Selector{Kind: "members"}, Rights: roster.Rights{TCP: ports, UDP: ports}})
		}
	case "rule-limit", "unique-rules":
		for i := 0; i < roster.MaxGroups; i++ {
			index := 0
			if i >= roster.MaxGroups/2 {
				index = len(n.Nodes) - 1
			}
			n.Source.Groups = append(n.Source.Groups, roster.Group{Name: fmt.Sprintf("group-%02d", i), Members: []roster.NodeRef{n.Source.Nodes[index].Identity.Ref()}})
		}
		var ports []roster.Interval
		for i := 0; i < roster.MaxRuleIntervals; i++ {
			p := uint16(60001 + 2*i)
			ports = append(ports, roster.Interval{p, p})
		}
		for _, a := range n.Source.Groups {
			for _, b := range n.Source.Groups {
				n.Source.Rules = append(n.Source.Rules, roster.Rule{Source: roster.Selector{Kind: "group", Group: a.Name}, Destination: roster.Selector{Kind: "group", Group: b.Name}, Rights: roster.Rights{TCP: slices.Clone(ports), UDP: slices.Clone(ports)}})
			}
		}
		if scenario == "unique-rules" {
			for i := range n.Source.Rules {
				var lists [2][]roster.Interval
				for protocol := range lists {
					step, offset := 13+2*(i%17), (i*997)%4096
					if protocol == 1 {
						step, offset = 71+2*(i%13), (i*1031+17)%4096
					}
					for j := 0; j < 128; j++ {
						port := uint16(55345 + 2*((offset+j*step)%4096))
						lists[protocol] = append(lists[protocol], roster.Interval{port, port})
					}
					slices.SortFunc(lists[protocol], func(a, b roster.Interval) int { return int(a[0]) - int(b[0]) })
				}
				n.Source.Rules[i].Rights = roster.Rights{TCP: lists[0], UDP: lists[1]}
			}
		}
	case "distinct":
		// Each recipient selects half the groups, keeping 8192 incoming
		// intervals but giving the sender 253 different effective port sets.
		var members [64][]roster.NodeRef
		for _, node := range n.Source.Nodes[1:] {
			type rank struct {
				index int
				hash  [32]byte
			}
			ranks := make([]rank, 64)
			for g := range ranks {
				ranks[g] = rank{g, sha256.Sum256([]byte{73, node.Identity.NodeID, byte(g)})}
			}
			slices.SortFunc(ranks, func(a, b rank) int { return bytes.Compare(a.hash[:], b.hash[:]) })
			for _, r := range ranks[:32] {
				members[r.index] = append(members[r.index], node.Identity.Ref())
			}
		}
		ref := n.Source.Nodes[0].Identity.Ref()
		for g := 0; g < 64; g++ {
			name := fmt.Sprintf("targets-%02d", g)
			n.Source.Groups = append(n.Source.Groups, roster.Group{Name: name, Members: members[g]})
			r := roster.Rights{}
			for p := 0; p < 128; p++ {
				tcp := uint16(1 + 2*(128*g+p))
				udp := uint16(40001 + 2*(128*g+p))
				r.TCP = append(r.TCP, roster.Interval{tcp, tcp})
				r.UDP = append(r.UDP, roster.Interval{udp, udp})
			}
			n.Source.Rules = append(n.Source.Rules, roster.Rule{Source: roster.Selector{Kind: "node", Node: &ref}, Destination: roster.Selector{Kind: "group", Group: name}, Rights: r})
		}
	default:
		return fmt.Errorf("unknown scenario %q", scenario)
	}
	return nil
}
