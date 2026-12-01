//go:build linux && integration

package integration

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/netnstest"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

const (
	recoveryWirePort = 10000
	recoveryAppPort  = 4242
	recoveryInterval = 100 * time.Millisecond
	recoveryLimit    = 2 * time.Second
)

type natRecoveryCase struct {
	name        string
	restart     int
	pause       time.Duration
	initDelay   time.Duration
	timeoutSide int
	afterRekey  bool
}

func TestNATRecovery(t *testing.T) {
	for _, scenario := range []natRecoveryCase{
		{name: "home-short", pause: 50 * time.Millisecond},
		{name: "home-before-init-timeout", initDelay: 9750 * time.Millisecond, timeoutSide: -1},
		{name: "home-after-init-timeout", initDelay: 10150 * time.Millisecond, timeoutSide: 1},
		{name: "home-24s", pause: 24 * time.Second},
		{name: "laptop-short", restart: 1, pause: 50 * time.Millisecond},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if isolated(t) {
				runNATRecovery(t, scenario)
			}
		})
	}
}

func TestNATRecoveryAfterRekey(t *testing.T) {
	if os.Getenv("TAM_TEST_NAT_REKEY") != "1" {
		t.Skip("set TAM_TEST_NAT_REKEY=1 to exercise the production rekey timer")
	}
	if !netnstest.EnterFor(t, 3*time.Minute) {
		return
	}
	runIP(t, "link", "set", "lo", "up")
	runNATRecovery(t, natRecoveryCase{pause: 50 * time.Millisecond, afterRekey: true})
}

func runNATRecovery(t *testing.T, scenario natRecoveryCase) {
	t.Helper()
	f, err := testnet.New([32]byte{79}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	laptop, home := f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[0].Identity.Ref()
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &laptop}, Destination: roster.Selector{Kind: "node", Node: &home},
		Rights: roster.Rights{UDP: []roster.Interval{{recoveryAppPort, recoveryAppPort}}}}}
	listen := netip.AddrPortFrom(netip.IPv4Unspecified(), recoveryWirePort)
	f.Source.Nodes[0].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP, Listen: listen, Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:10000")}}}
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP, Listen: listen}}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIState(t, buildTam(t), f, raw)
	router := startHost(t, t.TempDir(), 3)
	configureRecoveryNAT(t, router, hosts)
	var frames <-chan recoveryLinkFrame
	if scenario.initDelay != 0 || scenario.afterRekey {
		frames = watchRecoveryLink(t, router, scenario.afterRekey)
	}
	for i, h := range hosts {
		h.start(t, i+1)
	}
	for _, h := range hosts {
		waitStatus(t, h, func(s *ctl.Status) bool { return recoveryReady(s, 1) })
	}
	addr, err := f.Service.Address(1, false, false)
	if err != nil {
		t.Fatal(err)
	}
	samples := startRecoveryTraffic(t, hosts, netip.AddrPortFrom(addr, recoveryAppPort))
	warm := waitRecoveryTraffic(t, samples, time.Now(), time.Now().Add(5*time.Second))
	rttMedian, rttMax := recoveryBaselineRTT(t, samples, warm[1].at.Add(time.Second))
	if rttMedian > 100*time.Millisecond {
		t.Fatalf("steady mesh RTT median %s exceeds the 100 ms test budget", rttMedian)
	}
	mapping := hostOutput(t, router, "conntrack", "-L", "-f", "ipv4", "-p", "udp", "--sport", strconv.Itoa(recoveryWirePort), "--dport", strconv.Itoa(recoveryWirePort))
	for _, field := range []string{"src=198.51.100.2", "dst=192.0.2.1", "dst=192.0.2.2", "dport=40000"} {
		if !strings.Contains(mapping, field) {
			t.Fatalf("missing NAT tuple field %s: %s", field, mapping)
		}
	}

	if scenario.afterRekey {
		watch, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(watch)
		for _, h := range hosts {
			if _, err := unix.InotifyAddWatch(watch, filepath.Join(h.dir, "state"),
				unix.IN_MODIFY|unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO); err != nil {
				t.Fatal(err)
			}
		}
		steady := time.Now()
		current := waitRecoveryFrame(t, frames, time.Now().Add(3*time.Second), func(frame recoveryLinkFrame) bool {
			return frame.kind == wire.KindData && frame.at.After(steady)
		})
		attempt := waitRecoveryFrame(t, frames, current.at.Add(155*time.Second), func(frame recoveryLinkFrame) bool {
			return frame.kind == wire.KindInit && frame.at.After(current.at)
		})
		next := waitRecoveryFrame(t, frames, current.at.Add(155*time.Second), func(frame recoveryLinkFrame) bool {
			return frame.kind == wire.KindData && frame.receiver != current.receiver && frame.at.After(attempt.at)
		})
		elapsed := next.at.Sub(current.at)
		if elapsed < 110*time.Second {
			t.Fatalf("link changed before the planned rekey window: %s", elapsed)
		}
		waitRecoveryTraffic(t, samples, next.at.Add(2*recoveryInterval), next.at.Add(2*time.Second))
		var changes [4096]byte
		if n, err := unix.Read(watch, changes[:]); !errors.Is(err, unix.EAGAIN) {
			t.Fatalf("expected no state file changes during rekey: inotify read %d bytes, %v", n, err)
		}
		t.Logf("rekey_observed_us=%d state_file_changes=0", elapsed.Microseconds())
	}
	victim := hosts[scenario.restart]
	killed := time.Now()
	killDaemon(t, victim)
	var initAt time.Time
	if scenario.initDelay != 0 {
		initAt = waitRecoveryFrame(t, frames, killed.Add(4*time.Second), func(frame recoveryLinkFrame) bool {
			return frame.kind == wire.KindInit && frame.at.After(killed)
		}).at
		time.Sleep(time.Until(initAt.Add(scenario.initDelay)))
	} else {
		time.Sleep(time.Until(killed.Add(scenario.pause)))
	}
	started := time.Now()
	victim.start(t, scenario.restart+1)
	before, ready := observeRecoveryReady(t, victim, started)
	if ready.Sub(killed) > 25*time.Second {
		t.Fatalf("daemon ready after %s, want at most 25 s", ready.Sub(killed))
	}
	if !initAt.IsZero() {
		// The first INIT was observed just after send; allow for capture and polling.
		boundary := initAt.Add(10 * time.Second)
		if (scenario.timeoutSide < 0 && !ready.Before(boundary)) || (scenario.timeoutSide > 0 && before.Before(boundary)) {
			t.Fatalf("readiness bracket [%s, %s] missed intended side of first INIT timeout", before.Sub(boundary), ready.Sub(boundary))
		}
	}
	resumed := waitRecoveryTraffic(t, samples, started, before.Add(recoveryLimit))
	forward, returning := max(0, resumed[0].at.Sub(before)), max(0, resumed[1].at.Sub(before))
	var initToReady time.Duration
	if !initAt.IsZero() {
		initToReady = ready.Sub(initAt)
	}
	t.Logf("restart_node=%d baseline_rtt_median_us=%d baseline_rtt_max_us=%d killed_to_ready_us=%d ready_window_us=%d init_to_ready_us=%d first_request_upper_us=%d first_reply_upper_us=%d",
		scenario.restart+1, rttMedian.Microseconds(), rttMax.Microseconds(), ready.Sub(killed).Microseconds(), ready.Sub(before).Microseconds(), initToReady.Microseconds(), forward.Microseconds(), returning.Microseconds())
}

func configureRecoveryNAT(t *testing.T, router *testHost, hosts [2]*cliHost) {
	t.Helper()
	for i, link := range []struct{ edge, gateway, network string }{
		{"ext0", "public0", "192.0.2"},
		{"ext1", "private0", "198.51.100"},
	} {
		h := hosts[i].testHost
		runIP(t, "link", "add", link.edge, "type", "veth", "peer", "name", link.gateway)
		runIP(t, "link", "set", link.edge, "netns", strconv.Itoa(h.command.Process.Pid))
		runIP(t, "link", "set", link.gateway, "netns", strconv.Itoa(router.command.Process.Pid))
		endpoint, gateway := fmt.Sprintf("%s.%d", link.network, i+1), fmt.Sprintf("%s.%d", link.network, 2-i)
		inHost(t, h, "ip", "link", "set", "lo", "up")
		inHost(t, h, "ip", "addr", "add", endpoint+"/24", "dev", link.edge)
		inHost(t, h, "ip", "link", "set", link.edge, "up")
		inHost(t, router, "ip", "addr", "add", gateway+"/24", "dev", link.gateway)
		inHost(t, router, "ip", "link", "set", link.gateway, "up")
		inHost(t, h, "ip", "route", "add", "default", "via", gateway)
		inHost(t, router, "tc", "qdisc", "add", "dev", link.gateway, "root", "netem", "delay", "40ms")
	}
	if strings.TrimSpace(hostOutput(t, router, "sysctl", "-n", "net.ipv4.ip_forward")) != "1" {
		inHost(t, router, "sysctl", "-w", "net.ipv4.ip_forward=1")
	}
	cmd := exec.Command("nsenter", "-t", strconv.Itoa(router.command.Process.Pid), "-n", "nft", "-f", "-")
	// Even with a live mapping, only the private side can initiate a link.
	var initKind [4]byte
	binary.LittleEndian.PutUint32(initKind[:], uint32(wire.KindInit))
	cmd.Stdin = strings.NewReader(fmt.Sprintf(`table ip recovery_nat {
		chain forward {
			type filter hook forward priority filter; policy drop;
			iifname "public0" oifname "private0" udp sport 10000 @th,64,32 0x%x drop
			ct state established,related accept
			iifname "private0" oifname "public0" ip daddr 192.0.2.1 udp dport 10000 accept
		}
		chain postrouting {
			type nat hook postrouting priority srcnat; policy accept;
			oifname "public0" ip saddr 198.51.100.2 udp dport 10000 snat to 192.0.2.2:40000
		}
	}`, initKind))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install NAT: %v %s", err, out)
	}
}

// Keep each polling timestamp on the test process's monotonic clock. The last
// unready request bounds readiness from below, so the reported delay is conservative.
func observeRecoveryReady(t *testing.T, h *cliHost, lower time.Time) (before, ready time.Time) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		started := time.Now()
		probe, done := context.WithTimeout(ctx, 100*time.Millisecond)
		r, err := ctl.Call(probe, h.socket, ctl.Request{Op: ctl.StatusOp}, nil)
		done()
		if err == nil && r.Status != nil {
			if recoveryReady(r.Status, 2) {
				return lower, time.Now()
			}
			lower = started
		} else if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
			lower = started
		}
		time.Sleep(5 * time.Millisecond)
	}
	log, _ := os.ReadFile(h.log.Name())
	t.Fatalf("restarted daemon did not become ready: %s", log)
	return time.Time{}, time.Time{}
}

func recoveryReady(s *ctl.Status, epoch uint64) bool {
	return s.State == "ready" && s.DataReady && s.BootEpoch == epoch && s.Accepted.Version == 1 && !s.PolicyPending
}

type recoveryPacket struct {
	sent time.Time
	at   time.Time
	rtt  time.Duration
	side int // 0 is the home server receiving DATA; 1 is the laptop receiving the reply.
}

func startRecoveryTraffic(t *testing.T, hosts [2]*cliHost, address netip.AddrPort) <-chan recoveryPacket {
	t.Helper()
	server := recoverySocket(t, hosts[0].testHost, address)
	client := recoverySocket(t, hosts[1].testHost, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	ctx, cancel := context.WithCancel(t.Context())
	packets := make(chan recoveryPacket, 4096)
	origin := time.Now()
	var workers sync.WaitGroup
	record := func(event recoveryPacket) {
		select {
		case packets <- event:
		case <-ctx.Done():
		}
	}
	for i, socket := range []*net.UDPConn{server, client} {
		workers.Go(func() {
			var data [36]byte // 64-byte inner IPv4 packet.
			for {
				n, source, err := socket.ReadFromUDPAddrPort(data[:])
				if err != nil {
					return
				}
				if n != len(data) || i == 1 && source != address {
					continue
				}
				at := time.Now()
				sent := origin.Add(time.Duration(binary.LittleEndian.Uint64(data[:8])))
				record(recoveryPacket{sent: sent, at: at, rtt: at.Sub(sent), side: i})
				if i == 0 {
					_, _ = socket.WriteToUDPAddrPort(data[:], source)
				}
			}
		})
	}
	workers.Go(func() {
		ticker := time.NewTicker(recoveryInterval)
		defer ticker.Stop()
		var data [36]byte
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				binary.LittleEndian.PutUint64(data[:8], uint64(time.Since(origin)))
				_, _ = client.WriteToUDPAddrPort(data[:], address) // Routing can disappear while either daemon is stopped.
			}
		}
	})
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		_ = server.Close()
		workers.Wait()
	})
	return packets
}

func recoverySocket(t *testing.T, h *testHost, address netip.AddrPort) *net.UDPConn {
	t.Helper()
	var socket *net.UDPConn
	inHostNamespace(t, h, func() error {
		var err error
		socket, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(address))
		return err
	})
	t.Cleanup(func() { _ = socket.Close() })
	return socket
}

func waitRecoveryTraffic(t *testing.T, packets <-chan recoveryPacket, earliest, deadline time.Time) [2]recoveryPacket {
	t.Helper()
	var first [2]recoveryPacket
	timer := time.NewTimer(max(0, time.Until(deadline)))
	defer timer.Stop()
	for first[0].at.IsZero() || first[1].at.IsZero() {
		select {
		case p := <-packets:
			if !p.sent.Before(earliest) && !p.at.After(deadline) && first[p.side].at.IsZero() {
				first[p.side] = p
			}
		case <-timer.C:
			t.Fatalf("DATA missed the deadline: first request=%t, first reply=%t", !first[0].at.IsZero(), !first[1].at.IsZero())
		}
	}
	return first
}

// Sample after the initial Noise exchanges. App RTT also includes scheduling
// on the test host, so use a median to check the path and report the maximum.
func recoveryBaselineRTT(t *testing.T, packets <-chan recoveryPacket, earliest time.Time) (median, largest time.Duration) {
	t.Helper()
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	var rtt [5]time.Duration
	for i := 0; i < len(rtt); {
		select {
		case p := <-packets:
			if p.side == 1 && !p.sent.Before(earliest) {
				rtt[i] = p.rtt
				i++
			}
		case <-timer.C:
			t.Fatal("missing steady UDP replies before restart")
		}
	}
	slices.Sort(rtt[:])
	return rtt[len(rtt)/2], rtt[len(rtt)-1]
}

func inHostNamespace(t *testing.T, h *testHost, fn func() error) {
	t.Helper()
	runtime.LockOSThread()
	original, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	defer original.Close()
	defer func() {
		if err := netns.Set(original); err != nil {
			t.Fatal("restore network namespace", err)
		}
		runtime.UnlockOSThread()
	}()
	target, err := netns.GetFromPid(h.command.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	if err := netns.Set(target); err != nil {
		t.Fatal(err)
	}
	if err := fn(); err != nil {
		t.Fatal(err)
	}
}

type recoveryLinkFrame struct {
	at       time.Time
	kind     wire.Kind
	receiver uint32
}

// Observe the laptop's handshake attempts and, for the rekey case, which
// generation it is sending on. The trace carries only Link header fields.
func watchRecoveryLink(t *testing.T, router *testHost, includeData bool) <-chan recoveryLinkFrame {
	t.Helper()
	var capture *os.File
	inHostNamespace(t, router, func() error {
		iface, err := net.InterfaceByName("private0")
		if err != nil {
			return err
		}
		var proto [2]byte
		binary.BigEndian.PutUint16(proto[:], unix.ETH_P_IP)
		protocol := binary.NativeEndian.Uint16(proto[:])
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protocol))
		if err != nil {
			return err
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: protocol, Ifindex: iface.Index}); err != nil {
			_ = unix.Close(fd)
			return err
		}
		capture = os.NewFile(uintptr(fd), "NAT packet capture")
		return nil
	})
	frames := make(chan recoveryLinkFrame, 256)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(frames)
		var data [1600]byte
		for {
			n, err := capture.Read(data[:])
			if err != nil {
				return
			}
			size := int(data[0]&15) * 4
			if n < size+8 || size < 20 || data[9] != unix.IPPROTO_UDP || [4]byte(data[16:20]) != [4]byte{192, 0, 2, 1} || binary.BigEndian.Uint16(data[size+2:]) != recoveryWirePort {
				continue
			}
			m, err := wire.DecodeLink(data[size+8 : n])
			if err == nil && (m.Kind == wire.KindInit || includeData && m.Kind == wire.KindData) {
				select {
				case frames <- recoveryLinkFrame{at: time.Now(), kind: m.Kind, receiver: m.ReceiverIndex}:
				default:
				}
			}
		}
	}()
	t.Cleanup(func() { _ = capture.Close(); <-done })
	return frames
}

func waitRecoveryFrame(t *testing.T, frames <-chan recoveryLinkFrame, deadline time.Time, want func(recoveryLinkFrame) bool) recoveryLinkFrame {
	t.Helper()
	timer := time.NewTimer(max(0, time.Until(deadline)))
	defer timer.Stop()
	for {
		select {
		case frame, ok := <-frames:
			if !ok {
				t.Fatal("packet capture stopped before the expected frame")
			}
			if !frame.at.After(deadline) && want(frame) {
				return frame
			}
		case <-timer.C:
			t.Fatal("laptop did not send the expected link frame")
		}
	}
}
