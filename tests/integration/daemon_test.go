//go:build linux && integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tam/internal/daemon"
	"tam/internal/keys"
	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/storage"
	"tam/internal/testnet"
)

const exchangeTimeout = 500 * time.Millisecond

type hostCommand struct {
	Operation, Address, Network string
	Proxy, User                 string
	TimeoutMS                   int64 `json:"timeout_ms,omitempty"`
}
type hostReply struct {
	Ready        bool
	Error        string
	DataReady    bool
	PolicyError  string
	NetworkError string
	Steps        uint64
	Echo         bool
	Connected    bool
	ProxyCode    uint8           `json:",omitempty"`
	HTTPStatus   int             `json:",omitempty"`
	LocalAddress string          `json:",omitempty"`
	Diagnostic   *hostDiagnostic `json:",omitempty"`
}

type hostDiagnostic struct {
	Daemon         daemon.Stats
	Counters       node.Counters
	UsableLinks    int
	E2ESessions    int
	QueuedPackets  int
	DataReady      bool
	PolicyPending  bool
	PolicyError    string
	TransportError string
}

type testHost struct {
	command *exec.Cmd
	input   io.WriteCloser
	output  *bufio.Scanner
	stderr  bytes.Buffer
}

func (h *testHost) read(t *testing.T) hostReply {
	t.Helper()
	for h.output.Scan() {
		line := h.output.Text()
		if !strings.HasPrefix(line, "@tam ") {
			continue
		}
		var r hostReply
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "@tam ")), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Fatal("daemon helper stopped before replying")
	return hostReply{}
}
func (h *testHost) request(t *testing.T, c hostCommand) hostReply {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fmt.Fprintln(h.input, string(raw)); err != nil {
		t.Fatal(err)
	}
	return h.read(t)
}

func startHost(t *testing.T, directory string, id int) *testHost {
	t.Helper()
	h := &testHost{}
	h.command = exec.Command("unshare", "--net", os.Args[0], "-test.run", "^TestDaemonProcess$", "-test.v")
	h.command.Env = append(os.Environ(), "TAM_HOST_ID="+strconv.Itoa(id), "TAM_HOST_DIR="+directory)
	var err error
	h.input, err = h.command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := h.command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	h.output = bufio.NewScanner(out)
	h.command.Stderr = &h.stderr
	if err = h.command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.input.Close(); _ = h.command.Process.Kill(); _ = h.command.Wait() })
	if r := h.read(t); !r.Ready {
		t.Fatal("namespace helper failed", r)
	}
	return h
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v %s", args, err, out)
	}
}
func inHost(t *testing.T, h *testHost, args ...string) {
	t.Helper()
	hostOutput(t, h, args...)
}

func hostOutput(t *testing.T, h *testHost, args ...string) string {
	t.Helper()
	command := append([]string{"-t", strconv.Itoa(h.command.Process.Pid), "-n"}, args...)
	out, err := exec.Command("nsenter", command...).CombinedOutput()
	if err != nil {
		t.Fatalf("namespace command: %v %s", err, out)
	}
	return string(out)
}

func TestTwoDaemons(t *testing.T) {
	for _, tc := range []struct{ ipv6Transport, allowEcho bool }{{false, false}, {true, true}} {
		t.Run(fmt.Sprintf("ipv6_transport=%t/allow_echo=%t", tc.ipv6Transport, tc.allowEcho), func(t *testing.T) {
			if isolated(t) {
				runTwoDaemons(t, tc.ipv6Transport, tc.allowEcho)
			}
		})
	}
}

func runTwoDaemons(t *testing.T, ipv6Transport, allowEcho bool) {
	f, err := testnet.New([32]byte{91}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &from}, Destination: roster.Selector{Kind: "node", Node: &to}, Rights: roster.Rights{TCP: []roster.Interval{{4242, 4242}}, UDP: []roster.Interval{{4242, 4242}}, Echo: allowEcho}}}
	for i := range 2 {
		endpoint := netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))
		listen := netip.AddrPortFrom(netip.IPv4Unspecified(), 10000)
		if ipv6Transport {
			endpoint = netip.MustParseAddrPort(fmt.Sprintf("[2001:db8::%d]:10000", i+1))
			listen = netip.AddrPortFrom(netip.IPv6Unspecified(), 10000)
		}
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP, Listen: listen, Addresses: []netip.AddrPort{endpoint}}}
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var hosts [2]*testHost
	for i := range hosts {
		dir := t.TempDir()
		metadata, err := json.Marshal(f.Service)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "pins"), metadata, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "roster"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "key"), f.NodeSecrets[i][:], 0600); err != nil {
			t.Fatal(err)
		}
		hosts[i] = startHost(t, dir, i+1)
	}
	runIP(t, "link", "add", "veth1", "type", "veth", "peer", "name", "veth2")
	for i, h := range hosts {
		name := fmt.Sprintf("veth%d", i+1)
		runIP(t, "link", "set", name, "netns", strconv.Itoa(h.command.Process.Pid))
		inHost(t, h, "ip", "link", "set", "lo", "up")
		if ipv6Transport {
			inHost(t, h, "ip", "-6", "addr", "add", fmt.Sprintf("2001:db8::%d/64", i+1), "dev", name, "nodad")
		} else {
			inHost(t, h, "ip", "addr", "add", fmt.Sprintf("192.0.2.%d/24", i+1), "dev", name)
		}
		inHost(t, h, "ip", "link", "set", name, "up")
	}
	blockNetwork, blockAddress := "udp4", "0.0.0.0:10000"
	if ipv6Transport {
		blockNetwork, blockAddress = "udp6", "[::]:10000"
	}
	if r := hosts[1].request(t, hostCommand{Operation: "block-listener", Network: blockNetwork, Address: blockAddress}); r.Error != "" {
		t.Fatal(r)
	}
	for _, h := range hosts {
		if r := h.request(t, hostCommand{Operation: "start"}); r.Error != "" {
			t.Fatal(r)
		}
	}
	if r := hosts[1].request(t, hostCommand{Operation: "status"}); r.NetworkError == "" {
		t.Fatal("UDP bind failure was not reported", r)
	}
	if r := hosts[1].request(t, hostCommand{Operation: "release-listener"}); r.Error != "" {
		t.Fatal(r)
	}
	for _, h := range hosts {
		deadline := time.Now().Add(5 * time.Second)
		for {
			r := h.request(t, hostCommand{Operation: "status"})
			if r.DataReady && r.NetworkError == "" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("policy did not become ready", r)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	if r := hosts[0].request(t, hostCommand{Operation: "ping"}); r.Error != "" || !r.Echo {
		t.Fatal("diagnostic echo failed", r)
	}
	if allowEcho {
		t.Run("iperf3", func(t *testing.T) {
			address, _ := f.Service.Address(2, false, false)
			checkIperf3(t, hosts, address)
		})
	}
	for _, ipv6 := range []bool{false, true} {
		address, _ := f.Service.Address(2, ipv6, false)
		endpoint := netip.AddrPortFrom(address, 4242)
		for _, network := range []string{"tcp", "udp"} {
			if r := hosts[1].request(t, hostCommand{Operation: "listen", Network: network, Address: endpoint.String()}); r.Error != "" {
				t.Fatal(r)
			}
			if r := hosts[0].request(t, hostCommand{Operation: "exchange", Network: network, Address: endpoint.String()}); r.Error != "" {
				if network == "udp" {
					logUDPFailure(t, hosts, r.LocalAddress, endpoint)
				}
				t.Fatal("permitted flow failed", ipv6, network, r)
			}
			// Same open service at a neighboring port remains unreachable.
			if r := hosts[1].request(t, hostCommand{Operation: "listen", Network: network, Address: netip.AddrPortFrom(address, 4243).String()}); r.Error != "" {
				t.Fatal(r)
			}
			if r := hosts[0].request(t, hostCommand{Operation: "exchange", Network: network, Address: netip.AddrPortFrom(address, 4243).String()}); r.Error == "" {
				t.Fatal("ungranted port was reachable", ipv6, network)
			}
			own, _ := f.Service.Address(1, ipv6, false)
			if r := hosts[0].request(t, hostCommand{Operation: "listen", Network: network, Address: netip.AddrPortFrom(own, 4242).String()}); r.Error != "" {
				t.Fatal(r)
			}
			if r := hosts[1].request(t, hostCommand{Operation: "exchange", Network: network, Address: netip.AddrPortFrom(own, 4242).String()}); r.Error == "" {
				t.Fatal("an unsolicited reverse flow was reachable", ipv6, network)
			}
		}
		if r := hosts[0].request(t, hostCommand{Operation: "ip-ping", Address: address.String()}); (r.Error == "") != allowEcho {
			t.Fatalf("IP Echo with IPv6=%t, grant=%t: %q", ipv6, allowEcho, r.Error)
		}
	}
	for _, h := range hosts {
		before := h.request(t, hostCommand{Operation: "steps"}).Steps
		time.Sleep(100 * time.Millisecond)
		after := h.request(t, hostCommand{Operation: "steps"}).Steps
		if after-before > 32 {
			t.Fatal("idle daemon is polling", after-before)
		}
	}
	// The subscription predates startup. Losing the table must trigger a
	// durable policy recovery rather than leave an apparently ready daemon.
	inHost(t, hosts[1], "nft", "delete", "table", "inet", netpolicy.Table)
	deadline := time.Now().Add(5 * time.Second)
	for {
		query := exec.Command("nsenter", "-t", strconv.Itoa(hosts[1].command.Process.Pid), "-n", "nft", "list", "table", "inet", netpolicy.Table)
		if err := query.Run(); err == nil && hosts[1].request(t, hostCommand{Operation: "status"}).DataReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lost filter was not restored")
		}
		time.Sleep(10 * time.Millisecond)
	}
	table := strconv.Itoa(netpolicy.RouteTable)
	for _, ipv6 := range []bool{false, true} {
		family, prefix := "-4", f.Service.IPv4
		if ipv6 {
			family, prefix = "-6", f.Service.IPv6
		}
		inHost(t, hosts[1], "ip", family, "route", "del", prefix.String(), "dev", "tam0", "table", table)
		deadline := time.Now().Add(5 * time.Second)
		for {
			query := exec.Command("nsenter", "-t", strconv.Itoa(hosts[1].command.Process.Pid), "-n", "ip", family, "route", "show", "table", table, "exact", prefix.String())
			out, err := query.Output()
			if err == nil && len(out) != 0 && hosts[1].request(t, hostCommand{Operation: "status"}).DataReady {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("lost mesh route was not restored", family)
			}
			time.Sleep(10 * time.Millisecond)
		}
		inHost(t, hosts[1], "ip", family, "rule", "del", "table", table)
		deadline = time.Now().Add(5 * time.Second)
		for {
			out := hostOutput(t, hosts[1], "ip", family, "rule", "show", "table", table)
			if out != "" && hosts[1].request(t, hostCommand{Operation: "status"}).DataReady {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("lost routing rule was not restored", family)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	markRule := []string{"pref", "200", "fwmark", "0x746160/0xfffff0", "lookup", "main"}
	inHost(t, hosts[1], append([]string{"ip", "-4", "rule", "add"}, markRule...)...)
	deadline = time.Now().Add(5 * time.Second)
	for {
		r := hosts[1].request(t, hostCommand{Operation: "status"})
		if !r.DataReady && strings.Contains(r.PolicyError, "transport mark") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("routing mark conflict was not reported", r)
		}
		time.Sleep(10 * time.Millisecond)
	}
	inHost(t, hosts[1], append([]string{"ip", "-4", "rule", "del"}, markRule...)...)
	deadline = time.Now().Add(5 * time.Second)
	for {
		r := hosts[1].request(t, hostCommand{Operation: "status"})
		if r.DataReady && r.PolicyError == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("policy did not recover after the routing conflict was removed", r)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, h := range hosts {
		if r := h.request(t, hostCommand{Operation: "stop"}); r.Error != "" {
			t.Fatal("daemon shutdown", r)
		}
	}
}

// TestDaemonProcess is the subprocess entry point, not a second daemon
// implementation. Test-only stdin commands exercise the real runtime and host
// applications; the production local control protocol is implemented separately.
func TestDaemonProcess(t *testing.T) {
	id, err := strconv.Atoi(os.Getenv("TAM_HOST_ID"))
	if err != nil {
		return
	}
	reply := func(r hostReply) {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("@tam " + string(raw))
	}
	reply(hostReply{Ready: true})
	commands := bufio.NewScanner(os.Stdin)
	var d *daemon.Daemon
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan error, 1)
	var listeners []io.Closer
	flows := make(map[string]net.Conn)
	var exchanges int
	var blockedListener net.PacketConn
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
		for _, connection := range flows {
			connection.Close()
		}
	}()
	for commands.Scan() {
		var c hostCommand
		if err := json.Unmarshal(commands.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		r := hostReply{}
		var err error
		switch c.Operation {
		case "block-listener":
			blockedListener, err = net.ListenPacket(c.Network, c.Address)
		case "release-listener":
			err = blockedListener.Close()
		case "prepare", "start":
			stateDir, pins, secret := prepareHostState(t, os.Getenv("TAM_HOST_DIR"))
			if c.Operation == "start" {
				key := keys.DeriveNode(secret)
				defer key.Close()
				d, err = daemon.Open(daemon.Config{Directory: stateDir, Keys: key, Network: netpolicy.Config{Service: pins, SelfID: uint8(id), Interface: "tam0"}, Limits: roster.DefaultLimits()})
				if err == nil {
					go func() { finished <- d.Run(ctx) }()
				}
			}
			clear(secret[:])
		case "start-join":
			stateDir := filepath.Join(os.Getenv("TAM_HOST_DIR"), "state")
			d, err = daemon.Open(daemon.Config{Directory: stateDir, Join: true,
				Network: netpolicy.Config{Interface: "tam0"}, Limits: roster.DefaultLimits()})
			if err == nil {
				go func() { finished <- d.Run(ctx) }()
			}
		case "connect":
			_, err = d.Control(ctx, node.Control{Kind: node.ControlConnect, Peer: uint8(3 - id)})
		case "status":
			var a node.Action
			a, err = d.Control(ctx, node.Control{Kind: node.ControlStatus})
			r.DataReady = a.Status.DataReady
			r.Steps = d.Stats().Steps
			if a.Status.PolicyErr != nil {
				r.PolicyError = a.Status.PolicyErr.Error()
			}
			if a.Status.NetworkErr != nil {
				r.NetworkError = a.Status.NetworkErr.Error()
			}
		case "steps":
			r.Steps = d.Stats().Steps
		case "diagnostic":
			query, done := context.WithTimeout(ctx, time.Second)
			a, queryErr := d.Control(query, node.Control{Kind: node.ControlStatus})
			done()
			err = queryErr
			s := a.Status
			r.Diagnostic = &hostDiagnostic{Daemon: d.Stats(), Counters: s.Counters, UsableLinks: s.UsableLinks, E2ESessions: s.E2ESessions,
				QueuedPackets: s.QueuedPackets, DataReady: s.DataReady, PolicyPending: s.PolicyPending}
			if s.PolicyErr != nil {
				r.Diagnostic.PolicyError = s.PolicyErr.Error()
			}
			if s.NetworkErr != nil {
				r.Diagnostic.TransportError = s.NetworkErr.Error()
			}
		case "ping":
			query, done := context.WithTimeout(ctx, 4*time.Second)
			var a node.Action
			a, err = d.Control(query, node.Control{Kind: node.ControlPing, Peer: uint8(3 - id)})
			done()
			r.Echo = err == nil && a.Echo.Size == 64
		case "ip-ping":
			err = exec.Command("ping", "-n", "-c", "1", "-W", "1", c.Address).Run()
		case "listen":
			if c.Network == "tcp" {
				var l net.Listener
				l, err = net.Listen("tcp", c.Address)
				if err == nil {
					listeners = append(listeners, l)
					go func() {
						for {
							connection, e := l.Accept()
							if e != nil {
								return
							}
							go func() { defer connection.Close(); _, _ = io.Copy(connection, connection) }()
						}
					}()
				}
			} else {
				var l net.PacketConn
				l, err = net.ListenPacket("udp", c.Address)
				if err == nil {
					listeners = append(listeners, l)
					go func() {
						var data [1280]byte
						for {
							n, from, e := l.ReadFrom(data[:])
							if e != nil {
								return
							}
							_, _ = l.WriteTo(data[:n], from)
						}
					}()
				}
			}
		case "proxy-dns":
			var socket net.PacketConn
			socket, err = net.ListenPacket("udp4", c.Address)
			if err == nil {
				listeners = append(listeners, socket)
				go runTestProxyDNS(socket)
			}
		case "dial-socks":
			var connection net.Conn
			connection, r.ProxyCode, err = dialTestSOCKS(c.Proxy, c.User, c.Address)
			if connection != nil {
				r.Connected = true
				if old := flows[c.Address]; old != nil {
					_ = old.Close()
				}
				flows[c.Address] = connection
			}
		case "probe-http-connect":
			r.HTTPStatus, err = probeHTTPConnect(c.Proxy, c.User, c.Address)
		case "exchange":
			var connection net.Conn
			connection, err = net.DialTimeout(c.Network, c.Address, exchangeTimeout)
			if err == nil {
				err = echoPayload(connection, "mesh exchange", exchangeTimeout)
				if err != nil {
					r.LocalAddress = connection.LocalAddr().String()
				}
				connection.Close()
			}
		case "dial-tcp":
			if flows[c.Address] != nil {
				err = fmt.Errorf("TCP connection already open")
				break
			}
			var connection net.Conn
			connection, err = net.DialTimeout("tcp", c.Address, exchangeTimeout)
			if err == nil {
				flows[c.Address] = connection
			}
		case "echo-tcp":
			connection := flows[c.Address]
			if connection == nil {
				err = fmt.Errorf("TCP connection is missing")
				break
			}
			r.Connected = true
			exchanges++
			err = echoPayload(connection, fmt.Sprintf("mesh exchange %d", exchanges), time.Duration(c.TimeoutMS)*time.Millisecond)
		case "half-close":
			connection, ok := flows[c.Address].(*net.TCPConn)
			if !ok {
				err = fmt.Errorf("TCP connection is missing")
				break
			}
			err = testProxyHalfClose(connection)
		case "stop":
			err = d.Close()
			if runErr := <-finished; err == nil {
				err = runErr
			}
		default:
			err = fmt.Errorf("unknown helper command")
		}
		if err != nil {
			r.Error = err.Error()
		}
		reply(r)
		if c.Operation == "stop" {
			return
		}
	}
}

func echoPayload(connection net.Conn, payload string, timeout time.Duration) error {
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(connection, payload); err != nil {
		return err
	}
	data := make([]byte, len(payload))
	if _, err := io.ReadFull(connection, data); err != nil {
		return err
	}
	if string(data) != payload {
		return fmt.Errorf("application payload changed")
	}
	return nil
}

func prepareHostState(t *testing.T, dir string) (string, roster.Service, [32]byte) {
	t.Helper()
	mustRead := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	raw, secret, metadata := mustRead("roster"), mustRead("key"), mustRead("pins")
	if len(secret) != 32 {
		t.Fatal("invalid fixture identity")
	}
	defer clear(secret)
	var pins roster.Service
	if err := json.Unmarshal(metadata, &pins); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"pins.json": metadata, "node.secret": secret} {
		if err := os.WriteFile(filepath.Join(stateDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := storage.OpenOS(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	store, err := storage.Create(files, pins.NetPublic, roster.DefaultLimits(), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a, err := store.BeginDocument(int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.WriteAt(raw, 0); err != nil {
		t.Fatal(err)
	}
	snapshot, err := a.Commit()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err := store.Save(storage.State{Target: snapshot.Document().Revision()}); err != nil {
		t.Fatal(err)
	}
	return stateDir, pins, [32]byte(secret)
}
