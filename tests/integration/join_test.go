//go:build linux && integration

package integration

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/storage"
	"tam/internal/testnet"
)

func TestLinuxJoin(t *testing.T) {
	for _, direction := range []join.Direction{join.Dial, join.Listen} {
		for _, protected := range []bool{false, true} {
			name := fmt.Sprint(direction)
			if protected {
				name += "-envelope"
			}
			t.Run(name, func(t *testing.T) {
				if isolated(t) {
					runLinuxJoin(t, direction, protected, false)
				}
			})
		}
	}
	t.Run("both-families", func(t *testing.T) {
		if isolated(t) {
			runLinuxJoin(t, join.Both, true, true)
		}
	})
}

func runLinuxJoin(t *testing.T, direction join.Direction, protected, mixed bool) {
	f, err := testnet.New([32]byte{57}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Groups[1].Members = append(f.Source.Groups[1].Members, f.Source.Nodes[1].Identity.Ref())
	var addresses [2]netip.AddrPort
	var addresses6 [2]netip.AddrPort
	var credentials [2]envelope.Secret
	var credentials6 [2]envelope.Secret
	for idx := range addresses {
		if protected {
			credentials[idx] = envelope.Secret{byte(idx + 1)}
		}
		addresses[idx] = netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", idx+1))
		f.Source.Nodes[idx].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen: netip.MustParseAddrPort("0.0.0.0:10000"), Addresses: []netip.AddrPort{addresses[idx]},
			Envelope: envelope.KeySet{Current: credentials[idx]}}}
		if mixed {
			credentials6[idx] = envelope.Secret{byte(idx + 3)}
			addresses6[idx] = netip.MustParseAddrPort(fmt.Sprintf("[2001:db8::%d]:10001", idx+1))
			f.Source.Nodes[idx].Endpoints = append(f.Source.Nodes[idx].Endpoints, roster.Endpoint{Name: "udp6", Profile: roster.UDP,
				Listen: netip.MustParseAddrPort("[::]:10001"), Addresses: []netip.AddrPort{addresses6[idx]},
				Envelope: envelope.KeySet{Current: credentials6[idx]}})
		}
	}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	pins, err := json.Marshal(f.Service)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"pins": pins, "roster": raw, "key": f.NodeSecrets[0][:]} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	joinDir := t.TempDir()
	state := filepath.Join(joinDir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	files, err := storage.OpenOS(state)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := join.Prepare(files, bytes.NewReader(append(bytes.Clone(f.NodeSecrets[1][:]), make([]byte, 16)...)), nil)
	if err != nil {
		t.Fatal(err)
	}
	req, err := join.ParseRequest(pending.Request())
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := join.Bootstrap{PeerID: 1, PeerKey: roster.Key(f.Nodes[0].DHPublic()),
		Envelopes: [2]join.BootstrapEnvelope{{Local: credentials[1], Peer: credentials[0]}}}
	if direction&join.Dial != 0 {
		bootstrap.DialTo = addresses[0]
	}
	if direction&join.Listen != 0 {
		bootstrap.ListenAt = addresses[1]
	}
	if mixed {
		bootstrap.ListenAt = addresses6[1]
		bootstrap.Envelopes[1] = join.BootstrapEnvelope{Local: credentials6[1], Peer: credentials6[0]}
	}
	text, err := join.SignInvite(f.Keys, join.Invite{RequestHash: req.Hash(), NodeID: 2, Anchor: doc.Revision(), Bootstrap: bootstrap})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pending.Accept(text); err != nil {
		t.Fatal(err)
	}
	store, target, err := pending.OpenStore(limits)
	if err != nil {
		t.Fatal(err)
	}
	if target != nil {
		t.Fatal("new join unexpectedly has a target")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	pending.Close()
	if err := files.Close(); err != nil {
		t.Fatal(err)
	}
	hosts := [2]*testHost{startHost(t, dir, 1), startHost(t, joinDir, 2)}
	runIP(t, "link", "add", "veth1", "type", "veth", "peer", "name", "veth2")
	for idx, h := range hosts {
		name := fmt.Sprintf("veth%d", idx+1)
		runIP(t, "link", "set", name, "netns", strconv.Itoa(h.command.Process.Pid))
		inHost(t, h, "ip", "addr", "add", fmt.Sprintf("%s/24", addresses[idx].Addr()), "dev", name)
		if mixed {
			inHost(t, h, "ip", "-6", "addr", "add", fmt.Sprintf("%s/64", addresses6[idx].Addr()), "dev", name, "nodad")
		}
		inHost(t, h, "ip", "link", "set", name, "up")
	}
	if mixed {
		inHost(t, hosts[0], "nft", "add", "table", "ip", "block_bootstrap")
		inHost(t, hosts[0], "nft", "add", "chain", "ip", "block_bootstrap", "input", "{ type filter hook input priority 0; policy accept; }")
		inHost(t, hosts[0], "nft", "add", "rule", "ip", "block_bootstrap", "input", "udp", "dport", "10000", "drop")
	}
	binary := buildTam(t)
	if direction == join.Listen && protected {
		cmd := exec.CommandContext(t.Context(), "nsenter", "-t", strconv.Itoa(hosts[1].command.Process.Pid), "-n", binary,
			"join", "--state-dir", state, "--timeout", "250ms")
		out, err := cmd.CombinedOutput()
		output := strings.TrimSpace(string(out))
		diagnostic := output[strings.LastIndexByte(output, '\n')+1:]
		port := fmt.Sprintf("UDP port %d", bootstrap.ListenAt.Port())
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != ctl.ExitNetwork || !strings.Contains(diagnostic, port) {
			t.Fatalf("join without a reachable peer: %v\n%s", err, out)
		}
	}
	if r := hosts[1].request(t, hostCommand{Operation: "start-join"}); r.Error != "" {
		t.Fatal(r)
	}
	if r := hosts[1].request(t, hostCommand{Operation: "status"}); r.Error != "" || r.DataReady {
		t.Fatalf("ready before receiving a roster: %+v", r)
	}
	if r := hosts[0].request(t, hostCommand{Operation: "start"}); r.Error != "" {
		t.Fatal(r)
	}
	waitReady := func(h *testHost) {
		t.Helper()
		until := time.Now().Add(6 * time.Second)
		for {
			r := h.request(t, hostCommand{Operation: "status"})
			if r.Error != "" {
				t.Fatalf("daemon stopped during join: %+v", h.request(t, hostCommand{Operation: "stop"}))
			}
			if r.DataReady && r.Error == "" && r.NetworkError == "" {
				return
			}
			if time.Now().After(until) {
				t.Fatalf("policy did not become ready: %+v", r)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitReady(hosts[0])
	if direction&join.Listen != 0 {
		if r := hosts[0].request(t, hostCommand{Operation: "connect"}); r.Error != "" {
			t.Fatal(r)
		}
	}
	waitReady(hosts[1])
	if r := hosts[0].request(t, hostCommand{Operation: "ping"}); !r.Echo || r.Error != "" {
		t.Fatalf("ordinary ping after join: %+v", r)
	}
	joinedNS, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", hosts[1].command.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer joinedNS.Close()
	if r := hosts[1].request(t, hostCommand{Operation: "stop"}); r.Error != "" {
		t.Fatal(r)
	}
	runJoined := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("nsenter", append([]string{"--net=/proc/self/fd/3"}, args...)...)
		cmd.ExtraFiles = []*os.File{joinedNS}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("joined namespace command: %v %s", err, out)
		}
		return string(out)
	}
	runJoined("nft", "delete", "table", "inet", "tam_acl")
	if err := os.Rename(filepath.Join(state, "history"), filepath.Join(state, "history.bak")); err != nil {
		t.Fatal(err)
	}
	runJoined(binary, "boot-guard", "--state-dir", state)
	rules := runJoined("nft", "list", "table", "inet", "tam_acl")
	if !strings.Contains(rules, f.Service.IPv4.String()) || !strings.Contains(rules, f.Service.IPv6.String()) {
		t.Fatal("boot guard did not load the joined node's prefixes")
	}
}
