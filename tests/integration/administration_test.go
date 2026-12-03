//go:build linux && integration

package integration

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/linuxio"
	"tam/internal/netnstest"
	"tam/internal/wire"
)

func TestAdministrationCLI(t *testing.T) {
	if !isolated(t) {
		return
	}
	binary := buildTam(t)
	newHost := func(id int) *cliHost {
		dir := t.TempDir()
		h := &cliHost{testHost: startHost(t, dir, id), binary: binary, dir: dir, socket: filepath.Join(dir, "control.sock")}
		t.Cleanup(h.stop)
		return h
	}
	laptop, first, second := newHost(1), newHost(2), newHost(3)
	router := startHost(t, t.TempDir(), 4)
	configureRecoveryNAT(t, router, [2]*cliHost{first, laptop})
	connectSecondVPS(t, first, second)
	home := t.TempDir()

	run := func(h *cliHost, password bool, input []byte, want int, args ...string) []byte {
		t.Helper()
		return runCLIWithHome(t, h, home, password, true, input, want, args...)
	}
	wantText := func(want string, args ...string) {
		t.Helper()
		if got := runCLIWithHome(t, laptop, home, true, false, nil, 0, args...); string(got) != want+"\n" {
			t.Fatalf("tam %v: got %q, want %q", args, got, want)
		}
	}
	ready := func(h *cliHost, rev uint64) *ctl.Status {
		t.Helper()
		return waitStatus(t, h, func(status *ctl.Status) bool { return status.DataReady && status.Accepted.Version == rev })
	}
	state := func(h *cliHost) string { return filepath.Join(h.dir, "state") }
	run(laptop, true, nil, 0, "init", "--name", "laptop", "--state-dir", state(laptop))
	run(laptop, false, nil, ctl.ExitLocal, "init", "--name", "other", "--state-dir", state(laptop))

	request := func(h *cliHost) (join.Request, string) {
		t.Helper()
		raw := run(h, false, nil, 0, "join", "--prepare", "--state-dir", state(h))
		var reply struct {
			Text string `json:"request"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil || reply.Text == "" {
			t.Fatal("join --prepare did not return a request")
		}
		req, err := join.ParseRequest(reply.Text)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(h.dir, "public.request")
		if err := os.WriteFile(file, []byte(reply.Text+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		return req, file
	}
	invite := func(name, file string, args ...string) string {
		t.Helper()
		raw := run(laptop, true, nil, 0, append([]string{"invite", name, "--request-file", file}, args...)...)
		var reply struct {
			Text string `json:"invitation"`
		}
		if err := json.Unmarshal(raw, &reply); err != nil || reply.Text == "" {
			t.Fatal("invite did not return an invitation")
		}
		return reply.Text
	}
	req1, file1 := request(first)
	// A table left by another network prevents the first roster from applying.
	inHost(t, laptop.testHost, "nft", "add", "table", "inet", "tam_acl")
	laptop.start(t, 1)
	waitStatus(t, laptop, func(status *ctl.Status) bool {
		return status.State == "error" && status.Accepted.Version == 0 && status.Target.Version == 1
	})
	var failure ctl.Response
	rawFailure := run(laptop, true, nil, ctl.ExitLocal, "invite", "vps-one", "--request-file", file1, "--addr", "192.0.2.1:10000")
	if err := json.Unmarshal(rawFailure, &failure); err != nil || failure.Error == nil || failure.Error.Code != "kernel_conflict" ||
		!strings.Contains(failure.Error.Message, "nftables table inet tam_acl") {
		t.Fatalf("invite did not report the local filter conflict: %+v, %v", failure.Error, err)
	}
	inHost(t, laptop.testHost, "nft", "delete", "table", "inet", "tam_acl")
	ready(laptop, 1)

	if again, _ := request(first); again.Hash() != req1.Hash() {
		t.Fatal("preparing twice changed the request")
	}
	endpoint := req1.Addresses[0]
	if endpoint.Addr() != netip.MustParseAddr("192.0.2.1") || endpoint.Port() == 0 {
		t.Fatalf("request did not include the VPS address: %s", endpoint)
	}
	inHost(t, router, "nft", "insert", "rule", "ip", "recovery_nat", "forward", "iifname", "private0",
		"oifname", "public0", "ip", "daddr", "192.0.2.1", "udp", "dport", strconv.Itoa(int(endpoint.Port())), "accept")
	text := invite("vps-one", file1, "--relay")
	one, err := join.ParseInvite(text, req1)
	if err != nil || one.Bootstrap.Direction() != join.Listen || one.Bootstrap.ListenAt != endpoint || one.Anchor.Version != 2 {
		t.Fatalf("expected local listen bootstrap at %s: %v", endpoint, err)
	}
	joinInTerminal(t, first, state(first), ctl.ExitOK, func([]byte) string { return text })
	run(first, false, []byte(text+"\r\n"), 0, "join", "--state-dir", state(first), "--timeout", "10s")
	run(first, false, []byte(text), 0, "join", "--state-dir", state(first))
	run(first, false, nil, 0, "join", "--state-dir", state(first))
	first.start(t, 2)
	if status := ready(first, 2); status.BootEpoch != 2 {
		t.Fatalf("unexpected epoch after repeated join: %d", status.BootEpoch)
	}
	run(laptop, false, nil, 0, "ping", "vps-one", "--count", "1")
	var directory ctl.Response
	if err := json.Unmarshal(run(laptop, false, nil, 0, "node", "list"), &directory); err != nil {
		t.Fatal(err)
	}
	if len(directory.Nodes) != 2 || !directory.Nodes[0].Local || directory.Nodes[1].Name != "vps-one" ||
		!directory.Nodes[1].IPv4.Is4() || !directory.Nodes[1].IPv6.Is6() {
		t.Fatalf("unexpected node list: %+v", directory.Nodes)
	}

	wantText("Created group @servers.", "group", "create", "servers", "vps-one")
	run(laptop, true, nil, 0, "allow", "add", "@servers", "to", "laptop", "--tcp", "4400")
	addUDP := []string{"allow", "add", "vps-one", "to", "laptop", "--udp", "4300-4310"}
	wantText("Added permissions from vps-one to laptop (udp=4300-4310).", addUDP...)
	wantText("No changes.", addUDP...)
	// Removing a port from a direct rule alongside a port granted only via
	// @servers must report only the direct change and warn about tcp=4400 in both text and JSON.
	run(laptop, true, nil, 0, "allow", "add", "vps-one", "to", "laptop", "--tcp", "22")
	rmJSON := run(laptop, true, nil, 0, "allow", "rm", "vps-one", "to", "laptop", "--tcp", "22,4400")
	if !bytes.Contains(rmJSON, []byte(`"removed":{"tcp":[[22,22]]`)) || !bytes.Contains(rmJSON, []byte(`"remaining_access":`)) ||
		!bytes.Contains(rmJSON, []byte(`[[4400,4400]]`)) {
		t.Fatalf("allow rm --json did not separate direct removal from group-retained access: %s", rmJSON)
	}
	noopRM := runCLIWithHome(t, laptop, home, true, false, nil, 0, "allow", "rm", "vps-one", "to", "laptop", "--tcp", "4400")
	if !bytes.Contains(noopRM, []byte("No changes.\n")) || !bytes.Contains(noopRM, []byte("tcp=4400")) {
		t.Fatalf("no-op allow rm did not warn about group-retained access: %s", noopRM)
	}
	wantText("Removed permissions from vps-one to laptop (udp=4303-4308).", "allow", "rm", "vps-one", "to", "laptop", "--udp", "4303-4308")
	wantText("Updated settings for vps-one.", "node", "set", "vps-one", "--exit", "--no-relays", "--exit-max-mbps", "40")
	raw := run(laptop, true, nil, 0, "allow", "list", "vps-one", "to", "laptop")
	if !bytes.Contains(raw, []byte(`"udp":[[4300,4302],[4309,4310]]`)) {
		t.Fatal("the function edit lost explicit port rules")
	}
	if !bytes.Contains(raw, []byte(`"from":"@servers"`)) || !bytes.Contains(raw, []byte(`"tcp":[[4400,4400]]`)) {
		t.Fatal("the function edit lost the peer's group grant")
	}
	status := ready(first, 9)
	if got := status.ExitBandwidth; got == nil || got.EffectiveMbps != 40 || got.RosterMbps != 40 || got.LocalMbps != 0 {
		t.Fatalf("exit did not apply the signed bandwidth limit: %+v", got)
	}
	statusText := runCLIWithHome(t, first, home, false, false, nil, 0, "status")
	if !bytes.Contains(statusText, []byte("relay, exit")) || bytes.Contains(statusText, []byte("@servers")) {
		t.Fatalf("status did not show the local roles: %s", statusText)
	}
	if hash := status.Accepted.Hash; len(hash) != 64 || bytes.Contains(statusText, []byte(hash)) ||
		!bytes.Contains(statusText, []byte(fmt.Sprintf("9 (%s)", hash[:8]))) {
		t.Fatalf("status did not show the short roster hash: %s", statusText)
	}
	rosterStatus := runCLIWithHome(t, laptop, home, true, false, nil, 0, "node", "show", "vps-one")
	if !bytes.Contains(rosterStatus, []byte("@servers")) ||
		!bytes.Contains(rosterStatus, []byte("relay, exit (40 Mbps)")) ||
		!bytes.Contains(rosterStatus, []byte("udp4")) ||
		!bytes.Contains(rosterStatus, []byte(endpoint.String())) {
		t.Fatalf("node show did not show the node configuration: %s", rosterStatus)
	}
	raw = run(first, false, nil, 0, "allow", "local")
	if !bytes.Contains(raw, []byte(`[[4300,4302],[4309,4310]]`)) {
		t.Fatal("the peer did not receive the effective policy")
	}
	reissued, err := join.ParseInvite(invite("vps-one", file1, "--trusted", "--relay=false"), req1)
	if err != nil || reissued.Anchor.Version != 9 {
		t.Fatalf("reissuing changed existing approval: %v", err)
	}
	req2, file2 := request(second)
	text = invite("vps-two", file2, "--trusted", "--groups", "trusted,servers", "--relays", "vps-one", "--bootstrap", "vps-one")
	two, err := join.ParseInvite(text, req2)
	if err != nil || two.Bootstrap.Direction() != join.Dial || two.Bootstrap.PeerID != 2 || two.Anchor.Version != 10 {
		t.Fatalf("expected dial bootstrap through the first VPS: %v", err)
	}
	killDaemon(t, laptop)
	// With an installed key but a stopped daemon, allow list must report
	// daemon unavailability rather than claiming the key is missing.
	downOut := run(laptop, true, nil, ctl.ExitLocal, "allow", "list")
	if !bytes.Contains(downOut, []byte(`"code":"unavailable"`)) {
		t.Fatalf("allow list with stopped daemon returned wrong error: %s", downOut)
	}
	emptyHome := t.TempDir()
	noKeyOut := runCLIWithHome(t, first, emptyHome, false, true, nil, ctl.ExitDenied, "allow", "list")
	if !bytes.Contains(noKeyOut, []byte(`"code":"no_admin_key"`)) || !bytes.Contains(noKeyOut, []byte("tam allow local")) {
		t.Fatalf("allow list without admin key did not suggest allow local: %s", noKeyOut)
	}
	inviteFile := filepath.Join(second.dir, "join.invite")
	if err := os.WriteFile(inviteFile, []byte(text+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run(second, false, nil, 0, "join", "--state-dir", state(second), "--invite-file", inviteFile, "--timeout", "10s")
	second.start(t, 3)
	ready(second, 10)
	run(second, false, nil, 0, "ping", "vps-one", "--count", "1")
	raw = run(second, false, nil, 0, "allow", "local")
	if !bytes.Contains(raw, []byte(`[[1,65535]]`)) {
		t.Fatal("the invited trusted node did not receive the group grant")
	}

	laptop.start(t, 1)
	ready(laptop, 10)
	raw = run(laptop, true, nil, 0, "allow", "list", "vps-two", "to", "laptop")
	if !bytes.Contains(raw, []byte(`"from":"@servers"`)) {
		t.Fatal("invite --groups did not add the new node to servers")
	}
	wantText("Removed vps-two from the network.", "node", "rm", "vps-two")
	ready(first, 11)
	run(laptop, false, nil, ctl.ExitUsage, "status", "vps-two")
	raw = run(laptop, true, nil, ctl.ExitDenied, "node", "show", "vps-two")
	if !strings.Contains(string(raw), "unknown_peer") {
		t.Fatal("removed node remained in roster")
	}
	wantText("Removed members from @servers.", "group", "member", "rm", "servers", "vps-one")
	ready(first, 12)
	// Removing a group still referenced by an access rule must fail.
	run(laptop, true, nil, ctl.ExitLocal, "group", "rm", "servers")
	raw = run(laptop, true, nil, 0, "allow", "list", "vps-one", "to", "laptop")
	if bytes.Contains(raw, []byte(`"from":"@servers"`)) || !bytes.Contains(raw, []byte(`"udp":[[4300,4302],[4309,4310]]`)) {
		t.Fatal("group removal changed unrelated grants or left the group grant active")
	}
	run(laptop, true, nil, 0, "node", "set", "vps-one", "--exit-max-mbps", "0")
	if got := ready(first, 13).ExitBandwidth; got == nil || *got != (ctl.ExitBandwidth{}) {
		t.Fatalf("removing the signed bandwidth limit did not restore unlimited bandwidth: %+v", got)
	}
	wantText("Allowed vps-one to ping laptop.", "allow", "add", "node-2", "to", "laptop", "--icmp")
	raw = run(laptop, false, nil, ctl.ExitOK, "admin", "status")
	if !bytes.Contains(raw, []byte(`"installed":true`)) || !bytes.Contains(raw, []byte(`"unlocked":false`)) {
		t.Fatalf("admin status did not report locked key: %s", raw)
	}
	raw = run(laptop, false, nil, ctl.ExitDenied, "network")
	if !bytes.Contains(raw, []byte(`"code":"admin_locked"`)) {
		t.Fatalf("locked network command did not report admin_locked: %s", raw)
	}
	raw = run(laptop, false, nil, ctl.ExitDenied, "node", "set", "vps-one", "--lan")
	if !bytes.Contains(raw, []byte(`"code":"admin_locked"`)) {
		t.Fatalf("a locked edit did not report the missing session: %s", raw)
	}
	netOut := adminInTerminal(t, laptop, home, "network")
	if !strings.Contains(netOut, "GROUPS") || !strings.Contains(netOut, "Summary") {
		t.Fatalf("interactive network did not show full dashboard:\n%s", netOut)
	}
	raw = run(laptop, false, nil, ctl.ExitOK, "admin", "status")
	if !bytes.Contains(raw, []byte(`"unlocked":true`)) {
		t.Fatalf("admin status did not report unlocked session: %s", raw)
	}
	raw = run(laptop, false, nil, ctl.ExitOK, "node", "set", "vps-one", "--lan")
	if !bytes.Contains(raw, []byte(`"revision"`)) {
		t.Fatalf("the unlocked session did not sign the edit: %s", raw)
	}
	ready(first, 15)
	raw = run(laptop, false, nil, ctl.ExitOK, "node", "show", "vps-one")
	if !bytes.Contains(raw, []byte(`"lan":true`)) || !bytes.Contains(raw, []byte(endpoint.String())) {
		t.Fatalf("non-interactive node show did not use the same session: %s", raw)
	}
	run(laptop, false, nil, ctl.ExitOK, "admin", "lock")
	raw = run(laptop, false, nil, ctl.ExitOK, "admin", "status")
	if !bytes.Contains(raw, []byte(`"unlocked":false`)) {
		t.Fatalf("admin lock did not stop the session: %s", raw)
	}
	run(laptop, true, nil, ctl.ExitOK, "admin", "unlock", "--ttl", "1h")

	run(laptop, false, nil, ctl.ExitUsage, "mobile", "entry", "set", "vps-one", "--wss-socket", filepath.Join(first.dir, "mobile.sock"), "--wss-url", "wss://entry.example.test/mobile", "--exit", "vps-one")
	run(laptop, false, nil, ctl.ExitOK, "mobile", "entry", "set", "vps-one", "--wss-socket", filepath.Join(first.dir, "mobile.sock"), "--wss-url", "wss://entry.example.test/mobile")
	run(laptop, false, nil, ctl.ExitUsage, "mobile", "profile", "add", "phone", "--entry", "vps-one")
	run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "add", "phone", "--entry", "vps-one", "--mesh")
	profile := run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "export", "phone")
	run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "set", "phone", "--exit", "vps-one")
	after := run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "export", "phone")
	if !bytes.Equal(profile, after) {
		t.Fatal("changing the profile exit changed the exported profile")
	}
	run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "set", "phone", "--no-mesh")
	after = run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "export", "phone")
	if !bytes.Equal(profile, after) {
		t.Fatal("changing the profile mesh scope changed the exported profile")
	}
	run(laptop, false, nil, ctl.ExitOK, "mobile", "entry", "set", "vps-one", "--wss-url", "wss://new-entry.example.test/mobile")
	newProfile := run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "export", "phone")
	var exported struct {
		Outbounds []struct {
			Server string `json:"server"`
		} `json:"outbounds"`
	}
	if json.Unmarshal(newProfile, &exported) != nil || len(exported.Outbounds) != 1 ||
		exported.Outbounds[0].Server != "new-entry.example.test" {
		t.Fatal("updating only the URL did not reach the exported profile")
	}
	run(laptop, false, nil, ctl.ExitOK, "mobile", "entry", "set", "vps-one", "--wss-socket", filepath.Join(first.dir, "mobile-new.sock"))
	after = run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "export", "phone")
	if !bytes.Equal(newProfile, after) {
		t.Fatal("moving the local socket changed the exported profile")
	}
	uri := strings.TrimSpace(string(run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "export", "phone", "--format", "uri", "--server-ip", "203.0.113.10")))
	if !strings.HasPrefix(uri, "trojan://") || !strings.Contains(uri, "@203.0.113.10:443?") ||
		!strings.Contains(uri, "sni=new-entry.example.test") || !strings.Contains(uri, "host=new-entry.example.test") ||
		!strings.Contains(uri, "path=%2Fmobile") || !strings.Contains(uri, "alpn=http%2F1.1") || !strings.HasSuffix(uri, "#phone") {
		t.Fatalf("unexpected exported trojan URI: %q", uri)
	}
	raw = run(laptop, false, nil, ctl.ExitOK, "mobile", "list")
	if !bytes.Contains(raw, []byte(`"entries":[{"node":"vps-one","profiles":1}]`)) ||
		!bytes.Contains(raw, []byte(`"profiles":[{"name":"phone","entry":"vps-one","exit":"vps-one","mesh":false}]`)) {
		t.Fatalf("unexpected mobile list output: %s", raw)
	}
	run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "set", "phone", "--no-exit")
	raw = run(laptop, false, nil, ctl.ExitOK, "mobile", "list")
	if !bytes.Contains(raw, []byte(`"profiles":[{"name":"phone","entry":"vps-one","mesh":false}]`)) {
		t.Fatalf("disabling exit did not pause the mobile profile: %s", raw)
	}
	run(laptop, false, nil, ctl.ExitOK, "mobile", "profile", "rm", "phone")
	raw = run(laptop, false, nil, ctl.ExitOK, "mobile", "list")
	if !bytes.Contains(raw, []byte(`"profiles":[]`)) {
		t.Fatal("a removed profile remained in the administrative source")
	}

	run(laptop, false, nil, ctl.ExitOK, "dns", "set", "App.example.net.", "vps-one")
	raw = run(laptop, false, nil, ctl.ExitOK, "dns", "list")
	if !bytes.Contains(raw, []byte(`"aliases":[{"name":"app.example.net","node":"vps-one"}]`)) {
		t.Fatalf("DNS alias was not saved: %s", raw)
	}
	run(laptop, false, nil, ctl.ExitOK, "dns", "rm", "app.example.net")
	raw = run(laptop, false, nil, ctl.ExitOK, "dns", "list")
	if !bytes.Contains(raw, []byte(`"aliases":[]`)) {
		t.Fatalf("DNS alias was not removed: %s", raw)
	}
	run(laptop, false, nil, ctl.ExitOK, "admin", "lock")
}

func TestInvitationDelivery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		blocked      bool
		blockRoster  bool
		lostReceipt  bool
		ipv6         bool
		limitedMTU   bool
		tcpBootstrap bool
		tcpOnly      bool
	}{{name: "direct"}, {name: "direct-v6", ipv6: true}, {name: "lost-receipt", lostReceipt: true}, {name: "manual", blocked: true},
		{name: "no-roster", blockRoster: true}, {name: "limited-mtu", limitedMTU: true},
		{name: "tcp-bootstrap", blocked: true, tcpBootstrap: true},
		{name: "tcp-only-bootstrap", tcpBootstrap: true, tcpOnly: true},
		{name: "tcp-roster", blockRoster: true, tcpBootstrap: true}} {
		t.Run(tc.name, func(t *testing.T) {
			if !isolated(t) {
				return
			}
			binary := buildTam(t)
			newHost := func(id int) *cliHost {
				dir := t.TempDir()
				h := &cliHost{testHost: startHost(t, dir, id), binary: binary, dir: dir, socket: filepath.Join(dir, "control.sock")}
				t.Cleanup(h.stop)
				return h
			}
			admin, joining := newHost(1), newHost(2)
			connectSecondVPS(t, admin, joining)
			inHost(t, admin.testHost, "ip", "link", "set", "lo", "up")
			if tc.limitedMTU {
				inHost(t, admin.testHost, "ip", "link", "set", "dev", "peer1", "mtu", "1376")
			}
			adminAddress := "192.0.2.1:10000"
			if tc.ipv6 {
				inHost(t, admin.testHost, "ip", "-6", "addr", "add", "2001:db8::1/64", "dev", "peer1", "nodad")
				inHost(t, joining.testHost, "ip", "-6", "addr", "add", "2001:db8::3/64", "dev", "peer2", "nodad")
				inHost(t, joining.testHost, "ip", "addr", "del", "192.0.2.3/24", "dev", "peer2")
				adminAddress = "[2001:db8::1]:10000"
			}
			home := t.TempDir()
			initArgs := []string{"init", "--name", "owner", "--state-dir", filepath.Join(admin.dir, "state")}
			if tc.tcpOnly {
				initArgs = append(initArgs, "--no-addr", "--tcp-addr", adminAddress)
			} else {
				initArgs = append(initArgs, "--addr", adminAddress)
				if tc.tcpBootstrap {
					initArgs = append(initArgs, "--tcp")
				}
			}
			runCLIWithHome(t, admin, home, true, true, nil, 0, initArgs...)
			admin.start(t, 1)
			waitStatus(t, admin, func(s *ctl.Status) bool { return s.DataReady })
			wantJoin, wantInvite := ctl.ExitOK, ctl.ExitOK
			wantPending := tc.blockRoster && !tc.tcpBootstrap
			if wantPending {
				wantJoin, wantInvite = ctl.ExitNetwork, ctl.ExitPartial
			}
			state := filepath.Join(joining.dir, "state")
			manual := tc.blocked || tc.tcpOnly
			var retryRequest []byte
			defer func() { clear(retryRequest) }()
			joinInTerminal(t, joining, state, wantJoin, func(line []byte) string {
				var secret [32]byte
				defer clear(secret[:])
				request, err := join.ParseLiveRequest(line, &secret)
				if err != nil || secret == ([32]byte{}) {
					t.Fatal("join did not print a live request")
				}
				if tc.ipv6 && !request.Addresses[1].IsValid() {
					t.Fatal("request did not contain an IPv6 address")
				}
				port := strconv.Itoa(int(request.Addresses[0].Port()))
				switch {
				case tc.name == "direct":
					// Delivery must take the same marked path as the daemon's other transport packets.
					inHost(t, admin.testHost, "nft", "add", "table", "ip", "invite_transport")
					inHost(t, admin.testHost, "nft", "add", "chain", "ip", "invite_transport", "out",
						"{ type filter hook output priority 0; policy accept; }")
					inHost(t, admin.testHost, "nft", "add", "rule", "ip", "invite_transport", "out",
						"ip", "daddr", request.Addresses[0].Addr().String(), "udp", "dport", port,
						"meta", "mark", "!=", fmt.Sprintf("%#x", linuxio.TransportMark), "drop")
				case tc.blocked:
					inHost(t, joining.testHost, "nft", "add", "table", "inet", "block_delivery")
					inHost(t, joining.testHost, "nft", "add", "chain", "inet", "block_delivery", "in",
						"{ type filter hook input priority 0; policy accept; }")
					if tc.tcpBootstrap {
						// A dropped initial handshake must not hold up the TCP candidate.
						inHost(t, joining.testHost, "nft", "add", "rule", "inet", "block_delivery", "in", "iifname", "peer2",
							"meta", "l4proto", "udp", "drop")
					} else {
						inHost(t, joining.testHost, "nft", "add", "rule", "inet", "block_delivery", "in", "ct", "state", "new",
							"udp", "dport", port, "drop")
					}
				case tc.blockRoster:
					inHost(t, joining.testHost, "nft", "add", "table", "inet", "block_roster")
					inHost(t, joining.testHost, "nft", "add", "chain", "inet", "block_roster", "in",
						"{ type filter hook input priority 0; policy accept; }")
					// This allows the encrypted invitation and short probes while dropping roster chunks.
					inHost(t, joining.testHost, "nft", "add", "rule", "inet", "block_roster", "in", "udp", "dport", port,
						"udp", "length", ">", "512", "drop")
				case tc.lostReceipt:
					inHost(t, joining.testHost, "nft", "add", "table", "inet", "drop_receipt")
					inHost(t, joining.testHost, "nft", "add", "chain", "inet", "drop_receipt", "out",
						"{ type filter hook output priority 0; policy accept; }")
					// The receipt is 32 bytes plus the UDP header. Drop the first one.
					inHost(t, joining.testHost, "nft", "add", "rule", "inet", "drop_receipt", "out", "udp", "sport", port,
						"udp", "length", "40", "numgen", "inc", "mod", "2", "0", "drop")
				}
				input := append(bytes.Clone(line), '\n')
				defer clear(input)
				args := []string{"invite", "new-server"}
				if tc.name != "direct" && !manual {
					args = append(args, "--trusted")
				}
				if tc.limitedMTU {
					args = append(args, "--tcp")
				}
				raw := runCLIWithHome(t, admin, home, true, true, input, wantInvite, args...)
				var result struct {
					Delivered  bool         `json:"delivered"`
					Invitation string       `json:"invitation"`
					Error      *ctl.Problem `json:"error"`
				}
				if err := json.Unmarshal(raw, &result); err != nil {
					t.Fatal("invalid invite result")
				}
				if wantPending {
					if result.Delivered || result.Error == nil || result.Error.Code != "join_pending" {
						t.Fatal("invite did not report unconfirmed join")
					}
					retryRequest = bytes.Clone(input)
					return ""
				}
				if !manual {
					if !result.Delivered || result.Invitation != "" {
						t.Fatal("invite did not confirm direct delivery")
					}
					return ""
				}
				invitation, err := join.ParseInvite(result.Invitation, request)
				wantDirection := join.Both
				if tc.tcpOnly {
					wantDirection = join.Dial
				}
				if result.Delivered || err != nil || invitation.Bootstrap.Direction() != wantDirection {
					t.Fatalf("expected a manual invitation with direction %d: delivered=%t, direction=%d, error=%v",
						wantDirection, result.Delivered, invitation.Bootstrap.Direction(), err)
				}
				if invitation.Bootstrap.TCPDialTo.IsValid() != tc.tcpBootstrap || invitation.Bootstrap.DialTo.IsValid() == tc.tcpOnly {
					t.Fatal("invitation selected the wrong transport candidates")
				}
				return result.Invitation
			})
			if tc.limitedMTU {
				joining.start(t, 2)
				waitStatus(t, joining, func(s *ctl.Status) bool { return s.DataReady })
				fullTransportEcho(t, [2]*cliHost{admin, joining}, 0, wire.TransportTCP)
			}
			if wantPending {
				inHost(t, joining.testHost, "nft", "delete", "table", "inet", "block_roster")
				joinInTerminal(t, joining, state, ctl.ExitOK, func(line []byte) string {
					if string(line) != "Resuming join with the saved invitation." {
						t.Fatal("expected join to resume without prompting for a new invitation")
					}
					return ""
				})
				joining.start(t, 2)
				waitStatus(t, joining, func(s *ctl.Status) bool { return s.DataReady })
				raw := runCLIWithHome(t, admin, home, true, true, retryRequest, ctl.ExitOK, "invite", "new-server")
				var result struct {
					Joined     bool   `json:"joined"`
					Delivered  bool   `json:"delivered"`
					Invitation string `json:"invitation"`
				}
				if err := json.Unmarshal(raw, &result); err != nil || !result.Joined || result.Delivered || result.Invitation != "" {
					t.Fatal("reissue did not recognize the applied roster without a delivery receipt")
				}
			}
		})
	}
}

func openTerminal(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close() })
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	index, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", index), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slave.Close() })
	return master, slave
}

func joinInTerminal(t *testing.T, host *cliHost, state string, want int, issue func([]byte) string) {
	t.Helper()
	master, slave := openTerminal(t)
	defer master.Close()
	defer slave.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nsenter", "-t", strconv.Itoa(host.command.Process.Pid), "-n", host.binary,
		"join", "--state-dir", state, "--timeout", "10s")
	cmd.Env = netnstest.WithFastRaceExit(os.Environ())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	defer func() { cancel(); <-done }()
	if err := slave.Close(); err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := master.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	for !bytes.Contains(output.Bytes(), []byte("Invitation: ")) &&
		!bytes.Contains(output.Bytes(), []byte("Invitation (paste here if needed): ")) &&
		!bytes.Contains(output.Bytes(), []byte("Resuming join with the saved invitation.")) {
		if _, err := io.CopyN(&output, master, 1); err != nil {
			t.Fatalf("join did not prompt for the invitation: %v", err)
		}
	}
	line, _, _ := bytes.Cut(output.Bytes(), []byte("\n"))
	invitation := issue(bytes.TrimSpace(line))
	if invitation != "" {
		if _, err := io.WriteString(master, invitation+"\n"); err != nil {
			t.Fatal("could not send the invitation to the terminal")
		}
	}
	if _, err := io.Copy(&output, master); err != nil && !errors.Is(err, unix.EIO) {
		t.Fatalf("failed to read join output: %v", err)
	}
	if invitation != "" && bytes.Contains(output.Bytes(), []byte(invitation)) {
		t.Fatal("terminal join echoed the invitation")
	}
	err := <-done
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != want) || err == nil && want != ctl.ExitOK {
		t.Fatalf("terminal join failed: %v (timed out: %t)", err, bytes.Contains(output.Bytes(), []byte("Timed out")))
	}
	if want == ctl.ExitOK && !bytes.Contains(output.Bytes(), []byte("Joined the tam network.")) {
		t.Fatal("terminal join did not confirm completion")
	}
}

func connectSecondVPS(t *testing.T, first, second *cliHost) {
	t.Helper()
	runIP(t, "link", "add", "peer1", "type", "veth", "peer", "name", "peer2")
	for i, h := range []*cliHost{first, second} {
		name := fmt.Sprintf("peer%d", i+1)
		runIP(t, "link", "set", name, "netns", strconv.Itoa(h.command.Process.Pid))
		inHost(t, h.testHost, "ip", "link", "set", name, "up")
	}
	inHost(t, first.testHost, "ip", "addr", "add", "192.0.2.1/32", "dev", "peer1")
	inHost(t, first.testHost, "ip", "route", "add", "192.0.2.3/32", "dev", "peer1", "src", "192.0.2.1")
	inHost(t, second.testHost, "ip", "addr", "add", "192.0.2.3/24", "dev", "peer2")
	inHost(t, second.testHost, "ip", "link", "set", "lo", "up")
}

func commandCLIWithHome(ctx context.Context, h *cliHost, home string, args ...string) *exec.Cmd {
	command := []string{"nsenter", "-t", strconv.Itoa(h.command.Process.Pid), "-n", h.binary, "--socket", h.socket}
	command = append(command, args...)
	// The mount belongs only to this short-lived process. It gives the
	// mapped root account a disposable admin home.
	cmd := exec.CommandContext(ctx, "unshare", append([]string{"--mount", "--propagation", "private",
		"sh", "-ec", `mount --bind "$1" /root; shift; exec "$@"`, "sh", home}, command...)...)
	cmd.Env = append(netnstest.WithFastRaceExit(os.Environ()), "SUDO_UID=", "XDG_RUNTIME_DIR=/root/.tam")
	return cmd
}

func adminInTerminal(t *testing.T, host *cliHost, home string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	master, slave := openTerminal(t)
	defer master.Close()
	defer slave.Close()
	deadline, _ := ctx.Deadline()
	if err := master.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	cmd := commandCLIWithHome(ctx, host, home, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() { cancel(); <-done }()
	var output bytes.Buffer
	for !bytes.Contains(output.Bytes(), []byte("Network key password: ")) {
		if _, err := io.CopyN(&output, master, 1); err != nil {
			t.Fatalf("tam %v did not ask for the password: %v\n%s", args, err, &output)
		}
	}
	const password = "test fixture password"
	if _, err := io.WriteString(master, password+"\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(&output, master); err != nil && !errors.Is(err, unix.EIO) {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(home, ".tam", "tam-admin-*.sock"))
	if err != nil || len(paths) != 1 {
		t.Fatalf("tam %v did not start an admin session: %v, %v", args, paths, err)
	}
	socket, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: paths[0], Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	raw, err := socket.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil {
		t.Fatalf("could not identify the session process: %v, %v", err, credErr)
	}
	t.Cleanup(func() { _ = unix.Kill(int(cred.Pid), unix.SIGTERM) })
	if err := <-done; err != nil || bytes.Contains(output.Bytes(), []byte(password)) {
		t.Fatalf("interactive tam %v failed: %v\n%s", args, err, bytes.ReplaceAll(output.Bytes(), []byte(password), []byte("[redacted]")))
	}
	return output.String()
}

func runCLIWithHome(t *testing.T, h *cliHost, home string, password, jsonOutput bool, input []byte, want int, args ...string) []byte {
	t.Helper()
	var options []string
	if jsonOutput {
		options = append(options, "--json")
	}
	if password {
		options = append(options, "--password-fd", "3")
	}
	cmd := commandCLIWithHome(t.Context(), h, home, append(options, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stdin = bytes.NewReader(input)
	if password {
		f, err := os.CreateTemp(home, "password-*")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := os.Remove(f.Name()); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("test fixture password\n"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(0, 0); err != nil {
			t.Fatal(err)
		}
		cmd.ExtraFiles = []*os.File{f}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != want) || err == nil && want != 0 {
		// Invitations travel on stdout. Test failures only print the
		// stderr diagnostics and the command name.
		var problem ctl.Response
		_ = json.Unmarshal(stdout.Bytes(), &problem)
		t.Fatalf("%s wanted exit %d, got %v, diagnostic %v %s", args[0], want, err, problem.Error, stderr.String())
	}
	return stdout.Bytes()
}
