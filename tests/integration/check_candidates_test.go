//go:build linux && integration

package integration

import (
	"context"
	"encoding/json/v2"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
	"tam/internal/testnet"
	"tam/internal/wire"
)

func TestCheckTransportCandidateFailures(t *testing.T) {
	if !isolated(t) {
		return
	}
	cert, key := testWSSCertificate(t)
	untrusted, untrustedKey := testWSSCertificate(t)
	socket := filepath.Join(t.TempDir(), "ws.sock")
	const privatePath = "/candidate-diagnostics-private-path"
	f, err := testnet.New([32]byte{144}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{
		{Name: "direct", Profile: roster.TCP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.2:10000")}, Envelope: envelope.KeySet{Current: envelope.Secret{24}}},
		{Name: "web", Profile: roster.WSS, WSSSocket: socket, WSSURL: "wss://localhost:10443" + privatePath},
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	from := hosts[0]
	stop := startWSSProxy(t, from, untrusted, untrustedKey, socket, "")
	from.start(t, 1, "SSL_CERT_FILE="+cert)
	waitStatus(t, from, func(s *ctl.Status) bool { return s.DataReady })
	_ = wantCLI(t, from, ctl.ExitNetwork, nil, "check", "2", "--timeout", "250ms")

	readCheck := func(code int) []node.CandidateStatus {
		t.Helper()
		limit := "400ms"
		if code == ctl.ExitOK {
			limit = "4s"
		}
		out := wantCLI(t, from, code, nil, "check", "2", "--timeout", limit)
		var snapshot struct {
			Candidates []node.CandidateStatus `json:"candidates"`
		}
		if err := json.Unmarshal(out, &snapshot); err != nil || len(snapshot.Candidates) != 2 {
			t.Fatalf("candidate snapshot %s: %v", out, err)
		}
		if strings.Contains(string(out), privatePath) || strings.Contains(string(out), socket) {
			t.Fatal("check disclosed the private Upgrade path or Unix socket")
		}
		return snapshot.Candidates
	}
	assertFailure := func(profile roster.Profile, stage node.ProbeStage, result node.ProbeResult, code int) {
		t.Helper()
		waitCandidateFailure(t, from, profile, stage, result)
		for _, candidate := range readCheck(code) {
			if p := candidate.LastFailure; candidate.Profile == profile && p != nil && p.Stage == stage && p.Result == result {
				return
			}
		}
		t.Fatalf("check did not report %s %s %s", profile, stage, result)
	}
	assertFailure(roster.TCP, node.ProbeConnect, node.ProbeRefused, ctl.ExitNetwork)
	assertFailure(roster.WSS, node.ProbeTLS, node.ProbeCertificate, ctl.ExitNetwork)
	for _, tc := range []struct {
		mode   string
		stage  node.ProbeStage
		result node.ProbeResult
	}{
		{"no-alpn", node.ProbeALPN, node.ProbeFailed},
		{"no-upgrade", node.ProbeUpgrade, node.ProbeFailed},
		{"silent-noise", node.ProbeNoise, node.ProbeTimeout},
	} {
		stop()
		stop = startWSSProxy(t, from, cert, key, socket, tc.mode)
		assertFailure(roster.WSS, tc.stage, tc.result, ctl.ExitNetwork)
	}
	stop()

	// Drop TCP before the target starts listening and keep WSS available.
	inHost(t, hosts[1].testHost, "nft", "add", "table", "inet", "check_test")
	inHost(t, hosts[1].testHost, "nft", "add", "chain", "inet", "check_test", "input", "{ type filter hook input priority 0; policy accept; }")
	inHost(t, hosts[1].testHost, "nft", "add", "rule", "inet", "check_test", "input", "tcp", "dport", "10000", "drop")
	startWSSProxy(t, from, cert, key, socket, "")
	hosts[1].start(t, 2)
	waitStatus(t, hosts[1], func(s *ctl.Status) bool { return s.DataReady })
	fullTransportEcho(t, hosts, 0, wire.TransportWSS)
	assertFailure(roster.TCP, node.ProbeConnect, node.ProbeTimeout, ctl.ExitOK)
	wss := readCheck(ctl.ExitOK)[1]
	if wss.Profile != roster.WSS || wss.Host != "localhost:10443" || wss.IPFamily != 4 || !wss.Ready || wss.LastFailure == nil ||
		wss.TLSAgeMS == nil || wss.NoiseAgeMS == nil || wss.FullAgeMS == nil || *wss.TLSAgeMS < *wss.NoiseAgeMS || *wss.NoiseAgeMS < *wss.FullAgeMS {
		t.Fatalf("check did not retain WSS proof ages alongside the previous failure: %+v", wss)
	}
}

func waitCandidateFailure(t *testing.T, host *cliHost, profile roster.Profile, stage node.ProbeStage, result node.ProbeResult) {
	t.Helper()
	var last []node.CandidateStatus
	for until := time.Now().Add(14 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		r, err := ctl.Call(ctx, host.socket, ctl.Request{Op: ctl.RoutePlanOp, Target: "2"}, nil)
		cancel()
		if err != nil || r.RoutePlan == nil {
			continue
		}
		last = r.RoutePlan.Candidates
		for _, c := range last {
			if p := c.LastFailure; c.Profile == profile && p != nil && p.Stage == stage && p.Result == result {
				return
			}
		}
	}
	info, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	t.Fatalf("timed out waiting for %s %s %s: %s", profile, stage, result, info)
}
