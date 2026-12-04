package ctl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

func TestSnapshotLengthOnlyAppearsOnReservation(t *testing.T) {
	var frame bytes.Buffer
	if err := writeFrame(&frame, Response{Version: Version, Revision: &Revision{Version: 1}}, maxResponse); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame.Bytes(), []byte(`"snapshot_bytes"`)) {
		t.Fatal("ordinary reply included a snapshot length")
	}
}

type rejectingBackend struct{}

func (rejectingBackend) Control(context.Context, node.Control) (node.Action, error) {
	return node.Action{}, node.ErrUnsupported
}

func (rejectingBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrBusy
}

func TestImportStopsReadingOnRejection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	s, err := Listen(path, os.Getegid(), 1, rejectingBackend{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	// Leave the producer open and idle. The client should report the daemon's
	// response and close the input without waiting for an EOF from the producer.
	input, producer := io.Pipe()
	defer producer.Close()
	response, err := Call(ctx, path, Request{Op: ImportOp}, input)
	if err != nil || response.Error == nil || response.Error.Code != "busy" {
		t.Fatalf("got response %+v and error %v, want busy", response, err)
	}
	if _, err := producer.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("import left the input open: %v", err)
	}
}

type waitingDiagnosticBackend struct {
	rejectingBackend
	started chan struct{}
	stopped chan error
}

func (b waitingDiagnosticBackend) Control(ctx context.Context, _ node.Control) (node.Action, error) {
	close(b.started)
	<-ctx.Done()
	b.stopped <- ctx.Err()
	return node.Action{}, ctx.Err()
}

func TestDiagnosticClientDisconnectCancelsBackend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.sock")
	b := waitingDiagnosticBackend{started: make(chan struct{}), stopped: make(chan error, 1)}
	server, err := Listen(path, os.Getegid(), 1, b)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := Request{Version: Version, Op: RouteOp, Target: "2", Destination: 3, Timeout: 5000}
	if err := writeFrame(conn, request, maxRequest); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-b.started:
	case <-time.After(time.Second):
		t.Fatal("backend did not start")
	}
	select {
	case err := <-b.stopped:
		t.Fatalf("half-close canceled the diagnostic: %v", err)
	case <-time.After(120 * time.Millisecond):
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-b.stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("full disconnect left the diagnostic active")
	}
}

func TestPeerCredentials(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	file := os.NewFile(uintptr(pair[0]), "control socket")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	peer := conn.(*net.UnixConn)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	const unrelatedGroup = ^uint32(0)
	server := Server{uid: uid, gid: unrelatedGroup}
	if err := server.authorize(peer); err != nil {
		t.Fatalf("service user: %v", err)
	}
	server.uid = uid ^ 1
	if uid == 0 {
		if err := server.authorize(peer); err != nil {
			t.Fatalf("root: %v", err)
		}
		return
	}
	if err := server.authorize(peer); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("unrelated user: got %v, want permission denied", err)
	}
	server.gid = gid
	if err := server.authorize(peer); err != nil {
		t.Fatalf("primary group: %v", err)
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("supplementary group", func(t *testing.T) {
		for _, group := range groups {
			if uint32(group) != gid {
				server.gid = uint32(group)
				if err := server.authorize(peer); err != nil {
					t.Fatalf("supplementary group: %v", err)
				}
				return
			}
		}
		t.Skip("no supplementary groups on the test process")
	})
}

func TestControlSocketPermissionProblem(t *testing.T) {
	for _, tc := range []struct{ path, message string }{
		{DefaultSocket, "Cannot access the local tam daemon. Check that this session has the control group (tam-control by default)."},
		{"/tmp/control.sock", "Access denied"},
	} {
		p := Classify(controlSocketError(tc.path, unix.EACCES))
		if p == nil || p.Code != "access_denied" || p.Exit != ExitDenied || p.Message != tc.message {
			t.Errorf("%s: unexpected problem %+v", tc.path, p)
		}
	}
}

type topologyBackend struct {
	rejectingBackend
	lastTarget string
	snapshot   *node.TopologySnapshot
	status     node.Action
}

func (b *topologyBackend) Control(_ context.Context, c node.Control) (node.Action, error) {
	switch c.Kind {
	case node.ControlStatus:
		return b.status, nil
	case node.ControlTopology:
		b.lastTarget = c.Name
		return node.Action{Target: b.snapshot}, nil
	default:
		return node.Action{}, node.ErrUnsupported
	}
}

func TestTopologyAndStatusCompatibilityRoundTrip(t *testing.T) {
	rev := roster.Revision{Version: 7, Hash: roster.Key{0x42}}
	b := &topologyBackend{
		status: node.Action{
			Status: node.Status{DataReady: true, Accepted: rev, Target: rev},
			Peers: []node.PeerStatus{
				{ID: 1, Name: "laptop", Self: true},
				{ID: 4, Name: "sina", NextHop: 4, UsableLinks: 1},
			},
		},
		snapshot: &node.TopologySnapshot{
			Self:     1,
			Revision: rev,
			Nodes: []node.TopologyNode{
				{NodeID: 1, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 2, CostMS: 24}, {Peer: 4, CostMS: 60}}},
				{NodeID: 2, Relay: true, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 24}}},
				{NodeID: 4, HasLSA: true, Revision: rev, Links: []node.TopologyLink{{Peer: 1, CostMS: 60}}},
			},
			Routes: []node.TopologyRoute{
				{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
				{Peer: 3, NextHop: 2, Admitted: false},
				{Peer: 4, NextHop: 4, Transport: wire.TransportWSS, UsableLinks: 1, Admitted: true},
			},
			Candidates: []node.CandidateStatus{
				{Name: "udp4", Profile: roster.UDP, IPFamily: 4, Address: netip.MustParseAddrPort("198.51.100.4:41234"), Ready: false},
			},
		},
	}
	path := filepath.Join(t.TempDir(), "control.sock")
	server, err := Listen(path, os.Getegid(), 1, b)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	// StatusOp must preserve the exact v0.2.0 Peer JSON schema (no unknown
	// fields such as "transport") so older CLI clients can still read it.
	var frame bytes.Buffer
	st, err := Call(ctx, path, Request{Op: StatusOp}, nil)
	if err != nil || st.Error != nil || st.Status == nil || len(st.Status.Peers) != 2 {
		t.Fatalf("unexpected status response: %+v err=%v", st, err)
	}
	if err := writeFrame(&frame, st, maxResponse); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(frame.Bytes(), []byte(`"transport"`)) {
		t.Fatalf("StatusOp response added unexpected transport field: %s", frame.Bytes()[4:])
	}

	topo, err := Call(ctx, path, Request{Op: TopologyOp, Target: "4"}, nil)
	if err != nil || topo.Error != nil || topo.Topology == nil {
		t.Fatalf("unexpected topology response: %+v err=%v", topo, err)
	}
	if b.lastTarget != "4" || topo.Topology.Self != 1 || topo.Topology.Revision.Version != 7 || len(topo.Topology.Nodes) != 3 {
		t.Fatalf("topology mismatch: target=%q topo=%+v", b.lastTarget, topo.Topology)
	}
	wantRoutes := []node.TopologyRoute{
		{Peer: 2, NextHop: 2, Transport: wire.TransportUDP, UsableLinks: 1, Admitted: true},
		{Peer: 3, NextHop: 2, Admitted: false},
		{Peer: 4, NextHop: 4, Transport: wire.TransportWSS, UsableLinks: 1, Admitted: true},
	}
	if !topo.Topology.Nodes[0].HasLSA || !slices.Equal(topo.Topology.Routes, wantRoutes) {
		t.Fatalf("unexpected topology routes/lsa fields: %+v", topo.Topology)
	}
	if len(topo.Topology.Candidates) != 1 || topo.Topology.Candidates[0].Name != "udp4" {
		t.Fatalf("unexpected topology candidates: %+v", topo.Topology.Candidates)
	}
}
