//go:build linux && integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tam/internal/ctl"
	"tam/internal/daemon"
	"tam/internal/linuxio"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
	"tam/internal/testnet"
)

func fixturePolicy(t *testing.T) (*testnet.Network, *rostersync.Policy) {
	t.Helper()
	f, err := testnet.New([32]byte{81}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	d, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	local, err := rostersync.OpenLocal(d, f.Service, f.Nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	return f, local.Policy
}

func TestOpenFailureReleasesStateDirectory(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, _ := fixturePolicy(t)
	dir := t.TempDir()
	_, err := daemon.Open(daemon.Config{Directory: dir, Keys: f.Nodes[0], Network: netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0"}, Limits: roster.DefaultLimits()})
	if !errors.Is(err, storage.ErrUninitialized) {
		t.Fatal("unexpected open result", err)
	}
	files, err := storage.OpenOS(dir)
	if err != nil {
		t.Fatal("failed open retained the directory lock", err)
	}
	files.Close()
}

func TestKernelPolicy(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, p := fixturePolicy(t)
	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	c := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0"}
	ctx := context.Background()
	generation, err := netpolicy.Apply(ctx, c, p)
	if err != nil {
		t.Fatal(err)
	}
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Configure(ctx, c, iface.Index); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Cleanup(ctx, c, rostersync.PolicyChange{After: p}, true, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); err != nil {
		t.Fatal("verify configured mesh network", err)
	}
	before, err := netpolicy.Fingerprint(ctx, generation)
	if err != nil {
		t.Fatal("read installed filters", err)
	}
	tableHandle := func() string {
		t.Helper()
		out, err := exec.Command("nft", "-a", "list", "table", "inet", netpolicy.Table).CombinedOutput()
		if err != nil {
			t.Fatalf("read table handle: %v %s", err, out)
		}
		header, _, _ := strings.Cut(string(out), "\n")
		_, handle, ok := strings.Cut(header, "# handle ")
		if !ok || handle == "" {
			t.Fatalf("missing table handle in %q", header)
		}
		return handle
	}
	originalHandle := tableHandle()
	again, err := netpolicy.Fingerprint(ctx, 0)
	if err != nil || before != again {
		t.Fatal("unchanged filters have unstable fingerprints", err)
	}
	self, _ := f.Service.Address(1, false, false)
	runIP(t, "route", "replace", f.Service.IPv4.String(), "dev", "tam0", "src", self.String(), "scope", "link", "proto", "boot", "table", strconv.Itoa(netpolicy.RouteTable))
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); !errors.Is(err, netpolicy.ErrChanged) {
		t.Fatal("changed route protocol was accepted", err)
	}
	if err := netpolicy.Configure(ctx, c, iface.Index); err != nil {
		t.Fatal("restore mesh routes", err)
	}
	if err := netpolicy.CheckNetwork(ctx, c, iface.Index); err != nil {
		t.Fatal("verify restored mesh routes", err)
	}
	if out, err := exec.Command("nft", "flush", "table", "inet", netpolicy.Table).CombinedOutput(); err != nil {
		t.Fatalf("change filters before readback: %v %s", err, out)
	}
	if _, err := netpolicy.Fingerprint(ctx, generation); !errors.Is(err, netpolicy.ErrChanged) {
		t.Fatal("changed filters were accepted as the original generation", err)
	}
	if out, err := exec.Command("nft", "add", "map", "inet", netpolicy.Table, "unexpected_map",
		"{ type inet_service : verdict; elements = { 53 : jump in_check }; }").CombinedOutput(); err != nil {
		t.Fatalf("add map referencing an old chain: %v %s", err, out)
	}
	if _, err := netpolicy.Apply(ctx, c, nil); err != nil {
		t.Fatal(err)
	}
	blocked, err := netpolicy.Fingerprint(ctx, 0)
	if err != nil || before == blocked {
		t.Fatal("blocking filters have the same fingerprint", err)
	}
	if handle := tableHandle(); handle != originalHandle {
		t.Fatalf("policy update replaced the table: %s -> %s", originalHandle, handle)
	}
	// An unexpected object must not survive recovery of the owned table.
	if out, err := exec.Command("nft", "add", "counter", "inet", netpolicy.Table, "unexpected").CombinedOutput(); err != nil {
		t.Fatalf("add unexpected counter: %v %s", err, out)
	}
	if _, err := netpolicy.Apply(ctx, c, p); err != nil {
		t.Fatal("rebuild table containing an unexpected object", err)
	}
	if handle := tableHandle(); handle == originalHandle {
		t.Fatalf("recovery kept the table with an unexpected object: %s", handle)
	}
}

func TestForeignKernelObjectsArePreserved(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, p := fixturePolicy(t)
	c := netpolicy.Config{Service: f.Service, SelfID: 1, Interface: "tam0"}
	if out, err := exec.Command("nft", "add", "table", "inet", netpolicy.Table, "{ comment \"foreign owner\"; }").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := netpolicy.Apply(context.Background(), c, p); !errors.Is(err, netpolicy.ErrConflict) {
		t.Fatal("foreign table was overwritten", err)
	}
	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	runIP(t, "link", "add", "physical", "type", "dummy")
	runIP(t, "link", "set", "physical", "up")
	runIP(t, "route", "add", f.Service.IPv4.String(), "dev", "physical")
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netpolicy.Configure(context.Background(), c, iface.Index); !errors.Is(err, netpolicy.ErrConflict) {
		t.Fatal("foreign mesh route was overwritten", err)
	}
	runIP(t, "route", "del", f.Service.IPv4.String(), "dev", "physical")
	table := strconv.Itoa(netpolicy.RouteTable)
	runIP(t, "route", "add", "192.0.2.0/24", "dev", "physical", "table", table)
	if err := netpolicy.Configure(t.Context(), c, iface.Index); !errors.Is(err, netpolicy.ErrConflict) || !strings.Contains(err.Error(), table) {
		t.Fatal("unexpected route in tam's table was accepted", err)
	}
	runIP(t, "route", "del", "192.0.2.0/24", "dev", "physical", "table", table)
	runIP(t, "rule", "add", "pref", "200", "fwmark", "0x746160/0xfffff0", "lookup", "main")
	err = netpolicy.Configure(t.Context(), c, iface.Index)
	if !errors.Is(err, netpolicy.ErrConflict) || !strings.Contains(err.Error(), "transport mark") {
		t.Fatal("overlapping routing mark was accepted", err)
	}
	if p := ctl.Classify(fmt.Errorf("configure mesh interface: %w", err)); p.Code != "kernel_conflict" ||
		!strings.Contains(p.Message, "IPv4") || !strings.Contains(p.Message, "200") || !strings.Contains(p.Message, "0xfffff0") {
		t.Fatal("control response omitted routing conflict details", p)
	}
	runIP(t, "rule", "del", "pref", "200", "fwmark", "0x746160/0xfffff0", "lookup", "main")
	runIP(t, "rule", "add", "pref", "3", "lookup", "main")
	if err := netpolicy.Configure(t.Context(), c, iface.Index); !errors.Is(err, netpolicy.ErrConflict) || !strings.Contains(err.Error(), "no room") {
		t.Fatal("early foreign rule was accepted", err)
	}
	runIP(t, "rule", "del", "pref", "3", "lookup", "main")
	runIP(t, "rule", "add", "pref", "50", "fwmark", "0x100/0xff00", "lookup", "main")
	if err := netpolicy.Configure(t.Context(), c, iface.Index); err != nil {
		t.Fatal("compatible early rule prevented configuration", err)
	}
	if err := netpolicy.CheckNetwork(t.Context(), c, iface.Index); err != nil {
		t.Fatal(err)
	}
}

func TestOpenTUNRejectsExistingInterface(t *testing.T) {
	if !isolated(t) {
		return
	}
	runIP(t, "tuntap", "add", "dev", "tam0", "mode", "tun")
	tun, err := linuxio.OpenTUN("tam0")
	if err == nil {
		tun.Close()
	}
	if !errors.Is(err, unix.EBUSY) {
		t.Fatalf("open TUN with an occupied name: %v", err)
	}
	offloadTun, _, err := linuxio.OpenTUNOffload("tam0")
	if err == nil {
		offloadTun.Close()
	}
	if !errors.Is(err, unix.EBUSY) {
		t.Fatalf("open offload TUN with an occupied name: %v", err)
	}
	runIP(t, "link", "show", "dev", "tam0")
}

func TestOpenTUNOffloadNegotiatesVNetHdr(t *testing.T) {
	if !isolated(t) {
		return
	}
	tun, offload, err := linuxio.OpenTUNOffload("tam0")
	if err != nil {
		t.Fatalf("OpenTUNOffload: %v", err)
	}
	defer tun.Close()
	if !offload {
		t.Log("kernel did not enable IFF_VNET_HDR offload; fell back to plain TUN")
		return
	}
	// Verify TUNGETVNETHDRSZ reports our configured 10-byte virtio_net_hdr.
	raw, err := tun.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var hdrSz int
	var ioctlErr error
	if err := raw.Control(func(fd uintptr) {
		hdrSz, ioctlErr = unix.IoctlGetInt(int(fd), unix.TUNGETVNETHDRSZ)
	}); err != nil {
		t.Fatal(err)
	}
	if ioctlErr != nil || hdrSz != linuxio.VirtioNetHdrSize {
		t.Fatalf("TUNGETVNETHDRSZ: got (%d, %v), want (%d, nil)", hdrSz, ioctlErr, linuxio.VirtioNetHdrSize)
	}
}

func TestSyncTUNQdiscFlushesDelayedQdiscAndTogglesHandle(t *testing.T) {
	if !isolated(t) {
		return
	}
	tun, err := linuxio.OpenTUN("tam0")
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	runIP(t, "link", "set", "dev", "tam0", "addrgenmode", "none")
	runIP(t, "addr", "add", "10.77.0.1/24", "dev", "tam0")
	runIP(t, "link", "set", "dev", "tam0", "up")
	iface, err := net.InterfaceByName("tam0")
	if err != nil {
		t.Fatal(err)
	}
	hasNetem := false
	if _, err := exec.LookPath("tc"); err == nil {
		if err := exec.Command("tc", "qdisc", "replace", "dev", "tam0", "root", "netem", "delay", "150ms").Run(); err == nil {
			hasNetem = true
		}
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(10, 77, 0, 2), Port: 9999})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if hasNetem {
		if _, err := conn.Write([]byte("delayed-in-netem")); err != nil {
			t.Fatal(err)
		}
	}
	if err := netpolicy.SyncTUNQdisc(t.Context(), iface.Index); err != nil {
		t.Fatalf("first SyncTUNQdisc: %v", err)
	}
	if hasNetem {
		// The delayed packet inside netem must have been discarded by qdisc_reset
		// and must not appear in tam0 after the 150ms delay window passes.
		time.Sleep(220 * time.Millisecond)
		var buf [256]byte
		_ = tun.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
		if n, err := tun.Read(buf[:]); err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("delayed packet leaked past SyncTUNQdisc: n=%d err=%v raw=%x", n, err, buf[:n])
		}
		_ = tun.SetReadDeadline(time.Time{})
	}
	if _, err := exec.LookPath("tc"); err == nil {
		out1, err := exec.Command("tc", "qdisc", "show", "dev", "tam0").CombinedOutput()
		if err != nil || !strings.Contains(string(out1), "pfifo 1:") {
			t.Fatalf("expected pfifo handle 1: after first SyncTUNQdisc, got err=%v out=%s", err, out1)
		}
	}
	// A second SyncTUNQdisc must toggle the root pfifo handle cleanly without
	// dropping the interface or breaking subsequent traffic.
	if err := netpolicy.SyncTUNQdisc(t.Context(), iface.Index); err != nil {
		t.Fatalf("second SyncTUNQdisc: %v", err)
	}
	if _, err := exec.LookPath("tc"); err == nil {
		out2, err := exec.Command("tc", "qdisc", "show", "dev", "tam0").CombinedOutput()
		if err != nil || !strings.Contains(string(out2), "pfifo 2:") {
			t.Fatalf("expected pfifo handle 2: after second SyncTUNQdisc, got err=%v out=%s", err, out2)
		}
	}
	if _, err := conn.Write([]byte("after-sync")); err != nil {
		t.Fatal(err)
	}
	var buf [256]byte
	_ = tun.SetReadDeadline(time.Now().Add(time.Second))
	n, err := tun.Read(buf[:])
	if err != nil || n == 0 {
		t.Fatalf("traffic after SyncTUNQdisc failed: n=%d err=%v", n, err)
	}
}
