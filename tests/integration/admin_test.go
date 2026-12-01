//go:build linux && integration

package integration

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"testing"
	"time"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestRosterSigningReservation(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{204}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{
			Name: "udp", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))},
		}}
	}
	limits := roster.DefaultLimits()
	raw1, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	doc1, err := roster.ParseDocument(raw1, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := f.Publish(2, []roster.Revision{doc1.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw1)
	ready := func(version uint64) func(*ctl.Status) bool {
		return func(s *ctl.Status) bool { return s.DataReady && s.Accepted.Version == version && !s.PolicyPending }
	}
	for i, h := range hosts {
		h.start(t, i+1)
		waitStatus(t, h, ready(1))
	}
	wantCLI(t, hosts[0], 0, nil, "ping", f.Source.Nodes[1].Name, "--count", "1")
	rename := func(_ *roster.Service, source *roster.Source) (bool, error) {
		source.Nodes[0].Name = "edited"
		return true, nil
	}
	socket := hosts[0].socket
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	reply, err := ctl.Edit(ctx, socket, f.Service.NetPublic, func(base roster.Revision, snapshot io.ReaderAt, size int64) ([]byte, error) {
		if base != doc1.Revision() {
			t.Fatalf("reserved wrong base: %v", base)
		}
		busy, err := ctl.Edit(ctx, socket, f.Service.NetPublic, func(roster.Revision, io.ReaderAt, int64) ([]byte, error) {
			return nil, errors.New("second reservation received a snapshot")
		})
		if err != nil || busy.Error == nil || busy.Error.Code != "busy" {
			t.Fatalf("second reservation: %+v, %v", busy, err)
		}
		wantCLI(t, hosts[1], 0, makeImport(f.Service.NetPublic, raw2), "roster", "import")
		waitStatus(t, hosts[0], ready(2))
		return admin.SignEdit(roster.LocalNetworkKey{Network: f.Keys}, f.Service, base, snapshot, size, rename, rand.Reader)
	})
	if err != nil || reply.Error == nil || reply.Error.Code != "base_changed" {
		t.Fatalf("stale publication: %+v, %v", reply, err)
	}
	waitStatus(t, hosts[0], ready(2))
	reply, err = ctl.Edit(ctx, socket, f.Service.NetPublic, func(base roster.Revision, snapshot io.ReaderAt, size int64) ([]byte, error) {
		if base.Version != 2 {
			t.Fatalf("reserved wrong version after stale edit: %v", base.Version)
		}
		return admin.SignEdit(roster.LocalNetworkKey{Network: f.Keys}, f.Service, base, snapshot, size, rename, rand.Reader)
	})
	if err != nil || reply.Error != nil || reply.Revision == nil || reply.Revision.Version != 3 {
		t.Fatalf("publish on new base: %+v, %v", reply, err)
	}
	for _, h := range hosts {
		status := waitStatus(t, h, ready(3))
		if status.Accepted.Hash != reply.Revision.Hash {
			t.Fatalf("accepted the wrong revision: %+v", status.Accepted)
		}
	}

	branch, err := f.Publish(2, []roster.Revision{doc1.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	other, err := roster.ParseDocument(branch, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	wantCLI(t, hosts[0], ctl.ExitDenied, makeImport(f.Service.NetPublic, branch), "roster", "import")
	conflict := waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.DataReady && len(s.Branches) == 1 })
	if conflict.Accepted.Hash != reply.Revision.Hash || conflict.Branches[0].Version != 2 {
		t.Fatalf("conflict replaced the installed revision: %+v", conflict)
	}
	blocked, err := ctl.Edit(ctx, socket, f.Service.NetPublic, func(roster.Revision, io.ReaderAt, int64) ([]byte, error) {
		t.Error("a signing reservation opened during a conflict")
		return nil, nil
	})
	if err != nil || blocked.Error == nil || blocked.Error.Code != "roster_conflict" {
		t.Fatalf("signing during conflict: %+v, %v", blocked, err)
	}
	var accepted roster.Revision
	view, err := ctl.Snapshot(ctx, socket, func(base roster.Revision, _ io.ReaderAt, _ int64) error {
		accepted = base
		return nil
	})
	if err != nil || view.Error != nil || accepted.Version != 3 {
		t.Fatalf("read-only snapshot during conflict: %+v, %v", view, err)
	}
	late, err := f.Publish(2, []roster.Revision{doc1.Revision()}, limits)
	if err != nil {
		t.Fatal(err)
	}
	lateDoc, err := roster.ParseDocument(late, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := ctl.Resolve(ctx, socket, f.Service.NetPublic, func(roster.Revision, io.ReaderAt, int64) error { return nil },
		func(_ roster.Revision, parents []roster.Revision) ([]byte, error) {
			wantCLI(t, hosts[0], ctl.ExitDenied, makeImport(f.Service.NetPublic, late), "roster", "import")
			waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.DataReady && len(s.Branches) == 2 })
			return f.Publish(4, parents, limits)
		})
	if err != nil || stale.Error == nil || stale.Error.Code != "base_changed" {
		t.Fatalf("resolution ignored a newly detected branch: %+v, %v", stale, err)
	}
	parents := []roster.Revision{other.Revision(), lateDoc.Revision(), accepted}
	slices.SortFunc(parents, roster.CompareRevision)
	merge, err := f.Publish(4, parents, limits)
	if err != nil {
		t.Fatal(err)
	}
	wantCLI(t, hosts[0], 0, makeImport(f.Service.NetPublic, merge), "roster", "import")
	for _, h := range hosts {
		if status := waitStatus(t, h, ready(4)); len(status.Branches) != 0 {
			t.Fatal("a complete merge left the conflict active")
		}
	}
}
