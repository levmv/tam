package sim

import (
	"errors"
	"net/netip"
	"testing"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
	"tam/internal/testnet"
	"tam/internal/wire"
)

type rosterWorld struct {
	w       *World
	f       *testnet.Network
	hosts   []HostID
	initial roster.Revision
}

func newRosterWorld(t testing.TB, count int) rosterWorld {
	t.Helper()
	return newRosterWorldWith(t, count, nil)
}

func newRosterWorldWith(t testing.TB, count int, configure func(*testnet.Network), factories ...Factory) rosterWorld {
	t.Helper()
	return startRosterWorldWith(t, count, node.Second, configure, factories...)
}

func startRosterWorldWith(t testing.TB, count int, startup node.Time, configure func(*testnet.Network), factories ...Factory) rosterWorld {
	t.Helper()
	f, err := testnet.New([32]byte{89}, count, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	for i := range f.Source.Nodes {
		n := &f.Source.Nodes[i]
		n.Functions.Relay = true
		n.Endpoints = []roster.Endpoint{{Name: "udp4", Profile: roster.UDP, Listen: netip.MustParseAddrPort("0.0.0.0:7777"), Addresses: []netip.AddrPort{sessionAddress(i)}}}
	}
	if configure != nil {
		configure(f)
	}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	w := testWorld(t, 409, Options{MaxTrace: 1_000_000})
	s := rosterWorld{w: w, f: f, initial: doc.Revision()}
	for i, key := range f.Nodes {
		setup := RosterHost{Keys: key, Config: node.RosterConfig{Pins: f.Service, Limits: roster.DefaultLimits()}, Initial: raw}
		if i < len(factories) {
			setup.Factory = factories[i]
		}
		h, err := w.AddRoster(sessionAddress(i), setup)
		if err != nil {
			t.Fatal(err)
		}
		s.hosts = append(s.hosts, h)
	}
	if err := w.RunUntil(startup); err != nil {
		t.Fatal(err)
	}
	for _, h := range s.hosts {
		status := w.Engine(h).(*node.Node).Status()
		if status.Accepted != s.initial || !status.DataReady {
			t.Fatalf("startup: %+v", status)
		}
	}
	return s
}

func (s rosterWorld) publish(t testing.TB, version uint64, parent roster.Revision) ([]byte, roster.Revision) {
	t.Helper()
	raw, err := s.f.Publish(version, []roster.Revision{parent}, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := roster.ParseDocument(raw, s.f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return raw, doc.Revision()
}

func TestRosterUnchangedRightsSpreadWithoutApply(t *testing.T) {
	s := newRosterWorld(t, 3)
	s.f.Source.Nodes[0].Name = "renamed"
	raw, rev := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	if err := s.w.RunUntil(10 * node.Second); err != nil {
		t.Fatal(err)
	}
	for _, h := range s.hosts {
		status := s.w.Engine(h).(*node.Node).Status()
		if status.Accepted != rev || status.PolicyPending || !status.DataReady {
			t.Fatalf("host %d: %+v", h, status)
		}
		if got := s.w.get(h).policyWrites; got != 1 {
			t.Fatalf("host %d: unchanged policy applied %d times", h, got)
		}
		if got := s.w.Store(h).Load(); got.Target != rev || got.PolicyPending {
			t.Fatalf("host %d: durable %+v", h, got)
		}
	}
}

func (s rosterWorld) status(index int) node.Status {
	return s.w.Engine(s.hosts[index]).(*node.Node).Status()
}

func (s rosterWorld) run(t testing.TB, until node.Time) {
	t.Helper()
	if err := s.w.RunUntil(until); err != nil {
		t.Fatal(err)
	}
}

func (s rosterWorld) restrict() {
	s.f.Source.Rules[0].Rights = roster.Rights{TCP: []roster.Interval{{22, 22}}}
}

func (s rosterWorld) sendData(t testing.TB, from int) {
	t.Helper()
	if err := s.w.InjectTun(s.hosts[from], meshPacket(t, s.f.Service, uint8(from+1), uint8(2-from), 64, false)); err != nil {
		t.Fatal(err)
	}
}

func TestRosterFastSaveKeepsDataAndOldAcceptanceUntilAcknowledged(t *testing.T) {
	s := newRosterWorld(t, 2)
	s.sendData(t, 0)
	s.run(t, 2*node.Second)
	s.w.ClearCaptures(s.hosts[1])
	s.f.Source.Nodes[0].Name = "renamed"
	raw, rev := s.publish(t, 2, s.initial)
	if err := s.w.PlanStorage(s.hosts[0], StoragePlan{CompletionDelay: 3 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 3*node.Second)
	if status := s.status(0); !status.DataReady || status.Accepted != s.initial || status.PolicyPending {
		t.Fatalf("waiting fast save: %+v", status)
	}
	if result, err := s.w.get(s.hosts[0]).worker.Do(rostersync.Request{Kind: rostersync.ReadChunk, Revision: s.initial, Object: wire.RosterDocument}); err != nil || len(result.Data) == 0 {
		t.Fatal("advertised old document disappeared before replacement acknowledgment", err)
	}
	s.sendData(t, 0)
	s.run(t, 4*node.Second)
	if len(s.w.Tun(s.hosts[1])) != 1 {
		t.Fatal("fast save paused DATA")
	}
	s.run(t, 6*node.Second)
	if s.status(0).Accepted != rev || s.w.get(s.hosts[0]).policyWrites != 1 {
		t.Fatal("fast save did not finish without ApplyPolicy", s.status(0))
	}
}

func TestRosterPolicyBarrierCoversQueuedTunAndDurableMarker(t *testing.T) {
	s := newRosterWorld(t, 2)
	s.sendData(t, 1)
	s.run(t, 2*node.Second)
	s.w.ClearCaptures(s.hosts[0])
	if err := s.w.PlanTun(s.hosts[0], TunPlan{Delay: 5 * node.Second}); err != nil {
		t.Fatal(err)
	}
	s.sendData(t, 1)
	s.run(t, 3*node.Second)
	s.restrict()
	raw, rev := s.publish(t, 2, s.initial)
	if err := s.w.PlanPolicy(s.hosts[0], PolicyPlan{CompletionDelay: 2 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if err := s.w.PlanStorage(s.hosts[0], StoragePlan{}, StoragePlan{CompletionDelay: 2 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 4*node.Second)
	if st := s.status(0); st.DataReady || !st.PolicyPending || st.Target != rev || st.Accepted != s.initial {
		t.Fatalf("waiting policy: %+v", st)
	}
	s.sendData(t, 0)
	s.run(t, 6*node.Second)
	if st := s.status(0); st.DataReady || !st.PolicyPending || st.Counters.PolicyPaused == 0 {
		t.Fatalf("waiting marker acknowledgement: %+v", st)
	}
	s.run(t, 9*node.Second)
	if len(s.w.Tun(s.hosts[0])) != 0 {
		t.Fatal("pre-barrier queued packet reached TUN after policy completion")
	}
	if st := s.status(0); !st.DataReady || st.PolicyPending || st.Accepted != rev {
		t.Fatalf("finished: %+v", st)
	}
}

func TestRosterPolicyFailureRetriesAndNewGoalWaits(t *testing.T) {
	s := newRosterWorld(t, 2)
	s.restrict()
	raw, rev := s.publish(t, 2, s.initial)
	failure := errors.New("injected policy failure")
	if err := s.w.PlanPolicy(s.hosts[0], PolicyPlan{Err: failure}, PolicyPlan{CompletionDelay: 4 * node.Second}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, node.Second*3/2)
	if st := s.status(0); st.DataReady || st.PolicyErr != failure || !st.PolicyPending {
		t.Fatalf("failed policy: %+v", st)
	}
	// A later regrant cannot cancel the revocation already being applied.
	s.f.Source.Rules[0].Rights = roster.Rights{TCP: []roster.Interval{{1, 65535}}, UDP: []roster.Interval{{1, 65535}}, Echo: true, Lan: true}
	raw3, rev3 := s.publish(t, 3, rev)
	if _, err := s.w.ImportRoster(s.hosts[0], raw3); err != nil {
		t.Fatal(err)
	}
	s.run(t, 5*node.Second)
	if st := s.status(0); st.Target != rev || st.Accepted != s.initial || st.DataReady {
		t.Fatalf("new target bypassed old barrier: %+v", st)
	}
	s.run(t, 9*node.Second)
	if st := s.status(0); st.Target != rev3 || st.Accepted != rev3 || !st.DataReady || st.PolicyErr != nil {
		t.Fatalf("serialized retry: %+v", st)
	}
	if got := s.w.get(s.hosts[0]).policyWrites; got != 4 {
		t.Fatalf("startup, failed revoke, revoke retry and regrant: got %d applications", got)
	}
}

func TestRosterCrashWithPendingMarkerResetsConnections(t *testing.T) {
	for _, afterApply := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-policy-done", true: "before-marker-clear"}[afterApply], func(t *testing.T) {
			s := newRosterWorld(t, 2)
			s.restrict()
			raw, rev := s.publish(t, 2, s.initial)
			if afterApply {
				if err := s.w.PlanStorage(s.hosts[0], StoragePlan{}, StoragePlan{Delay: node.Never}); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := s.w.PlanPolicy(s.hosts[0], PolicyPlan{CompletionDelay: node.Never}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
				t.Fatal(err)
			}
			s.run(t, 2*node.Second)
			if st := s.w.Store(s.hosts[0]).Load(); st.Target != rev || !st.PolicyPending {
				t.Fatalf("durable target: %+v", st)
			}
			if err := s.w.Crash(s.hosts[0]); err != nil {
				t.Fatal(err)
			}
			if err := s.w.Restart(s.hosts[0]); err != nil {
				t.Fatal(err)
			}
			s.run(t, 3*node.Second)
			if st := s.status(0); st.Accepted != rev || !st.DataReady || st.PolicyPending || st.BootEpoch != 2 {
				t.Fatalf("recovery: %+v", st)
			}
			if got := s.w.get(s.hosts[0]).policyResets; got != 1 {
				t.Fatalf("recovery resets: %d", got)
			}
			if err := s.w.Crash(s.hosts[0]); err != nil {
				t.Fatal(err)
			}
			if err := s.w.Restart(s.hosts[0]); err != nil {
				t.Fatal(err)
			}
			s.run(t, 4*node.Second)
			if got := s.w.get(s.hosts[0]).policyResets; got != 1 {
				t.Fatal("clean restart reset connections")
			}
		})
	}
}

func TestRosterMissedRevisionsFetchSignedHistory(t *testing.T) {
	s := newRosterWorld(t, 2)
	// The receiver remains on genesis while the publisher advances twice.
	for _, path := range [][2]netip.AddrPort{{sessionAddress(0), sessionAddress(1)}, {sessionAddress(1), sessionAddress(0)}} {
		if err := s.w.SetPath(path[0], path[1], Path{LossPermille: 1000}); err != nil {
			t.Fatal(err)
		}
	}
	s.f.Source.Nodes[0].Name = "first"
	raw2, rev2 := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw2); err != nil {
		t.Fatal(err)
	}
	s.run(t, 2*node.Second)
	s.f.Source.Nodes[0].Name = "second"
	raw3, rev3 := s.publish(t, 3, rev2)
	if _, err := s.w.ImportRoster(s.hosts[0], raw3); err != nil {
		t.Fatal(err)
	}
	s.run(t, 3*node.Second)
	for _, path := range [][2]netip.AddrPort{{sessionAddress(0), sessionAddress(1)}, {sessionAddress(1), sessionAddress(0)}} {
		if err := s.w.SetPath(path[0], path[1], Path{MinDelay: node.Second / 20, MaxDelay: node.Second * 6 / 100, LossPermille: 100, DuplicatePermille: 100}); err != nil {
			t.Fatal(err)
		}
	}
	s.run(t, 60*node.Second)
	if st := s.status(1); st.Accepted != rev3 || !st.DataReady {
		t.Fatalf("history catch-up: %+v", st)
	}
	if _, err := s.w.Store(s.hosts[1]).backend.Header(rev2); err != nil {
		t.Fatal("intermediate header not durable", err)
	}
}

func TestRosterSelfRevocationAndReadmissionStartsNewEpoch(t *testing.T) {
	s := newRosterWorld(t, 2)
	source, service := s.f.Source, s.f.Service
	s.f.Source.Nodes = s.f.Source.Nodes[1:]
	s.f.Source.Groups = append([]roster.Group(nil), s.f.Source.Groups...)
	s.f.Source.Groups[1].Members = nil
	s.f.Service.Members = s.f.Service.Members[1:]
	raw, revoked := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 2*node.Second)
	if st := s.status(0); st.Accepted != revoked || st.DataReady || st.PolicyPending || st.ViewErr == nil || st.Links != 0 || st.E2ESessions != 0 {
		t.Fatalf("self-revocation: %+v", st)
	}
	s.f.Source, s.f.Service = source, service
	raw, readmitted := s.publish(t, 3, revoked)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 3*node.Second)
	if st := s.status(0); st.Accepted != readmitted || !st.DataReady || st.BootEpoch != 2 || st.ViewErr != nil {
		t.Fatalf("readmission: %+v", st)
	}
	if st := s.w.Store(s.hosts[0]).Load(); st.BootEpoch != 2 || st.Target != readmitted || st.PolicyPending {
		t.Fatalf("readmission durability: %+v", st)
	}
}

func TestRosterRevocationCancelsHandshakeQueueAndLateSend(t *testing.T) {
	s := newRosterWorld(t, 2)
	if err := s.w.SetPath(sessionAddress(1), sessionAddress(0), Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	plans := make([]SendPlan, 16)
	for i := range plans {
		plans[i].CompletionDelay = 5 * node.Second
	}
	if err := s.w.PlanSend(s.hosts[0], plans...); err != nil {
		t.Fatal(err)
	}
	s.sendData(t, 0)
	s.run(t, node.Second*3/2)
	engine := s.w.Engine(s.hosts[0]).(*node.Node)
	if e := engine.E2E(2); !e.Pending || e.QueuedPackets == 0 {
		t.Fatalf("no pending handshake to revoke: %+v", e)
	}
	if s.w.get(s.hosts[0]).counts[node.SendOperation] == 0 {
		t.Fatal("no delayed send completion to revoke")
	}
	s.f.Source.Rules = nil
	for i := range s.f.Source.Nodes {
		s.f.Source.Nodes[i].ConnectRelays = roster.RelaySelection{}
		s.f.Source.Nodes[i].Functions.Relay = false
	}
	raw, rev := s.publish(t, 2, s.initial)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 2*node.Second)
	if st := s.status(0); st.Accepted != rev || st.PendingE2E != 0 || st.QueuedPackets != 0 || st.Links != 0 {
		t.Fatalf("revocation retained state: %+v", st)
	}
	s.run(t, 8*node.Second)
	if e := engine.E2E(2); e.Pending || e.Index != 0 || e.PeerEpoch != 0 {
		t.Fatalf("late operation revived admission or freshness: %+v", e)
	}
	if st := s.status(0); st.Pending != 0 || st.Counters.IgnoredCompletion == 0 {
		t.Fatalf("late send bookkeeping: %+v", st)
	}
}

func TestRosterBadOwnViewCommitsBlockingTargetAndCorrectedDescendant(t *testing.T) {
	s := newRosterWorld(t, 2)
	raw, _ := s.publish(t, 2, s.initial)
	d, err := roster.ParseDocument(raw, s.f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	body := roster.Body{Service: d.Service()}
	section, err := d.ReadSection(0, roster.SourceSection)
	if err != nil {
		t.Fatal(err)
	}
	body.Sections = append(body.Sections, section)
	for _, member := range d.Service().Members {
		section, err := d.ReadSection(member.NodeID, roster.NodeViewSection)
		if err != nil {
			t.Fatal(err)
		}
		if member.NodeID == 1 {
			section.Ciphertext[0] ^= 1
		}
		body.Sections = append(body.Sections, section)
	}
	bad, err := roster.SignDocument(s.f.Keys, 2, []roster.Revision{s.initial}, body, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := s.w.ImportRoster(s.hosts[0], bad)
	if err != nil {
		t.Fatal(err)
	}
	s.run(t, 2*node.Second)
	if st := s.status(0); st.Accepted != blocked || st.Target != blocked || st.PolicyPending || st.DataReady || st.ViewErr == nil || st.Links != 0 {
		t.Fatalf("bad mandatory view: %+v", st)
	}
	if target := s.w.get(s.hosts[0]).policyApplied; target != nil {
		t.Fatal("adapter received old rights instead of blocking policy")
	}
	if err := s.w.Crash(s.hosts[0]); err != nil {
		t.Fatal(err)
	}
	if err := s.w.Restart(s.hosts[0]); err != nil {
		t.Fatal(err)
	}
	s.run(t, 3*node.Second)
	if st := s.status(0); st.DataReady || st.ViewErr == nil || st.PolicyPending {
		t.Fatalf("restart lost the blocking policy: %+v", st)
	}
	raw, fixed := s.publish(t, 3, blocked)
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 4*node.Second)
	if st := s.status(0); st.Accepted != fixed || !st.DataReady || st.ViewErr != nil || st.BootEpoch != 3 {
		t.Fatalf("corrected descendant after cold blocking state: %+v", st)
	}
}

func TestRosterStorageFailureDoesNotAcceptOrLoseRetryTarget(t *testing.T) {
	for _, fast := range []bool{false, true} {
		t.Run(map[bool]string{false: "kernel-change", true: "same-rights"}[fast], func(t *testing.T) {
			s := newRosterWorld(t, 2)
			if fast {
				s.f.Source.Nodes[0].Name = "renamed"
			} else {
				s.restrict()
			}
			raw, rev := s.publish(t, 2, s.initial)
			if err := s.w.PlanStorage(s.hosts[0], StoragePlan{Outcome: Incomplete}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
				t.Fatal(err)
			}
			s.run(t, node.Second*3/2)
			if st := s.status(0); st.Accepted != s.initial || st.PolicyErr == nil || st.DataReady != fast {
				t.Fatalf("failed save: %+v", st)
			}
			s.run(t, 4*node.Second)
			if st := s.status(0); st.Accepted != rev || !st.DataReady || st.PolicyPending || st.PolicyErr != nil {
				t.Fatalf("failed save retry: %+v", st)
			}
		})
	}
}

func TestRosterDuplicateImportReleasesUnclaimedStagingPin(t *testing.T) {
	s := newRosterWorld(t, 2)
	s.f.Source.Nodes[0].Name = "renamed"
	raw, rev := s.publish(t, 2, s.initial)
	if err := s.w.SetPath(sessionAddress(0), sessionAddress(1), Path{MinDelay: node.Second, MaxDelay: node.Second}); err != nil {
		t.Fatal(err)
	}
	if err := s.w.SetPath(sessionAddress(1), sessionAddress(0), Path{LossPermille: 1000}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, node.Second*5/2)
	openFiles := s.w.get(s.hosts[1]).store.fs.OpenFiles()
	if _, err := s.w.ImportRoster(s.hosts[1], raw); err != nil {
		t.Fatal(err)
	}
	s.run(t, 3*node.Second)
	h := s.w.get(s.hosts[1])
	responses := s.w.Responses(s.hosts[1])
	if len(responses) != 1 || responses[0].Err != node.ErrBusy || len(h.imports) != 0 || h.store.fs.OpenFiles() != openFiles {
		t.Fatalf("unclaimed import retained its staging file: responses=%+v pins=%d files=%d", responses, len(h.imports), h.store.fs.OpenFiles())
	}
	if err := s.w.SetPath(sessionAddress(1), sessionAddress(0), Path{}); err != nil {
		t.Fatal(err)
	}
	s.run(t, 9*node.Second)
	if st := s.status(1); st.Accepted != rev {
		t.Fatalf("duplicate import damaged network assembly: %+v", st)
	}
}

func TestRosterUnrelatedControlReplyCannotReleaseImport(t *testing.T) {
	for _, controlID := range []uint64{0, 1} {
		s := newRosterWorld(t, 2)
		s.f.Source.Nodes[0].Name = "renamed"
		raw, rev := s.publish(t, 2, s.initial)
		if err := s.w.Control(s.hosts[0], node.Control{ID: controlID, Kind: node.ControlConnect, Peer: 254}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.w.ImportRoster(s.hosts[0], raw); err != nil {
			t.Fatal(err)
		}
		s.run(t, 3*node.Second)
		if st := s.status(0); st.Accepted != rev || !st.DataReady || st.RosterErr != nil {
			t.Fatalf("control ID %d interrupted import: %+v", controlID, st)
		}
		if len(s.w.get(s.hosts[0]).imports) != 0 {
			t.Fatal("completed import retained its staging pin")
		}
	}
}

func TestRosterFailedHostStartClosesLoadedSnapshot(t *testing.T) {
	f, err := testnet.New([32]byte{99}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	store := newStore(node.LoadedState{}, f.Service.NetPublic, roster.DefaultLimits())
	defer func() {
		_ = store.backend.Close()
		if store.fs.OpenFiles() != 0 {
			t.Error("failed host leaked descriptors", store.fs.OpenFiles())
		}
	}()
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Stage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.backend.Save(storage.State{Target: snapshot.Document().Revision()}); err != nil {
		_ = snapshot.Close()
		t.Fatal(err)
	}
	if err := snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	w := testWorld(t, 99, Options{})
	_, err = w.add(sessionAddress(0), store, f.Nodes[0], &node.RosterConfig{Pins: f.Service, Limits: roster.DefaultLimits()}, func(node.Env, node.LoadedState) node.Engine { return nil })
	if err != ErrConfig || store.fs.OpenFiles() != 1 {
		t.Fatal("failed engine factory retained its serving snapshot", err, store.fs.OpenFiles())
	}
}
