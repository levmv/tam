package sim

import (
	"net/netip"
	"testing"

	"tam/internal/node"
)

var (
	addressA6 = netip.MustParseAddrPort("[2001:db8::1]:1234")
	addressB6 = netip.MustParseAddrPort("[2001:db8::2]:1234")
)

func TestUDPProfilesSelectMatchingFamilyAndPreserveListener(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB6, true)
	for _, binding := range []struct {
		id   HostID
		addr netip.AddrPort
	}{{a, addressA6}, {b, addressB}} {
		if err := w.Bind(binding.id, binding.addr); err != nil {
			t.Fatal(err)
		}
	}
	// A mapped IPv4 destination uses the IPv4 listener, never the IPv6 one.
	mapped := netip.AddrPortFrom(netip.AddrFrom16(addressB.Addr().As16()), addressB.Port())
	emit(t, w, a, mapped, 4, false)
	emit(t, w, a, addressB6, 6, false)
	run(t, w, 2)
	for _, pair := range []struct {
		id            HostID
		source, local [2]netip.AddrPort
	}{{a, [2]netip.AddrPort{addressB, addressB6}, [2]netip.AddrPort{addressA, addressA6}},
		{b, [2]netip.AddrPort{addressA, addressA6}, [2]netip.AddrPort{addressB, addressB6}}} {
		events := w.Engine(pair.id).(*probe).events
		if len(events) != 2 {
			t.Fatalf("host %d: missing dual-family exchange", pair.id)
		}
		for i, event := range events {
			if event.kind != node.ReceiveUDP || event.source != pair.source[i] || event.local != pair.local[i] || event.value != []byte{4, 6}[i] {
				t.Fatalf("host %d: incorrect listener/source: %+v", pair.id, event)
			}
		}
	}
	// Both listeners are restored by restart, with a fresh process instance.
	if err := w.Crash(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Restart(b); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 4, false)
	emit(t, w, a, addressB6, 6, false)
	run(t, w, 4)
	if len(w.Engine(b).(*probe).events) != 2 {
		t.Fatal("restart did not restore both UDP listeners")
	}
}

func TestUDPRejectsUnavailableSourceFamily(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a := addProbe(t, w, addressA, false)
	b := addProbe(t, w, addressB6, false)
	emit(t, w, a, addressB6, 1, true)
	run(t, w, 0)
	if err := w.Bind(a, addressA6); err != nil {
		t.Fatal(err)
	}
	// Explicitly choosing the IPv4 profile must not silently switch profiles.
	emitFrom(t, w, a, addressA, addressB6, 2, true)
	run(t, w, 1)
	events := w.Engine(a).(*probe).events
	if len(events) != 2 || len(w.Engine(b).(*probe).events) != 0 {
		t.Fatal("a datagram crossed mismatched UDP families")
	}
	for _, event := range events {
		if event.kind != node.SendDone || event.err != ErrAction || event.at != 0 {
			t.Fatal("invalid UDP source did not complete with a local write error")
		}
	}
}

func TestRebindKeepsSentSourceAndChangesCurrentDestination(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	newA := netip.MustParseAddrPort("192.0.2.33:2222")
	if err := w.SetPath(addressA, addressB, Path{MinDelay: 10, MaxDelay: 10}); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 1, false)
	run(t, w, 0)
	if err := w.Rebind(a, newA); err != nil {
		t.Fatal(err)
	}
	emit(t, w, b, addressA, 2, false)
	emit(t, w, b, newA, 3, false)
	run(t, w, 10)
	if events := w.Engine(a).(*probe).events; len(events) != 1 || events[0].local != newA || events[0].value != 3 {
		t.Fatal("rebinding left the old destination active")
	}
	if events := w.Engine(b).(*probe).events; len(events) != 1 || events[0].source != addressA || events[0].value != 1 {
		t.Fatal("rebinding rewrote the source of an already-sent datagram")
	}
}

func TestListenerConflictsDoNotPartiallyBind(t *testing.T) {
	w := testWorld(t, 1, Options{})
	a := addProbe(t, w, addressA, false)
	if err := w.Bind(a, addressA6); err != nil {
		t.Fatal(err)
	}
	for _, address := range []netip.AddrPort{addressB, addressB6, {}} {
		if err := w.Bind(a, address); err != ErrHost {
			t.Fatal("an extra or invalid listener was accepted")
		}
	}
	if err := w.Rebind(a, addressB6); err != ErrHost {
		t.Fatal("rebind created two listeners for one family")
	}
	if err := w.Crash(a); err != nil {
		t.Fatal(err)
	}
	b := addProbe(t, w, addressA6, false)
	if err := w.Restart(a); err != ErrHost || w.listeners[addressA] != 0 {
		t.Fatal("restart partially rebound listeners despite a conflict")
	}
	if err := w.Crash(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Restart(a); err != nil {
		t.Fatal(err)
	}
}

func TestNATRebindAndCrashPreserveOtherListeners(t *testing.T) {
	w := testWorld(t, 12, Options{})
	a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
	public := netip.MustParseAddrPort("203.0.113.9:9999")
	if err := w.SetNAT(a, addressA, public); err != nil {
		t.Fatal(err)
	}
	// The former exposed address is free for another simulated host.
	other := addProbe(t, w, addressA, false)
	emit(t, w, a, addressB, 1, false)
	run(t, w, 1)
	if events := w.Engine(b).(*probe).events; len(events) != 1 || events[0].source != public {
		t.Fatal("NAT did not translate the source")
	}
	moved := netip.MustParseAddrPort("192.0.2.17:7777")
	if err := w.Rebind(a, moved); err != nil {
		t.Fatal(err)
	}
	emit(t, w, a, addressB, 2, false)
	emit(t, w, b, moved, 3, false)
	emit(t, w, b, public, 4, false)
	emit(t, w, b, addressA, 5, false)
	run(t, w, 2)
	if events := w.Engine(b).(*probe).events; len(events) != 2 || events[1].source != moved {
		t.Fatal("rebind retained an obsolete NAT mapping")
	}
	if events := w.Engine(a).(*probe).events; len(events) != 2 || events[1].value != 3 || events[1].local != moved {
		t.Fatal("rebind left an obsolete exposed listener")
	}
	if err := w.Crash(a); err != nil {
		t.Fatal(err)
	}
	emit(t, w, b, addressA, 6, false)
	run(t, w, 3)
	if events := w.Engine(other).(*probe).events; len(events) != 2 || events[0].value != 5 || events[1].value != 6 {
		t.Fatal("NAT cleanup removed another host's listener")
	}
}

func TestNATPrivateAddressReuseDoesNotPreventRestartOrStealListener(t *testing.T) {
	for _, change := range []string{"unmap", "restart"} {
		t.Run(change, func(t *testing.T) {
			w := testWorld(t, 13, Options{})
			a, b := addProbe(t, w, addressA, false), addProbe(t, w, addressB, false)
			public := netip.MustParseAddrPort("203.0.113.17:9999")
			if err := w.SetNAT(a, addressA, public); err != nil {
				t.Fatal(err)
			}
			other := addProbe(t, w, addressA, false)
			if change == "unmap" {
				if err := w.SetNAT(a, addressA, netip.AddrPort{}); err != ErrConfig {
					t.Error("removing NAT stole an occupied exposed address", err)
				}
				if w.listeners[addressA] != other || w.listeners[public] != a {
					t.Fatal("failed NAT change mutated listener ownership")
				}
				return
			}
			if err := w.Crash(a); err != nil {
				t.Fatal(err)
			}
			if err := w.Restart(a); err != nil {
				t.Fatal("private address reuse prevented NAT restart", err)
			}
			emit(t, w, a, addressB, 7, false)
			emit(t, w, b, addressA, 8, false)
			run(t, w, 1)
			if events := w.Engine(b).(*probe).events; len(events) != 1 || events[0].source != public {
				t.Fatal("NAT restart did not restore the public mapping")
			}
			if events := w.Engine(other).(*probe).events; len(events) != 1 || events[0].value != 8 {
				t.Fatal("NAT restart took another host's exposed address")
			}
		})
	}
}
