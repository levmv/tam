package sim

import (
	"testing"

	"tam/internal/node"
)

func TestUDPProbeQualityProfile(t *testing.T) {
	s := newSessionWorld(t, 910, false)
	a, b := sessionAddress(0), sessionAddress(1)
	clean := Path{MinDelay: 10 * node.Second / 1000, MaxDelay: 160 * node.Second / 1000, DuplicatePermille: 200}
	if err := s.world.SetPath(a, b, clean); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetPath(b, a, clean); err != nil {
		t.Fatal(err)
	}
	const step = node.Second / 20
	var firstBad, recovered node.Time
	minRTT, maxRTT := node.Never, node.Time(0)
	for at := node.Time(0); at <= 17*node.Second; at += step {
		if at == 5*node.Second {
			lossy := clean
			lossy.LossPermille = 500
			if err := s.world.SetPath(a, b, lossy); err != nil {
				t.Fatal(err)
			}
		}
		if at == 12*node.Second {
			if err := s.world.SetPath(a, b, clean); err != nil {
				t.Fatal(err)
			}
		}
		if at%(5*step) == 0 {
			for i := range 2 {
				if err := s.world.Control(s.hosts[i], node.Control{Kind: node.ControlConnect, Peer: uint8(2 - i)}); err != nil {
					t.Fatal(err)
				}
			}
		}
		runSession(t, s, at)
		link := s.link(0)
		if at >= 3*node.Second && at < 5*node.Second {
			minRTT, maxRTT = min(minRTT, link.RTT), max(maxRTT, link.RTT)
		}
		if at == 4*node.Second {
			t.Logf("jitter and duplication: RTT %d ms, cost %d ms, loss %d‰ (%d samples)", link.RTT/(node.Second/1000), link.Cost/(node.Second/1000), link.LossPermille, link.LossSamples)
			if !link.Usable || link.LossSamples < 8 || link.LossPermille != 0 {
				t.Fatalf("reordering produced loss: %+v", link)
			}
		}
		if at >= 5*node.Second && at < 12*node.Second && firstBad == 0 && link.LossPermille > 300 {
			if link.Usable || !link.Confirmed {
				t.Fatalf("loss did not remove an established path: %+v", link)
			}
			firstBad = at
			t.Logf("first exclusion after %d ms, measured loss %d‰ of %d samples", (at-5*node.Second)/(node.Second/1000), link.LossPermille, link.LossSamples)
		}
		if at >= 12*node.Second && recovered == 0 && link.Usable && link.LossPermille == 0 && link.LossSamples >= 8 {
			recovered = at
			t.Logf("usable with zero loss after %d ms", (at-12*node.Second)/(node.Second/1000))
		}
	}
	if firstBad == 0 || recovered == 0 {
		t.Fatal("profile did not exercise loss exclusion and recovery", firstBad, recovered)
	}
	t.Logf("smoothed RTT range in the last clean two seconds: %d–%d ms", minRTT/(node.Second/1000), maxRTT/(node.Second/1000))
}

func TestUDPSilentFailureUsesLivenessDeadline(t *testing.T) {
	s := newSessionWorld(t, 911, false)
	const cutAt = 3 * node.Second
	const step = node.Second / 50
	for at := node.Time(0); at <= cutAt+node.Second; at += step {
		if at == cutAt {
			if !s.link(0).Usable || s.link(0).LossPermille != 0 {
				t.Fatalf("expected a clean, established path: %+v", s.link(0))
			}
			for i := range 2 {
				if err := s.world.SetPath(sessionAddress(i), sessionAddress(1-i), Path{LossPermille: 1000}); err != nil {
					t.Fatal(err)
				}
			}
		}
		if at%(5*step) == 0 {
			if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlConnect, Peer: 2}); err != nil {
				t.Fatal(err)
			}
		}
		runSession(t, s, at)
		if at >= cutAt && !s.link(0).Usable {
			delay := at - cutAt
			t.Logf("silent failure removed the link after %d ms", delay/(node.Second/1000))
			if delay > 750*node.Second/1000 {
				t.Fatal("silent failure waited for the loss window", delay)
			}
			return
		}
	}
	t.Fatal("silent path remained eligible")
}

func TestStaleBurstLossClearsWithoutExtraIdleProbes(t *testing.T) {
	s := newSessionWorld(t, 912, false)
	a, b := sessionAddress(0), sessionAddress(1)
	const step = node.Second / 20
	clean := Path{MinDelay: 10 * node.Second / 1000, MaxDelay: 10 * node.Second / 1000}
	if err := s.world.SetPath(a, b, clean); err != nil {
		t.Fatal(err)
	}
	if err := s.world.SetPath(b, a, clean); err != nil {
		t.Fatal(err)
	}
	// Keep the link active long enough to fill the 12-probe window, then drop a
	// short burst of probes so loss becomes non-zero without excluding the link.
	var penalizedAt node.Time
	for at := node.Time(0); at <= 8*node.Second; at += step {
		if at == 4*node.Second {
			lossy := clean
			lossy.LossPermille = 250
			if err := s.world.SetPath(a, b, lossy); err != nil {
				t.Fatal(err)
			}
		}
		if at%(5*step) == 0 {
			if err := s.world.Control(s.hosts[0], node.Control{Kind: node.ControlConnect, Peer: 2}); err != nil {
				t.Fatal(err)
			}
		}
		runSession(t, s, at)
		if at > 4*node.Second {
			if link := s.link(0); link.Usable && link.LossPermille > 0 {
				penalizedAt = at
				break
			}
		}
	}
	if penalizedAt == 0 {
		t.Fatal("did not observe a moderate active loss penalty")
	}
	// Restore clean path and let the link go completely idle (as happens once
	// routing moves traffic to a relay). Stale loss must clear within ~35 s
	// without causing an idle probe storm.
	if err := s.world.SetPath(a, b, clean); err != nil {
		t.Fatal(err)
	}
	s.sent[0] = nil
	runSession(t, s, penalizedAt+36*node.Second)
	if link := s.link(0); !link.Usable || link.LossPermille != 0 {
		t.Fatalf("stale loss penalty did not clear in idle: %+v", link)
	}
	if len(s.sent[0]) > 6 {
		t.Fatalf("clearing stale loss sent too many idle packets: %d", len(s.sent[0]))
	}
}
