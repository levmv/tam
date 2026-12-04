package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"tam/internal/admin"
	"tam/internal/ctl"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/wire"
)

// Health probe pacing matches the daemon's outgoing diagnostic token bucket
// (DiagnosticSendBurst initial permits, DiagnosticSendRate permits/second) so
// large networks do not burn their per-request reply timeout waiting in the
// local quota queue before dispatch. Each peer gets two 1.5 s attempts (3 s
// total) so a single lost E2E INIT (1.0-1.1 s retry), a relay failover, or a
// dropped HealthRequest datagram does not produce a false timeout.
var (
	healthProbeBurst          = node.DiagnosticSendBurst
	healthProbeInterval       = time.Second/node.DiagnosticSendRate + 10*time.Millisecond
	healthProbeTimeout        = 1500 * time.Millisecond
	healthProbeAttempts       = 2
	networkPathSettleTimeout  = 400 * time.Millisecond
	networkPathSettleInterval = 50 * time.Millisecond
)

func statusHealthPermit(key *admin.Key, self uint8, source *roster.Source) (*wire.HealthPermit, error) {
	for _, entry := range source.Nodes {
		if entry.Identity.NodeID == self {
			permit, err := key.IssueHealthPermit(entry.Identity.DHPublic)
			if err != nil {
				return nil, err
			}
			return &permit, nil
		}
	}
	return nil, node.ErrUnknownPeer
}

// collectNetworkHealth polls all reachable non-self nodes in parallel while
// pacing dispatches past the initial burst to match the daemon's outgoing
// diagnostic rate limit.
func (c *cli) collectNetworkHealth(ctx context.Context, nodes []networkNode, accepted ctl.Revision, permit *wire.HealthPermit) {
	if permit == nil {
		return
	}
	var targets []int
	for i := range nodes {
		if !nodes[i].Self && nodes[i].hasRoute() {
			targets = append(targets, i)
		}
	}
	if len(targets) == 0 {
		return
	}
	burst := max(1, healthProbeBurst)
	var wg sync.WaitGroup
	if len(targets) <= burst {
		for _, idx := range targets {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				c.collectSinglePeerHealth(ctx, &nodes[i], accepted, permit)
			}(idx)
		}
		wg.Wait()
		return
	}

	tokens := make(chan struct{}, burst)
	for range burst {
		tokens <- struct{}{}
	}
	paceCtx, stopPace := context.WithCancel(ctx)
	var pacer sync.WaitGroup
	pacer.Add(1)
	go func() {
		defer pacer.Done()
		ticker := time.NewTicker(healthProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-paceCtx.Done():
				return
			case <-ticker.C:
				select {
				case tokens <- struct{}{}:
				default:
				}
			}
		}
	}()
	defer func() {
		stopPace()
		pacer.Wait()
	}()

	sem := make(chan struct{}, burst)
	for _, idx := range targets {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case sem <- struct{}{}:
		}
		select {
		case <-ctx.Done():
			<-sem
			wg.Wait()
			return
		case <-tokens:
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			c.collectSinglePeerHealth(ctx, &nodes[i], accepted, permit)
		}(idx)
	}
	wg.Wait()
}

func (c *cli) collectSinglePeerHealth(ctx context.Context, entry *networkNode, accepted ctl.Revision, permit *wire.HealthPermit) {
	if permit == nil || entry.Self || !entry.hasRoute() {
		return
	}
	attempts := max(1, healthProbeAttempts)
	for attempt := range attempts {
		// A peer can still disappear after the local snapshot.
		wait := healthProbeTimeout
		probeCtx, cancel := context.WithTimeout(ctx, wait)
		reply, err := ctl.Call(probeCtx, c.socket, ctl.Request{
			Op:      ctl.HealthOp,
			Target:  strconv.Itoa(int(entry.ID)),
			Base:    &accepted,
			Timeout: max(1, wait.Milliseconds()),
			Health:  permit,
		}, nil)
		cancel()
		switch {
		case err == nil && reply.Error == nil && reply.Health != nil:
			age := int64(0)
			entry.LastSeenMS = &age
			entry.Issues = peerHealthIssues(reply.Health.Issues)
			entry.Traffic = reply.Health.Traffic
			entry.HealthTimedOut = false
			return
		// Local rejections, such as a roster change, say nothing about the peer.
		case reply.Error != nil && reply.Error.Code == "timeout",
			errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
			if errors.Is(ctx.Err(), context.Canceled) {
				return
			}
			if attempt+1 == attempts || ctx.Err() != nil {
				entry.HealthTimedOut = true
				return
			}
		default:
			return
		}
	}
}

func trafficVolume(bytes uint64) string {
	if bytes < 1000 {
		return fmt.Sprintf("%d B", bytes)
	}
	value := float64(bytes)
	for _, unit := range []string{"kB", "MB", "GB", "TB", "PB"} {
		value /= 1000
		if value < 1000 {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
	}
	return fmt.Sprintf("%.1f EB", value/1000)
}

// trafficGB formats byte counters in decimal gigabytes for the compact network
// table so columns align on the decimal point. Nonzero volumes that would round
// to 0.0 GB display as "<0.1" instead of looking identical to zero.
func trafficGB(bytes uint64) string {
	if bytes == 0 {
		return "0.0"
	}
	text := fmt.Sprintf("%.1f", float64(bytes)/1e9)
	if text == "0.0" {
		return "<0.1"
	}
	return text
}

func peerHealthIssues(issues wire.HealthIssues) []string {
	var descriptions []string
	for _, issue := range []struct {
		bit  wire.HealthIssues
		text string
	}{
		{wire.HealthMesh, "Mesh unavailable"},
		{wire.HealthDNS, "DNS failed"},
		{wire.HealthProxy, "Proxy failed"},
		{wire.HealthRoster, "Roster error"},
	} {
		if issues&issue.bit != 0 {
			descriptions = append(descriptions, issue.text)
		}
	}
	return descriptions
}

func networkNodeNote(entry networkNode) string {
	var parts []string
	if len(entry.Issues) != 0 {
		parts = append(parts, strings.Join(entry.Issues, ", "))
	}
	if entry.HealthTimedOut {
		parts = append(parts, "No health reply")
	}
	if entry.Self || entry.hasRoute() || entry.HasLSA {
		if entry.RelayHealth != nil && len(entry.RelayHealth.Missing) != 0 {
			parts = append(parts, formatMissingRelays(entry.RelayHealth.Missing))
		}
		if entry.DifferentRoster {
			if entry.LSARevision != nil && entry.LSARevision.Version != 0 {
				parts = append(parts, "Different roster: "+shortRevision(*entry.LSARevision))
			} else {
				parts = append(parts, "Different roster")
			}
		}
	} else if entry.LastSeenMS != nil {
		parts = append(parts, formatLastSeen(*entry.LastSeenMS))
	}
	return strings.Join(parts, "; ")
}

func formatMissingRelays(missing []string) string {
	if len(missing) == 1 {
		return "Missing relay: " + missing[0]
	}
	if len(missing) > 3 {
		return fmt.Sprintf("Missing relays: %s (+%d more)", strings.Join(missing[:3], ", "), len(missing)-3)
	}
	return "Missing relays: " + strings.Join(missing, ", ")
}
