package daemon

import (
	"context"

	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/rostersync"
)

type exitBandwidth struct {
	effective, roster, local uint32
}

func (d *Daemon) configuredExitBudget(c netpolicy.Config, p *rostersync.Policy) (netpolicy.ExitBudget, *exitBandwidth) {
	budget := c.ExitBudget
	if p == nil || !c.IPv4Exit && !c.IPv6Exit && !c.ProxyExit {
		return budget, nil
	}
	if budget == (netpolicy.ExitBudget{}) {
		budget.Peer.Active, budget.Gateway.Active = 4096, 16384
	}
	// Zero leaves that source of configuration without a ceiling.
	lowerRate := func(existing, requested uint32) uint32 {
		if requested != 0 && (existing == 0 || requested < existing) {
			return requested
		}
		return existing
	}
	local := lowerRate(budget.Gateway.BytesPerSecond, d.config.ExitMaxMbps*roster.ExitBytesPerMbps)
	signed := p.View.Self.ExitMaxMbps
	budget.Gateway.BytesPerSecond = lowerRate(local, signed*roster.ExitBytesPerMbps)
	return budget, &exitBandwidth{
		effective: budget.Gateway.BytesPerSecond / roster.ExitBytesPerMbps,
		roster:    signed,
		local:     local / roster.ExitBytesPerMbps,
	}
}

// ExitBandwidth reports the limits from the last verified filter installation.
func (d *Daemon) ExitBandwidth() (effective, signed, local uint32, enabled bool) {
	if status := d.exitBandwidth.Load(); status != nil {
		return status.effective, status.roster, status.local, true
	}
	return 0, 0, 0, false
}

func (d *Daemon) ExitRejections(ctx context.Context) ([]netpolicy.ExitRejection, error) {
	return netpolicy.ReadExitRejections(ctx)
}
