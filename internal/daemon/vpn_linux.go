package daemon

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"tam/internal/netpolicy"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/rostersync"
	"tam/internal/storage"
)

const vpnStateFile = "vpn"

// vpnResumeWindow bounds conntrack retention across an off/on toggle.
const vpnResumeWindow = 15 * time.Minute

// Previous survives until the filters, routes and conntrack agree with the
// new settings. Startup uses it to finish an interrupted change.
type vpnState struct {
	node.VPNSettings
	Previous    *node.VPNSettings `json:"previous,omitempty"`
	ResumeUntil time.Time         `json:"resume_until,omitzero"` // Deadline for retaining TCP while off.
}

// pauseExpired reports whether retained TCP flows are due for cleanup. An edit
// in progress keeps its own deadline handling in connectionExits, so the
// worker only acts on the settled off state.
func (s vpnState) pauseExpired(now time.Time) bool {
	return !s.ResumeUntil.IsZero() && !s.On && s.Previous == nil && !now.Before(s.ResumeUntil)
}

func loadVPNState(files storage.FS, self uint8) (vpnState, error) {
	var state vpnState
	raw, err := storage.ReadFile(files, vpnStateFile, 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	valid := func(s node.VPNSettings) bool {
		if s.Exit == (roster.NodeRef{}) {
			return !s.On
		}
		return s.Exit.NodeID > 0 && s.Exit.NodeID < 255 && s.Exit.DHPublic != (roster.Key{}) &&
			(!s.On || s.Exit.NodeID != self)
	}
	if err := json.Unmarshal(raw, &state, json.RejectUnknownMembers(true)); err != nil || !valid(state.VPNSettings) ||
		state.Previous != nil && (!valid(*state.Previous) || state.VPNSettings == *state.Previous) {
		return vpnState{}, storage.ErrCorrupt
	}
	if !state.ResumeUntil.IsZero() && (state.Exit.NodeID == 0 || state.Exit.NodeID == self ||
		state.On && state.Previous == nil || state.Previous != nil && state.Previous.Exit != state.Exit) {
		return vpnState{}, storage.ErrCorrupt
	}
	return state, nil
}

func (d *Daemon) saveVPN(state vpnState) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return storage.ReplaceFile(d.files, vpnStateFile, raw)
}

func (s vpnState) needsGuard() bool { return s.On || s.Previous != nil && s.Previous.On }

func (d *Daemon) finishVPN(state vpnState) error {
	state.Previous = nil
	if state.On {
		state.ResumeUntil = time.Time{}
	}
	if err := d.saveVPN(state); err != nil {
		return err
	}
	d.vpn = state
	d.selectExit(state.Exit)
	return nil
}

type connectionExits struct {
	defaultExit roster.NodeRef
	tcp         roster.NodeRef
}

// connectionExits resolves the bindings used for cleanup. An off VPN has no
// data route, but retained TCP still belongs to its selected exit.
func (s vpnState) connectionExits(now time.Time) (before, after connectionExits) {
	previous := s.VPNSettings
	if s.Previous != nil {
		previous = *s.Previous
	}
	oldExit, newExit := previous.ActiveExit(), s.ActiveExit()
	before = connectionExits{defaultExit: oldExit, tcp: oldExit}
	after = connectionExits{defaultExit: newExit, tcp: newExit}
	if !s.ResumeUntil.IsZero() {
		if !previous.On {
			before.tcp = previous.Exit
		}
		if s.Previous == nil || now.Before(s.ResumeUntil) {
			after.tcp = s.Exit
		} else {
			// An edit reaching the deadline must finish cleanup before any
			// default traffic is admitted, even if the expiry worker is busy.
			after.tcp = roster.NodeRef{}
		}
	}
	return before, after
}

// discardPausedVPN runs under policyMu. Explicit routes can still carry
// marked flows while VPN is off, so keep their destinations.
func (d *Daemon) discardPausedVPN(ctx context.Context) error {
	config, _ := d.ipv4Routes.network(d.config.Network)
	keep := func(addr netip.Addr, _ uint8) bool {
		return slices.ContainsFunc(config.IPv4Routes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
	}
	return netpolicy.Cleanup(ctx, config, rostersync.PolicyChange{}, false, keep, false)
}

// Check once on startup and on the policy ticker. An edit can finish or
// expire its own pause while holding the same lock.
func (d *Daemon) checkVPNPause(ctx context.Context) {
	d.policyMu.Lock()
	defer d.policyMu.Unlock()
	if !d.vpn.pauseExpired(time.Now()) || d.ipv4Routes.Changing.IsValid() || ctx.Err() != nil {
		return
	}
	query, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := d.expirePausedVPN(query); err != nil && ctx.Err() == nil {
		slog.Warn("Could not clean up paused VPN connections", "error", err)
	}
}

func (d *Daemon) expirePausedVPN(ctx context.Context) error {
	if err := d.discardPausedVPN(ctx); err != nil {
		return fmt.Errorf("remove expired VPN connections: %w", err)
	}
	state := d.vpn
	state.ResumeUntil = time.Time{}
	if err := d.saveVPN(state); err != nil {
		return fmt.Errorf("save expired VPN state: %w", err)
	}
	d.vpn = state
	return nil
}

func (d *Daemon) selectExit(exit roster.NodeRef) {
	if r := d.proxy; r != nil {
		r.mu.Lock()
		r.selected = exit
		r.mu.Unlock()
	}
}

func (d *Daemon) ChangeVPN(ctx context.Context, c node.Control) error {
	d.vpnEditMu.Lock()
	defer d.vpnEditMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	var retryUntil time.Time
	for {
		_, err := d.Control(ctx, c)
		if err == nil {
			break
		}
		if !errors.Is(err, node.ErrBusy) && !errors.Is(err, netpolicy.ErrChanged) {
			return err
		}
		// A concurrent network change can trigger a policy rebuild. Give it
		// time to settle before asking the caller to retry the command.
		if retryUntil.IsZero() {
			retryUntil = time.Now().Add(3 * time.Second)
		}
		delay := min(100*time.Millisecond, time.Until(retryUntil))
		if delay <= 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	if d.dns == nil || c.Kind == node.ControlExitUse && !d.dns.vpnEnabled() {
		return nil
	}
	return d.dns.resolved.waitVPN(ctx)
}

func (r *resolvedRuntime) waitVPN(ctx context.Context) error {
	if r.disabled {
		return nil
	}
	query, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for {
		if result := r.result.Load(); result != nil && result.target == r.target.Load() {
			if result.state == resolverReady || result.state == resolverManual {
				return nil
			}
			return node.ErrVPNDNS
		}
		select {
		case <-query.Done():
			return node.ErrVPNDNS
		case <-r.checked:
		}
	}
}
