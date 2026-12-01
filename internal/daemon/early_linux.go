package daemon

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"

	"tam/internal/join"
	"tam/internal/netpolicy"
	"tam/internal/roster"
	"tam/internal/storage"
)

// ProtectAtBoot installs the saved protection before Linux configures its links.
// The directory lock excludes a running daemon and concurrent state edits.
func ProtectAtBoot(ctx context.Context, directory, iface string, id uint8) error {
	files, err := storage.OpenOS(directory)
	if err != nil {
		return fmt.Errorf("open prepared state: %w", err)
	}
	defer files.Close()
	if err := files.CheckPrivate(); err != nil {
		return err
	}
	service, self, err := bootIdentity(files, id)
	if err != nil {
		return fmt.Errorf("read mesh identity: %w", err)
	}
	c := netpolicy.Config{Service: service, SelfID: self, Interface: iface}
	routes, routeErr := loadIPv4Routes(files, service)
	if routeErr == nil {
		_, c = routes.network(c)
	} else {
		// A corrupt route file should not leave a known mesh prefix open.
		routeErr = fmt.Errorf("read explicit routes: %w", routeErr)
	}
	vpn, vpnErr := loadVPNState(files, self)
	c.VPN = vpn.needsGuard()
	return errors.Join(routeErr, vpnErr, netpolicy.InstallBootGuard(ctx, c))
}

func bootIdentity(files *storage.OSFS, id uint8) (roster.Service, uint8, error) {
	var service roster.Service
	raw, err := storage.ReadFile(files, "pins.json", 128<<10)
	if err == nil {
		if id == 0 {
			id = 1
		}
		err := json.Unmarshal(raw, &service, json.RejectUnknownMembers(true))
		return service, id, err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return service, 0, err
	}
	// A joined node's signed target supplies the prefixes. They are not
	// carried by the bootstrap invitation itself.
	pending, err := join.Prepare(files, nil, nil)
	if err != nil {
		return service, 0, err
	}
	defer pending.Close()
	invitation, err := pending.BootstrapInvitation()
	if err != nil {
		return service, 0, err
	}
	if id != 0 && id != invitation.NodeID {
		return service, 0, errors.New("the node ID differs from the saved identity")
	}
	service, err = storage.ReadTargetService(files, invitation.NetPublic, roster.DefaultLimits())
	return service, invitation.NodeID, err
}
