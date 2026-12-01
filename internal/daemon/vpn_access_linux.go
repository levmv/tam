package daemon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/godbus/dbus/v5"

	"tam/internal/netpolicy"
)

const networkManager = "org.freedesktop.NetworkManager"
const networkManagerPath = "/org/freedesktop/NetworkManager"

func resolveVPNAccess(ctx context.Context, c netpolicy.Config) (netpolicy.VPNSnapshot, error) {
	snapshot, err := netpolicy.ResolveVPNLAN(ctx, c)
	if err != nil || !c.VPN {
		return snapshot, err
	}
	query, cancel := context.WithTimeout(ctx, time.Second)
	leases, err := networkManagerLeases(query)
	cancel()
	if err != nil {
		snapshot.Issues = append(snapshot.Issues, "Unable to read active IPv4 DHCP leases from NetworkManager")
	}
	return snapshot, snapshot.ResolveDHCP(ctx, c, leases)
}

func networkManagerLeases(ctx context.Context) ([]netpolicy.DHCPv4Lease, error) {
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer bus.Close()
	// Keep all the device and lease reads tied to the same bus owner.
	var owner string
	if err := bus.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, networkManager).Store(&owner); err != nil {
		return nil, err
	}
	manager := bus.Object(owner, networkManagerPath)
	var devices []dbus.ObjectPath
	if err := manager.CallWithContext(ctx, networkManager+".GetDevices", dbus.FlagNoAutoStart).Store(&devices); err != nil {
		return nil, err
	}
	var leases []netpolicy.DHCPv4Lease
	var incomplete bool
	for _, path := range devices {
		if err := ctx.Err(); err != nil {
			return leases, err
		}
		var props map[string]dbus.Variant
		if err := bus.Object(owner, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", dbus.FlagNoAutoStart,
			networkManager+".Device").Store(&props); err != nil {
			incomplete = true
			continue
		}
		name, _ := props["IpInterface"].Value().(string)
		leasePath, _ := props["Dhcp4Config"].Value().(dbus.ObjectPath)
		if name == "" || leasePath == "" || leasePath == "/" {
			continue
		}
		var opts map[string]dbus.Variant
		if err := bus.Object(owner, leasePath).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart,
			networkManager+".DHCP4Config", "Options").Store(&opts); err != nil {
			incomplete = true
			continue
		}
		text, _ := opts["ip_address"].Value().(string)
		address, _ := netip.ParseAddr(text)
		text, _ = opts["dhcp_server_identifier"].Value().(string)
		server, _ := netip.ParseAddr(text)
		if !address.Is4() || !server.Is4() {
			incomplete = true
			continue
		}
		link, err := net.InterfaceByName(name)
		if err != nil {
			incomplete = true
			continue
		}
		leases = append(leases, netpolicy.DHCPv4Lease{Interface: name, Index: link.Index, Address: address, Server: server})
	}
	if incomplete {
		return leases, errors.New("incomplete IPv4 DHCP lease snapshot")
	}
	return leases, nil
}
