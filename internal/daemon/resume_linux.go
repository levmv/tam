package daemon

import (
	"context"
	"time"

	"github.com/godbus/dbus/v5"

	"tam/internal/netpolicy"
)

func (d *Daemon) watchResume(ctx context.Context) {
	const service = "org.freedesktop.login1"
	const manager = service + ".Manager"
	const member = "PrepareForSleep"
	const path = "/org/freedesktop/login1"
	bus, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return
	}
	defer bus.Close()
	signals := make(chan *dbus.Signal, 4)
	bus.Signal(signals)
	if err := bus.AddMatchSignalContext(ctx, dbus.WithMatchSender(service), dbus.WithMatchObjectPath(path),
		dbus.WithMatchInterface(manager), dbus.WithMatchMember(member)); err != nil {
		return
	}
	for {
		select {
		case <-bus.Context().Done():
			return
		case signal, ok := <-signals:
			if !ok {
				return
			}
			if signal.Name != manager+"."+member || signal.Path != path || len(signal.Body) != 1 {
				continue
			}
			sleeping, ok := signal.Body[0].(bool)
			if !ok || sleeping {
				continue
			}
			// A directed signal can arrive without matching the subscription.
			query, cancel := context.WithTimeout(ctx, time.Second)
			var owner string
			err := bus.BusObject().CallWithContext(query, "org.freedesktop.DBus.GetNameOwner", 0, service).Store(&owner)
			cancel()
			if err != nil || signal.Sender != owner {
				continue
			}
			d.loop.NotifyNetworkResume()
			d.dns.resolved.refresh()
			d.checkKernelSoon(netpolicy.TransportChanged)
		}
	}
}
