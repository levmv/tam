package daemon

import (
	"context"
	"crypto/hmac"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"tam/internal/join"
	"tam/internal/node"
)

const invitationDeliveryTimeout = 2 * time.Second

// DeliverInvitation sends only a network-signed invitation tied to this node
// and its installed revision. The signature covers the destination. Local
// control clients supply no address or arbitrary datagram for the marked socket.
func (d *Daemon) DeliverInvitation(ctx context.Context, text []byte, secret *[32]byte) error {
	if !d.deliveryMu.TryLock() {
		return node.ErrBusy
	}
	defer d.deliveryMu.Unlock()
	if secret == nil || *secret == ([32]byte{}) {
		return join.ErrInvite
	}
	signed := string(text)
	invite, err := join.VerifyInvite(signed)
	if err != nil {
		return err
	}
	public, _ := d.store.RosterConfig()
	bootstrap := invite.Bootstrap
	if invite.NetPublic != public || bootstrap.PeerID != d.NodeID() || !bootstrap.ListenAt.IsValid() {
		return node.ErrPolicy
	}
	_, err = d.Control(ctx, node.Control{Kind: node.ControlPeerRoster, Peer: bootstrap.PeerID, PeerKey: bootstrap.PeerKey, Revision: invite.Anchor})
	if err != nil {
		return err
	}
	return sendInvitation(ctx, bootstrap.ListenAt, signed, secret)
}

func sendInvitation(ctx context.Context, address netip.AddrPort, text string, secret *[32]byte) (err error) {
	ctx, cancel := context.WithTimeout(ctx, invitationDeliveryTimeout)
	defer cancel()
	defer func() {
		// Cancellation closes the socket to wake a blocked read.
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		}
	}()

	packet, err := join.SealDelivery(text, secret)
	if err != nil {
		return err
	}
	receipt := join.DeliveryReceipt(packet, secret)
	defer clear(receipt)

	dialer := net.Dialer{Control: markTransportSocket}
	socket, err := dialer.DialContext(ctx, "udp", address.String())
	if err != nil {
		return err
	}
	defer socket.Close()
	stop := context.AfterFunc(ctx, func() { _ = socket.Close() })
	defer stop()
	var buffer [33]byte
	for ctx.Err() == nil {
		if err := socket.SetDeadline(time.Now().Add(join.DeliveryRetryInterval)); err != nil {
			return err
		}
		if _, err := socket.Write(packet); err != nil {
			return err
		}
		for {
			n, err := socket.Read(buffer[:])
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return err
			}
			if hmac.Equal(receipt, buffer[:n]) {
				return nil
			}
		}
	}
	return ctx.Err()
}
