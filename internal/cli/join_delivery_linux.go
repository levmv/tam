package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"tam/internal/ctl"
	"tam/internal/join"
)

const joinDeliveryLifetime = 5 * time.Minute

type directInvitation struct {
	text    []byte
	packet  []byte
	receipt []byte
	socket  *net.UDPConn
	sender  netip.AddrPort
}

func (c *cli) waitInvitation(ctx context.Context, pending *join.Pending) (join.Invite, int, error) {
	request, err := join.ParseRequest(pending.Request())
	if err != nil {
		return join.Invite{}, ctl.ExitOK, err
	}
	type listener struct {
		socket  *net.UDPConn
		address netip.AddrPort
	}
	var listeners []listener
	for _, endpoint := range request.Addresses {
		if !endpoint.IsValid() {
			continue
		}
		network := "udp4"
		if endpoint.Addr().Is6() {
			network = "udp6"
		}
		socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(endpoint))
		if err == nil {
			listeners = append(listeners, listener{socket, endpoint})
			defer socket.Close()
		}
	}
	text := pending.Request()
	var secret [32]byte
	defer clear(secret[:])
	if len(listeners) != 0 {
		if _, err := rand.Read(secret[:]); err != nil {
			return join.Invite{}, ctl.ExitOK, err
		}
		text = join.LiveRequest(text, &secret)
	}
	if code := c.printJoinRequest(text); code != ctl.ExitOK {
		return join.Invite{}, code, nil
	}
	if len(listeners) == 0 {
		raw, err := readSecret(ctx, -1, join.MaxInviteText, "Invitation: ", "")
		if err != nil {
			return join.Invite{}, ctl.ExitOK, err
		}
		defer clear(raw)
		i, err := pending.Accept(string(raw))
		return i, ctl.ExitOK, err
	}

	wait, stop := context.WithCancel(ctx)
	delivery, expire := context.WithTimeout(wait, joinDeliveryLifetime)
	defer expire()
	var workers sync.WaitGroup
	defer func() { stop(); workers.Wait() }()
	direct := make(chan directInvitation)
	for _, listener := range listeners {
		workers.Go(func() { receiveInvitation(delivery, listener.socket, listener.address, request, &secret, direct) })
	}
	type terminalResult struct {
		text []byte
		err  error
	}
	manual := make(chan terminalResult)
	workers.Go(func() {
		raw, err := readSecret(wait, -1, join.MaxInviteText, "Invitation (paste here if needed): ", "")
		select {
		case manual <- terminalResult{raw, err}:
		case <-wait.Done():
			clear(raw)
		}
	})
	expired := delivery.Done()
	for {
		select {
		case <-ctx.Done():
			return join.Invite{}, ctl.ExitOK, ctx.Err()
		case <-expired:
			expired = nil
			if errors.Is(delivery.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				fmt.Fprintln(c.errOut, "\nAutomatic invitation delivery has expired. Paste the invitation to continue.")
			}
		case input := <-manual:
			defer clear(input.text)
			if input.err != nil {
				return join.Invite{}, ctl.ExitOK, input.err
			}
			i, err := pending.Accept(string(input.text))
			return i, ctl.ExitOK, err
		case input := <-direct:
			defer clear(input.text)
			stop()
			workers.Wait() // Restore the terminal before printing again.
			i, err := pending.Accept(string(input.text))
			if err == nil {
				input.confirm(ctx)
				fmt.Fprintln(c.errOut, "Invitation received.")
			}
			return i, ctl.ExitOK, err
		}
	}
}

func receiveInvitation(ctx context.Context, socket *net.UDPConn, address netip.AddrPort, request join.Request, secret *[32]byte, out chan<- directInvitation) {
	stop := context.AfterFunc(ctx, func() { _ = socket.SetReadDeadline(time.Now()) })
	defer stop()
	var buffer [join.MaxDeliveryBytes + 1]byte
	var plain [join.MaxInviteText]byte
	for ctx.Err() == nil {
		n, sender, err := socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			break
		}
		packet := buffer[:n]
		text, err := join.OpenDelivery(plain[:0], packet, secret)
		if err != nil {
			continue
		}
		invitation, err := join.ParseInvite(string(text), request)
		if err != nil || invitation.Bootstrap.ListenAt != address {
			clear(text)
			continue
		}
		stop() // This socket can now be handed off for the receipt.
		input := directInvitation{text, packet, join.DeliveryReceipt(packet, secret), socket, sender}
		select {
		case out <- input:
			return
		case <-ctx.Done():
			clear(text)
		}
		break
	}
	_ = socket.Close()
}

func (i directInvitation) confirm(ctx context.Context) {
	// Repeat the receipt for retries of the saved invitation. No new
	// invitation can be accepted once join has committed to this one.
	_ = i.socket.SetDeadline(time.Now().Add(2*join.DeliveryRetryInterval + 50*time.Millisecond))
	stop := context.AfterFunc(ctx, func() { _ = i.socket.SetDeadline(time.Now()) })
	defer stop()
	_, _ = i.socket.WriteToUDPAddrPort(i.receipt, i.sender)
	var buffer [join.MaxDeliveryBytes + 1]byte
	for ctx.Err() == nil {
		n, sender, err := i.socket.ReadFromUDPAddrPort(buffer[:])
		if err != nil {
			return
		}
		if sender == i.sender && bytes.Equal(buffer[:n], i.packet) {
			_, _ = i.socket.WriteToUDPAddrPort(i.receipt, sender)
		}
	}
}

func (c *cli) deliverInvitation(ctx context.Context, text string, secret *[32]byte) error {
	delivery := ctl.InvitationDelivery{Text: []byte(text), Secret: *secret}
	defer clear(delivery.Text)
	defer clear(delivery.Secret[:])
	reply, err := ctl.Call(ctx, c.socket, ctl.Request{Op: ctl.DeliverOp, Delivery: &delivery}, nil)
	if err != nil || reply.Error == nil {
		return err
	}
	switch reply.Error.Code {
	case "timeout":
		return context.DeadlineExceeded
	case "invalid_request", "delivery_unavailable":
		return errors.New("update the running daemon with tam install to enable automatic delivery")
	default:
		return errors.New(reply.Error.Message)
	}
}
