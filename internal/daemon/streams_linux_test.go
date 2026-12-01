package daemon

import (
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

func TestAcceptedTCPStreamHonorsRetirementDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, listener := net.Pipe()
		defer client.Close()
		defer listener.Close()
		initial := envelope.KeySet{Current: envelope.Secret{1}}
		s := &streamServer{endpoint: &roster.Endpoint{Envelope: initial}}
		from, err := tcpRecords(client, initial, true, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		to, err := tcpRecords(listener, initial, false, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		h := node.NewAcceptedTCP(s.endpoint.Listen)
		r := streamRuntime{conns: map[*node.Stream]*streamConn{
			h: {handle: h, tcp: &acceptedTCP{server: s, keys: initial, records: to}},
		}}
		exchange := func() {
			t.Helper()
			wrote := make(chan error, 1)
			go func() { wrote <- from.Write([]byte("test record"), 0, time.Time{}) }()
			if message, err := to.Read(time.Time{}); err != nil || string(message) != "test record" {
				t.Fatalf("record before deadline: %v", err)
			}
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}
		}
		exchange()
		until := time.Now().Truncate(time.Second).Add(4 * time.Second)
		r.updateTCPListener(s, &roster.Endpoint{Envelope: envelope.KeySet{
			Current: envelope.Secret{2}, Previous: initial.Current, PreviousUntil: until.Unix(),
		}})
		time.Sleep(2 * time.Second)
		if h.Closed() {
			t.Fatal("rotation disconnected the peer during the overlap")
		}
		exchange()
		time.Sleep(time.Until(until))
		synctest.Wait()
		if !h.Closed() {
			t.Fatal("retired key left an idle connection open")
		}
		if err := to.Write([]byte("expired record"), 0, time.Time{}); !errors.Is(err, node.ErrExpired) {
			t.Fatalf("write using a retired key at its deadline: %v", err)
		}
	})
}
