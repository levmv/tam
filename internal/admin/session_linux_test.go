package admin

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

func TestSessionIsBoundToTheKeyFileAndExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.sock")
	seed := [32]byte{73}
	key := keys.DeriveNetwork(seed)
	defer key.Close()
	pins := networkPins(key, netip.MustParsePrefix("10.77.0.0/24"), netip.MustParsePrefix("fd00:77::/48"))
	digest := [32]byte{123}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ServeSession(ctx, path, digest, key, pins, func() error {
			close(ready)
			return nil
		})
		close(done)
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("start session: %v", err)
	case <-time.After(time.Second):
		t.Fatal("session did not start")
	}
	uid := uint32(os.Geteuid())
	if _, _, err := ConnectSession(t.Context(), path, uid, [32]byte{124}); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("another key file gained access: %v", err)
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := writeSessionMessage(conn, map[string]bool{"unknown": true}); err != nil {
		t.Fatal(err)
	}
	var rejected sessionReply
	if err := readSessionMessage(conn, &rejected); err != nil || rejected.Error != "invalid_request" {
		t.Fatalf("malformed request did not get an error reply: %v", err)
	}
	session, _, err := ConnectSession(t.Context(), path, uid, digest)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	local := LocalKey(keys.DeriveNetwork(seed))
	defer local.Close()
	header := roster.Header{Format: roster.FormatVersion, Version: roster.MaxParents + 1, BodyLength: 1, BodyHash: roster.Key{1}}
	for i := range roster.MaxParents {
		header.Parents = append(header.Parents, roster.Revision{Version: uint64(i + 1), Hash: roster.Key{byte(i + 1)}})
	}
	limits := roster.DefaultLimits()
	wantSignature, err := local.SignRosterHeader(header, limits)
	if err != nil {
		t.Fatal(err)
	}
	if signature, err := session.SignRosterHeader(header, limits); err != nil || signature != wantSignature {
		t.Fatalf("session did not sign the same roster header: %v", err)
	}
	invite := join.Invite{RequestHash: roster.Key{44}, NodeID: 2, Anchor: roster.Revision{Version: 1, Hash: roster.Key{5}},
		Bootstrap: join.Bootstrap{
			PeerID:         1,
			PeerKey:        roster.Key{9},
			DialTo:         netip.MustParseAddrPort("192.0.2.1:10000"),
			DialToAlt:      netip.MustParseAddrPort("[2001:db8::1]:10000"),
			Envelopes:      [2]join.BootstrapEnvelope{{Local: envelope.Secret{1}, Peer: envelope.Secret{2}}, {Local: envelope.Secret{3}, Peer: envelope.Secret{4}}},
			TCPDialTo:      netip.MustParseAddrPort("192.0.2.1:10001"),
			TCPDialToAlt:   netip.MustParseAddrPort("[2001:db8::1]:10001"),
			TCPEnvelope:    envelope.Secret{11},
			TCPEnvelopeAlt: envelope.Secret{12},
		}}
	wantInvite, err := local.SignInvite(invite)
	if err != nil {
		t.Fatal(err)
	}
	if text, err := session.SignInvite(invite); err != nil || text != wantInvite {
		t.Fatal("session signed a different invitation")
	}
	source := roster.Context{NetID: pins.NetID, Format: roster.FormatVersion, Version: 1, Descriptor: roster.Descriptor{
		KeyHash: roster.KeyHash(pins.AdminPublic), Type: roster.SourceSection, PayloadVersion: roster.SourceVersion, PlainLength: 1,
	}}
	sealed, err := roster.SealSection(source, pins.AdminPublic, []byte{1}, rand.Reader, limits)
	if err != nil {
		t.Fatal(err)
	}
	wantSectionKey, err := local.OpenSourceKey(source, sealed.WrappedKey, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wantSectionKey[:])
	sectionKey, err := session.OpenSourceKey(source, sealed.WrappedKey, limits)
	defer clear(sectionKey[:])
	if err != nil || sectionKey != wantSectionKey {
		t.Fatalf("session opened a different section key: %v", err)
	}
	sender := roster.Key{42}
	for _, access := range []*Key{local, session} {
		if permit, err := access.IssueHealthPermit(sender); err != nil || !permit.Allows(time.Now().Unix(), sender, pins.NetPublic) {
			t.Fatalf("could not authorize a health request: %v", err)
		}
		if _, err := access.SignRosterHeader(roster.Header{}, limits); err != roster.ErrVersion {
			t.Fatalf("invalid roster header: %v", err)
		}
		if _, err := access.call(keyRequest{HealthPeer: &sender, Invitation: &invite}); err != errKeyOperation {
			t.Fatalf("ambiguous request: %v", err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := session.SignRosterHeader(header, limits); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("the expired session signed a message: %v", err)
	}
}

func TestSessionProbeAndLockReleasesSocketImmediately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.sock")
	key := keys.DeriveNetwork([32]byte{88})
	defer key.Close()
	pins := networkPins(key, netip.MustParsePrefix("10.88.0.0/24"), netip.MustParsePrefix("fd00:88::/48"))
	digest := [32]byte{99}
	uid := uint32(os.Geteuid())

	if _, err := ProbeSession(t.Context(), path, uid, digest); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("absent session probe: got %v, want ErrSessionLocked", err)
	}
	if err := LockSession(t.Context(), path, uid, digest); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("absent session lock: got %v, want ErrSessionLocked", err)
	}

	start := func(ttl time.Duration) (context.CancelFunc, <-chan error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), ttl)
		ready := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- ServeSession(ctx, path, digest, key, pins, func() error {
				close(ready)
				return nil
			})
			close(done)
		}()
		select {
		case <-ready:
		case err := <-done:
			cancel()
			t.Fatalf("start session: %v", err)
		case <-time.After(time.Second):
			cancel()
			t.Fatal("session did not start")
		}
		return cancel, done
	}

	cancel1, done1 := start(2 * time.Hour)
	defer cancel1()
	info, err := ProbeSession(t.Context(), path, uid, digest)
	if err != nil {
		t.Fatalf("probe active session: %v", err)
	}
	if info.Pins.NetID != pins.NetID || info.Pins.NetPublic != pins.NetPublic || info.Pins.AdminPublic != pins.AdminPublic {
		t.Fatalf("probe returned wrong pins")
	}
	if remaining := time.Until(info.ExpiresAt); remaining < time.Hour || remaining > 2*time.Hour+time.Minute {
		t.Fatalf("unexpected remaining TTL: %s", remaining)
	}

	if err := LockSession(t.Context(), path, uid, digest); err != nil {
		t.Fatalf("lock active session: %v", err)
	}
	// A replacement helper must be able to bind the same path immediately
	// after LockSession returns, without racing the old helper's teardown.
	cancel2, done2 := start(30 * time.Minute)
	defer func() {
		cancel2()
		if err := <-done2; err != nil {
			t.Error(err)
		}
	}()
	if err := <-done1; err != nil {
		t.Fatalf("locked session returned error: %v", err)
	}
	info2, err := ProbeSession(t.Context(), path, uid, digest)
	if err != nil {
		t.Fatalf("probe replacement session: %v", err)
	}
	if remaining := time.Until(info2.ExpiresAt); remaining > 31*time.Minute {
		t.Fatalf("replacement session kept old TTL: %s", remaining)
	}
	if err := LockSession(t.Context(), path, uid, digest); err != nil {
		t.Fatalf("lock replacement session: %v", err)
	}
	if _, err := ProbeSession(t.Context(), path, uid, digest); !errors.Is(err, ErrSessionLocked) {
		t.Fatalf("probe after lock: got %v, want ErrSessionLocked", err)
	}
}
