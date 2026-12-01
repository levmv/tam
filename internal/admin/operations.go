package admin

import (
	"errors"
	"time"

	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/wire"
)

var errKeyOperation = errors.New("invalid administrator key operation")

// Key exposes the same operations with a local key or an unlocked session.
// Each handle has one owner. Close after its last operation to clear an owned
// local key or release a session handle.
type Key struct {
	network roster.Service
	invoke  func(keyRequest) (keyResult, error)
	release func()
}

// LocalKey takes ownership of the unlocked network key.
func LocalKey(network *keys.Network) *Key {
	if network == nil {
		return &Key{}
	}
	return &Key{
		network: roster.Service{NetID: network.ID(), NetPublic: network.SignPublic(), AdminPublic: network.AdminPublic()},
		invoke:  func(request keyRequest) (keyResult, error) { return executeKeyOperation(network, request), nil },
		release: network.Close,
	}
}

func (k *Key) Close() {
	if k != nil {
		k.invoke = nil
		if k.release != nil {
			k.release()
			k.release = nil
		}
	}
}

func (k *Key) IsClosed() bool        { return k == nil || k.invoke == nil }
func (k *Key) SignPublic() [32]byte  { return k.network.NetPublic }
func (k *Key) AdminPublic() [32]byte { return k.network.AdminPublic }
func (k *Key) ID() [16]byte          { return k.network.NetID }

func (k *Key) SignRosterHeader(header roster.Header, limits roster.Limits) ([roster.SignatureSize]byte, error) {
	result, err := k.call(keyRequest{RosterHeader: &rosterHeaderRequest{Header: header, Limits: limits}})
	return result.Signature, err
}

func (k *Key) SignInvite(invitation join.Invite) (string, error) {
	result, err := k.call(keyRequest{Invitation: &invitation})
	if err != nil {
		return "", err
	}
	if len(result.Invitation) == 0 {
		return "", errKeyOperation
	}
	defer clear(result.Invitation)
	return join.InviteText(result.Invitation), nil
}

func (k *Key) IssueHealthPermit(sender roster.Key) (wire.HealthPermit, error) {
	result, err := k.call(keyRequest{HealthPeer: &sender})
	return result.HealthPermit, err
}

func (k *Key) OpenSourceKey(context roster.Context, wrapped roster.WrappedKey, limits roster.Limits) ([32]byte, error) {
	result, err := k.call(keyRequest{Source: &sourceKeyRequest{Context: context, Wrapped: wrapped, Limits: limits}})
	defer clear(result.SourceKey[:])
	return result.SourceKey, err
}

func (k *Key) call(request keyRequest) (keyResult, error) {
	if k.IsClosed() {
		return keyResult{}, keys.ErrClosed
	}
	result, err := k.invoke(request)
	if err != nil {
		return keyResult{}, err
	}
	if result.Error != "" {
		for _, known := range keyErrors {
			if result.Error == known.code {
				return keyResult{}, known.err
			}
		}
		return keyResult{}, errKeyOperation
	}
	return result, nil
}

type rosterHeaderRequest struct {
	Header roster.Header `json:"header"`
	Limits roster.Limits `json:"limits"`
}

type sourceKeyRequest struct {
	Context roster.Context    `json:"context"`
	Wrapped roster.WrappedKey `json:"wrapped"`
	Limits  roster.Limits     `json:"limits"`
}

// A request selects one operation by supplying its parameters. The local
// session protocol includes these parameter types, including join.Invite.
type keyRequest struct {
	RosterHeader *rosterHeaderRequest `json:"roster_header,omitempty"`
	Invitation   *join.Invite         `json:"invitation,omitempty"`
	HealthPeer   *roster.Key          `json:"health_peer,omitempty"`
	Source       *sourceKeyRequest    `json:"source,omitempty"`
}

type keyResult struct {
	Signature    [roster.SignatureSize]byte `json:"signature,omitzero"`
	Invitation   []byte                     `json:"invitation,omitempty"`
	HealthPermit wire.HealthPermit          `json:"health_permit,omitzero"`
	SourceKey    [32]byte                   `json:"source_key,omitzero"`
	Error        string                     `json:"error,omitempty"`
}

var keyErrors = []struct {
	code string
	err  error
}{
	{"closed", keys.ErrClosed},
	{"size", roster.ErrSize},
	{"value", roster.ErrValue},
	{"version", roster.ErrVersion},
	{"network", roster.ErrNetwork},
	{"history", roster.ErrHistory},
	{"section", roster.ErrSection},
	{"invite", join.ErrInvite},
	{"bootstrap", join.ErrBootstrap},
}

// Both transports return this result, including the same operation errors.
func executeKeyOperation(network *keys.Network, request keyRequest) keyResult {
	result, err := performKeyOperation(network, request)
	if err == nil {
		return result
	}
	for _, known := range keyErrors {
		if errors.Is(err, known.err) {
			return keyResult{Error: known.code}
		}
	}
	return keyResult{Error: "invalid_operation"}
}

func performKeyOperation(network *keys.Network, request keyRequest) (keyResult, error) {
	if network.IsClosed() {
		return keyResult{}, keys.ErrClosed
	}
	var count int
	for _, selected := range []bool{request.RosterHeader != nil, request.Invitation != nil, request.HealthPeer != nil, request.Source != nil} {
		if selected {
			count++
		}
	}
	if count != 1 {
		return keyResult{}, errKeyOperation
	}
	key := roster.LocalNetworkKey{Network: network}
	switch {
	case request.RosterHeader != nil:
		header := request.RosterHeader
		signature, err := key.SignRosterHeader(header.Header, header.Limits)
		return keyResult{Signature: signature}, err
	case request.Invitation != nil:
		signed, err := join.SignInviteBytes(network, *request.Invitation)
		return keyResult{Invitation: signed}, err
	case request.Source != nil:
		source := request.Source
		sectionKey, err := key.OpenSourceKey(source.Context, source.Wrapped, source.Limits)
		defer clear(sectionKey[:])
		return keyResult{SourceKey: sectionKey}, err
	default:
		if *request.HealthPeer == (roster.Key{}) {
			return keyResult{}, roster.ErrValue
		}
		expires := time.Now().Add(time.Minute).Unix()
		signature, err := network.Sign(wire.HealthPermitMessage(*request.HealthPeer, expires))
		return keyResult{HealthPermit: wire.HealthPermit{Expires: expires, Signature: signature}}, err
	}
}
