package roster

import "tam/internal/keys"

type networkKeyIdentity interface {
	SignPublic() [32]byte
	AdminPublic() [32]byte
	IsClosed() bool
}

// HeaderSigner signs an already assembled roster's header. Only the header
// and body hash have to cross a process boundary.
type HeaderSigner interface {
	networkKeyIdentity
	ID() [16]byte
	SignRosterHeader(Header, Limits) ([SignatureSize]byte, error)
}

// SourceKeyOpener opens only the wrapped key for an administrator section.
type SourceKeyOpener interface {
	networkKeyIdentity
	OpenSourceKey(Context, WrappedKey, Limits) ([32]byte, error)
}

// LocalNetworkKey borrows a network key for operations on roster documents.
type LocalNetworkKey struct{ Network *keys.Network }

func (key LocalNetworkKey) SignPublic() [32]byte  { return key.Network.SignPublic() }
func (key LocalNetworkKey) AdminPublic() [32]byte { return key.Network.AdminPublic() }
func (key LocalNetworkKey) ID() [16]byte          { return key.Network.ID() }
func (key LocalNetworkKey) IsClosed() bool        { return key.Network.IsClosed() }

func (key LocalNetworkKey) SignRosterHeader(header Header, limits Limits) ([SignatureSize]byte, error) {
	if key.IsClosed() {
		return [SignatureSize]byte{}, keys.ErrClosed
	}
	if err := header.Validate(limits); err != nil {
		return [SignatureSize]byte{}, err
	}
	return key.Network.Sign(signatureMessage(Key(key.SignPublic()), header.encode()))
}

func (key LocalNetworkKey) OpenSourceKey(context Context, wrapped WrappedKey, limits Limits) ([32]byte, error) {
	if key.IsClosed() {
		return [32]byte{}, keys.ErrClosed
	}
	if context.NetID != NetID(key.ID()) {
		return [32]byte{}, ErrNetwork
	}
	if context.Type != SourceSection || context.Recipient != 0 || context.KeyHash != KeyHash(Key(key.AdminPublic())) {
		return [32]byte{}, ErrSection
	}
	if !supportedSourceVersion(context.PayloadVersion) {
		return [32]byte{}, ErrVersion
	}
	prologue, err := context.Bytes(limits)
	if err != nil {
		return [32]byte{}, err
	}
	unwrapped, err := key.Network.UnwrapAdminKey(prologue[:], wrapped[:])
	if err != nil {
		return [32]byte{}, ErrSection
	}
	return unwrapped, nil
}
