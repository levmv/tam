// Package join signs the public request and the invitation for one bootstrap
// peer. The node secret stays with the joining node.
package join

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/session/envelope"
)

const (
	version        = 1
	requestPrefix  = "tam-request-"
	invitePrefix   = "tam-invite-"
	requestDomain  = "tam/join-request\x00"
	inviteDomain   = "tam/invite\x00"
	requestBody    = 2 + 16 + 32 + 32
	requestBytes   = requestBody + ed25519.SignatureSize
	maxAddresses   = (1 + 4 + 2) + (1 + 16 + 2)
	inviteHeader   = 2 + 32 + 32 + 1 + 8 + 32 + 2
	maxBootstrap   = 1024
	maxInviteBytes = inviteHeader + maxBootstrap + ed25519.SignatureSize
	MaxInviteText  = 2 << 10
	MaxRequestText = len(requestPrefix) + ((requestBytes+maxAddresses)*8+5)/6 // Unpadded base64.
)

var (
	ErrRequest    = errors.New("join: invalid request")
	ErrInvite     = errors.New("join: invalid invitation")
	ErrBootstrap  = errors.New("join: invalid or unsupported bootstrap")
	ErrWrongNode  = errors.New("join: invitation belongs to a different request")
	ErrPeerPolicy = errors.New("join: no permitted UDP or TCP endpoint for joining the network")
)

// Request binds the request ID, public keys and proposed UDP endpoints.
// The addresses are IPv4 then IPv6. A signature does not prove reachability
// or ownership of an address. Noise verifies the joining node's DH key.
type Request struct {
	ID         [16]byte
	DHPublic   roster.Key
	SignPublic roster.Key
	Addresses  [2]netip.AddrPort
	hash       roster.Key // SHA-256 of the complete signed binary request.
}

func (r Request) Hash() roster.Key { return r.hash }

// Persist the ID and addresses with the node secret so retries sign the same request.
func SignRequest(key *keys.Node, id [16]byte, addresses [2]netip.AddrPort) (string, error) {
	if key.IsClosed() {
		return "", keys.ErrClosed
	}
	data := make([]byte, requestBody, requestBytes+maxAddresses)
	binary.LittleEndian.PutUint16(data[:2], version)
	copy(data[2:18], id[:])
	dh, sign := key.DHPublic(), key.SignPublic()
	copy(data[18:50], dh[:])
	copy(data[50:82], sign[:])
	data, err := appendRequestAddresses(data, addresses)
	if err != nil {
		return "", err
	}
	sig, err := key.Sign(append([]byte(requestDomain), data...))
	if err != nil {
		return "", err
	}
	return requestPrefix + base64.RawURLEncoding.EncodeToString(append(data, sig[:]...)), nil
}

// ParseRequest verifies the signature over the whole request.
func ParseRequest(text string) (Request, error) {
	data := decode(text, requestPrefix, requestBytes, requestBytes+maxAddresses)
	if len(data) == 0 || binary.LittleEndian.Uint16(data[:2]) != version {
		return Request{}, ErrRequest
	}
	dh, sign := roster.Key(data[18:50]), roster.Key(data[50:82])
	end := len(data) - ed25519.SignatureSize
	addresses, err := parseRequestAddresses(data[requestBody:end])
	if err != nil {
		return Request{}, err
	}
	if dh == (roster.Key{}) || sign == (roster.Key{}) ||
		!ed25519.Verify(sign[:], append([]byte(requestDomain), data[:end]...), data[end:]) {
		return Request{}, ErrRequest
	}
	return Request{ID: [16]byte(data[2:18]), DHPublic: dh, SignPublic: sign, Addresses: addresses, hash: sha256.Sum256(data)}, nil
}

// Each optional address contains a family byte, address bytes and a little-endian port.
func appendRequestAddresses(dst []byte, addresses [2]netip.AddrPort) ([]byte, error) {
	for i, endpoint := range addresses {
		if endpoint == (netip.AddrPort{}) {
			continue
		}
		if !validRequestAddress(endpoint, i) {
			return dst, ErrRequest
		}
		dst = append(dst, byte(4+2*i))
		dst = append(dst, endpoint.Addr().AsSlice()...)
		dst = binary.LittleEndian.AppendUint16(dst, endpoint.Port())
	}
	return dst, nil
}

func parseRequestAddresses(raw []byte) ([2]netip.AddrPort, error) {
	var addresses [2]netip.AddrPort
	for i, size := range [2]int{4, 16} {
		if len(raw) == 0 || raw[0] != byte(4+2*i) {
			continue
		}
		if len(raw) < 1+size+2 {
			return addresses, ErrRequest
		}
		addr, _ := netip.AddrFromSlice(raw[1 : 1+size])
		endpoint := netip.AddrPortFrom(addr, binary.LittleEndian.Uint16(raw[1+size:]))
		if !validRequestAddress(endpoint, i) {
			return addresses, ErrRequest
		}
		addresses[i] = endpoint
		raw = raw[1+size+2:]
	}
	if len(raw) != 0 {
		return addresses, ErrRequest
	}
	return addresses, nil
}

func validRequestAddress(endpoint netip.AddrPort, family int) bool {
	addr := endpoint.Addr()
	return addr.IsGlobalUnicast() && addr.Zone() == "" && !addr.Is4In6() && addr.Is4() == (family == 0) && endpoint.Port() != 0
}

// Direction describes which addresses the invitation gives to the joining node.
type Direction uint8

const (
	Dial Direction = 1 << iota
	Listen
	Both = Dial | Listen
)

type BootstrapEnvelope struct {
	Local, Peer envelope.Secret
}

// Bootstrap pins one peer and the endpoints approved for the first link.
// DialTo and DialToAlt hold up to one UDP dial address per IP family (when both
// are set, DialTo is IPv4 and DialToAlt is IPv6). ListenAt is an optional UDP
// listen address on the joining node. Envelopes holds UDP receive secrets, with
// IPv4 first. TCPDialTo/TCPDialToAlt and TCPEnvelope/TCPEnvelopeAlt hold up to
// one TCP dial endpoint per IP family in the same canonical order.
type Bootstrap struct {
	PeerID         uint8
	PeerKey        roster.Key
	DialTo         netip.AddrPort
	DialToAlt      netip.AddrPort
	ListenAt       netip.AddrPort
	Envelopes      [2]BootstrapEnvelope
	TCPDialTo      netip.AddrPort
	TCPDialToAlt   netip.AddrPort
	TCPEnvelope    envelope.Secret
	TCPEnvelopeAlt envelope.Secret
}

func (b Bootstrap) Direction() Direction {
	direction := b.udpDirection()
	if b.TCPDialTo.IsValid() || b.TCPDialToAlt.IsValid() {
		direction |= Dial
	}
	return direction
}

func (b Bootstrap) udpDirection() Direction {
	var direction Direction
	if b.DialTo.IsValid() || b.DialToAlt.IsValid() {
		direction |= Dial
	}
	if b.ListenAt.IsValid() {
		direction |= Listen
	}
	return direction
}

// UDPDials returns the approved UDP dial endpoints indexed by IP family (IPv4 first).
func (b Bootstrap) UDPDials() [2]netip.AddrPort {
	var dials [2]netip.AddrPort
	for _, addr := range [2]netip.AddrPort{b.DialTo, b.DialToAlt} {
		if addr.IsValid() {
			dials[bootstrapFamily(addr)] = addr
		}
	}
	return dials
}

// TCPDials returns the approved TCP dial endpoints indexed by IP family (IPv4 first).
func (b Bootstrap) TCPDials() [2]netip.AddrPort {
	var dials [2]netip.AddrPort
	for _, addr := range [2]netip.AddrPort{b.TCPDialTo, b.TCPDialToAlt} {
		if addr.IsValid() {
			dials[bootstrapFamily(addr)] = addr
		}
	}
	return dials
}

// TCPEnvelopes returns the peer TCP receive secrets indexed by IP family (IPv4 first).
func (b Bootstrap) TCPEnvelopes() [2]envelope.Secret {
	var secrets [2]envelope.Secret
	if b.TCPDialTo.IsValid() {
		secrets[bootstrapFamily(b.TCPDialTo)] = b.TCPEnvelope
	}
	if b.TCPDialToAlt.IsValid() {
		secrets[bootstrapFamily(b.TCPDialToAlt)] = b.TCPEnvelopeAlt
	}
	return secrets
}

func bootstrapFamily(a netip.AddrPort) int {
	if a.Addr().Is4() {
		return 0
	}
	return 1
}

// Binds chooses one UDP socket per family. When both directions share a
// family, outgoing packets use the advertised listen port as their source.
func (b Bootstrap) Binds() [2]netip.AddrPort {
	var binds [2]netip.AddrPort
	wildcards := [2]netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}
	for family, dial := range b.UDPDials() {
		if dial.IsValid() {
			binds[family] = netip.AddrPortFrom(wildcards[family], 0)
		}
	}
	if b.ListenAt.IsValid() {
		family := bootstrapFamily(b.ListenAt)
		binds[family] = netip.AddrPortFrom(wildcards[family], b.ListenAt.Port())
	}
	return binds
}

func (b Bootstrap) valid() bool {
	if b.PeerID == 0 || b.PeerID == 255 || b.PeerKey == (roster.Key{}) || b.Direction() == 0 {
		return false
	}
	for _, address := range []netip.AddrPort{b.DialTo, b.DialToAlt, b.ListenAt, b.TCPDialTo, b.TCPDialToAlt} {
		if address == (netip.AddrPort{}) {
			continue
		}
		ip := address.Addr()
		if address.Port() == 0 || !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return false
		}
	}
	if b.DialToAlt.IsValid() && (!b.DialTo.IsValid() || !b.DialTo.Addr().Is4() || !b.DialToAlt.Addr().Is6()) {
		return false
	}
	if b.TCPDialToAlt.IsValid() && (!b.TCPDialTo.IsValid() || !b.TCPDialTo.Addr().Is4() || !b.TCPDialToAlt.Addr().Is6()) {
		return false
	}
	for family, bind := range b.Binds() {
		if !bind.IsValid() && b.Envelopes[family] != (BootstrapEnvelope{}) {
			return false
		}
	}
	return (b.TCPDialTo.IsValid() || b.TCPEnvelope == (envelope.Secret{})) &&
		(b.TCPDialToAlt.IsValid() || b.TCPEnvelopeAlt == (envelope.Secret{}))
}

const (
	bootstrapTCPDial      = 1 << 2
	bootstrapUDPDialAlt   = 1 << 3
	bootstrapTCPDialAlt   = 1 << 4
	bootstrapUDPProfile   = 1
	bootstrapTCPProfile   = 2
	bootstrapEnvelopeFlag = 1 << 7
)

// The peer ID and DH key are followed by endpoint flags and records in UDP
// dial, optional alternate UDP dial, UDP listen, TCP dial, optional alternate
// TCP dial order. Each record starts with its profile, family, little-endian
// port and address. Profile bit 7 adds receive secrets. UDP endpoints in the
// same family share their secrets on the dial record.
func (b Bootstrap) appendTo(dst []byte) []byte {
	dst = append(dst, b.PeerID)
	dst = append(dst, b.PeerKey[:]...)
	flags := byte(b.udpDirection())
	if b.TCPDialTo.IsValid() {
		flags |= bootstrapTCPDial
	}
	if b.DialToAlt.IsValid() {
		flags |= bootstrapUDPDialAlt
	}
	if b.TCPDialToAlt.IsValid() {
		flags |= bootstrapTCPDialAlt
	}
	dst = append(dst, flags)
	if b.DialTo.IsValid() {
		dst = appendBootstrapEndpoint(dst, bootstrapUDPProfile, b.DialTo, b.Envelopes[bootstrapFamily(b.DialTo)])
	}
	if b.DialToAlt.IsValid() {
		dst = appendBootstrapEndpoint(dst, bootstrapUDPProfile, b.DialToAlt, b.Envelopes[bootstrapFamily(b.DialToAlt)])
	}
	if b.ListenAt.IsValid() {
		family := bootstrapFamily(b.ListenAt)
		var keys BootstrapEnvelope
		if !b.UDPDials()[family].IsValid() {
			keys = b.Envelopes[family]
		}
		dst = appendBootstrapEndpoint(dst, bootstrapUDPProfile, b.ListenAt, keys)
	}
	if b.TCPDialTo.IsValid() {
		dst = appendBootstrapEndpoint(dst, bootstrapTCPProfile, b.TCPDialTo, BootstrapEnvelope{Peer: b.TCPEnvelope})
	}
	if b.TCPDialToAlt.IsValid() {
		dst = appendBootstrapEndpoint(dst, bootstrapTCPProfile, b.TCPDialToAlt, BootstrapEnvelope{Peer: b.TCPEnvelopeAlt})
	}
	return dst
}

func appendBootstrapEndpoint(dst []byte, profile byte, address netip.AddrPort, keys BootstrapEnvelope) []byte {
	if keys != (BootstrapEnvelope{}) {
		profile |= bootstrapEnvelopeFlag
	}
	dst = append(dst, profile, byte(4+2*bootstrapFamily(address)))
	dst = binary.LittleEndian.AppendUint16(dst, address.Port())
	dst = append(dst, address.Addr().AsSlice()...)
	if profile&bootstrapEnvelopeFlag != 0 {
		if profile&^bootstrapEnvelopeFlag == bootstrapUDPProfile {
			dst = append(dst, keys.Local[:]...)
		}
		dst = append(dst, keys.Peer[:]...)
	}
	return dst
}

func parseBootstrap(src []byte) (Bootstrap, error) {
	if len(src) < 34 {
		return Bootstrap{}, ErrBootstrap
	}
	flags := src[33]
	allowed := byte(Both) | bootstrapTCPDial | bootstrapUDPDialAlt | bootstrapTCPDialAlt
	if flags == 0 || flags&^allowed != 0 ||
		flags&bootstrapUDPDialAlt != 0 && Direction(flags)&Dial == 0 ||
		flags&bootstrapTCPDialAlt != 0 && flags&bootstrapTCPDial == 0 {
		return Bootstrap{}, ErrBootstrap
	}
	b := Bootstrap{PeerID: src[0], PeerKey: roster.Key(src[1:33])}
	rest := src[34:]
	var seenUDP [2]bool
	for _, endpoint := range []struct {
		bit     byte
		listen  bool
		address *netip.AddrPort
	}{
		{byte(Dial), false, &b.DialTo},
		{bootstrapUDPDialAlt, false, &b.DialToAlt},
		{byte(Listen), true, &b.ListenAt},
	} {
		if flags&endpoint.bit == 0 {
			continue
		}
		address, keys, next, err := parseBootstrapEndpoint(rest, bootstrapUDPProfile)
		if err != nil {
			return Bootstrap{}, err
		}
		family := bootstrapFamily(address)
		if seenUDP[family] {
			if !endpoint.listen || keys != (BootstrapEnvelope{}) {
				return Bootstrap{}, ErrBootstrap
			}
		} else {
			b.Envelopes[family] = keys
			seenUDP[family] = true
		}
		*endpoint.address, rest = address, next
	}
	for _, endpoint := range []struct {
		bit      byte
		address  *netip.AddrPort
		envelope *envelope.Secret
	}{
		{bootstrapTCPDial, &b.TCPDialTo, &b.TCPEnvelope},
		{bootstrapTCPDialAlt, &b.TCPDialToAlt, &b.TCPEnvelopeAlt},
	} {
		if flags&endpoint.bit == 0 {
			continue
		}
		address, keys, next, err := parseBootstrapEndpoint(rest, bootstrapTCPProfile)
		if err != nil {
			return Bootstrap{}, err
		}
		*endpoint.address, *endpoint.envelope, rest = address, keys.Peer, next
	}
	if len(rest) != 0 || !b.valid() {
		return Bootstrap{}, ErrBootstrap
	}
	return b, nil
}

func parseBootstrapEndpoint(src []byte, profile byte) (netip.AddrPort, BootstrapEnvelope, []byte, error) {
	var keys BootstrapEnvelope
	if len(src) < 4 || src[0]&^bootstrapEnvelopeFlag != profile {
		return netip.AddrPort{}, keys, nil, ErrBootstrap
	}
	end := 4
	switch src[1] {
	case 4:
		end += 4
	case 6:
		end += 16
	default:
		return netip.AddrPort{}, keys, nil, ErrBootstrap
	}
	secretStart, size := end, end
	if src[0]&bootstrapEnvelopeFlag != 0 {
		if profile == bootstrapUDPProfile {
			secretStart += len(keys.Local)
		}
		size = secretStart + len(keys.Peer)
	}
	if len(src) < size {
		return netip.AddrPort{}, keys, nil, ErrBootstrap
	}
	ip, _ := netip.AddrFromSlice(src[4:end])
	if size != end {
		if profile == bootstrapUDPProfile {
			keys.Local = envelope.Secret(src[end:secretStart])
		}
		keys.Peer = envelope.Secret(src[secretStart:size])
		if keys == (BootstrapEnvelope{}) {
			return netip.AddrPort{}, keys, nil, ErrBootstrap
		}
	}
	return netip.AddrPortFrom(ip, binary.LittleEndian.Uint16(src[2:4])), keys, src[size:], nil
}

// Invite binds the local request to its assigned node ID, the network key,
// the earliest acceptable revision and the single permitted bootstrap peer.
type Invite struct {
	RequestHash roster.Key
	NetPublic   roster.Key
	NodeID      uint8
	Anchor      roster.Revision
	Bootstrap   Bootstrap
}

func (i Invite) NetID() roster.NetID { return roster.NetID(keys.NetID(i.NetPublic)) }

func (i Invite) Validate() error {
	if i.RequestHash == (roster.Key{}) || i.NetPublic == (roster.Key{}) ||
		i.NodeID == 0 || i.NodeID == 255 || i.Anchor.Version == 0 || i.Anchor.Hash == (roster.Key{}) {
		return ErrInvite
	}
	if !i.Bootstrap.valid() || i.Bootstrap.PeerID == i.NodeID {
		return ErrBootstrap
	}
	return nil
}

// CheckView requires the installed policy to admit the invited peer over at
// least one of the signed profiles. A UDP listen address must still belong to
// the joining node to count as a permitted path. The applied view supplies
// the ordinary dial catalog and revalidates each live link.
func (i Invite) CheckView(v roster.NodeView) error {
	b := i.Bootstrap
	peer := roster.NodeRef{NodeID: b.PeerID, DHPublic: b.PeerKey}
	if v.Self.Identity.NodeID != i.NodeID {
		return ErrWrongNode
	}
	if b.TCPDialTo.IsValid() && admitsProfile(v, peer, roster.TCP) {
		return nil
	}
	if b.udpDirection() == 0 || !admitsProfile(v, peer, roster.UDP) {
		return ErrPeerPolicy
	}
	if b.ListenAt.IsValid() && !slices.ContainsFunc(v.Self.Endpoints, func(ep roster.Endpoint) bool {
		return ep.Profile == roster.UDP && ep.Listen.Port() == b.ListenAt.Port() && slices.Contains(ep.Addresses, b.ListenAt)
	}) {
		return ErrPeerPolicy
	}
	return nil
}

func (i Invite) signedMessage(body []byte) []byte {
	id := i.NetID()
	prefix := append([]byte(inviteDomain), id[:]...)
	return append(prefix, body...)
}

// SignInvite signs the exact anchor chosen by the caller. The caller must
// verify that this peer has durably accepted the revision before delivery.
func SignInvite(key *keys.Network, i Invite) (string, error) {
	signed, err := SignInviteBytes(key, i)
	if err != nil {
		return "", err
	}
	defer clear(signed)
	return InviteText(signed), nil
}

// SignInviteBytes returns a signed invitation that the caller can erase after
// sending it. The bootstrap data may include transport keys.
func SignInviteBytes(key *keys.Network, i Invite) ([]byte, error) {
	if key == nil || key.IsClosed() {
		return nil, keys.ErrClosed
	}
	i.NetPublic = roster.Key(key.SignPublic())
	if err := i.Validate(); err != nil {
		return nil, err
	}
	data := make([]byte, inviteHeader, maxInviteBytes)
	binary.LittleEndian.PutUint16(data[:2], version)
	copy(data[2:34], i.RequestHash[:])
	copy(data[34:66], i.NetPublic[:])
	data[66] = i.NodeID
	binary.LittleEndian.PutUint64(data[67:75], i.Anchor.Version)
	copy(data[75:107], i.Anchor.Hash[:])
	data = i.Bootstrap.appendTo(data)
	binary.LittleEndian.PutUint16(data[107:109], uint16(len(data)-inviteHeader))
	message := i.signedMessage(data)
	defer clear(message)
	sig, err := key.Sign(message)
	if err != nil {
		clear(data)
		return nil, err
	}
	return append(data, sig[:]...), nil
}

func InviteText(signed []byte) string {
	return invitePrefix + base64.RawURLEncoding.EncodeToString(signed)
}

// ParseInvite verifies the signature and binds it to the saved request.
// The caller must persist the invitation before enabling the bootstrap link.
func ParseInvite(text string, request Request) (Invite, error) {
	i, err := VerifyInvite(text)
	if err == nil && request.Hash() != i.RequestHash {
		return Invite{}, ErrWrongNode
	}
	return i, err
}

// VerifyInvite checks the signed envelope. The caller checks that its network
// and recipient are appropriate for the operation.
func VerifyInvite(text string) (Invite, error) {
	if len(text) > MaxInviteText {
		return Invite{}, ErrInvite
	}
	data := decode(text, invitePrefix, inviteHeader+ed25519.SignatureSize, maxInviteBytes)
	defer clear(data)
	if len(data) == 0 || binary.LittleEndian.Uint16(data[:2]) != version {
		return Invite{}, ErrInvite
	}
	size := int(binary.LittleEndian.Uint16(data[107:109]))
	signed := inviteHeader + size
	if size > maxBootstrap || len(data) != signed+ed25519.SignatureSize {
		return Invite{}, ErrInvite
	}
	i := Invite{
		RequestHash: roster.Key(data[2:34]), NetPublic: roster.Key(data[34:66]), NodeID: data[66],
		Anchor: roster.Revision{Version: binary.LittleEndian.Uint64(data[67:75]), Hash: roster.Key(data[75:107])},
	}
	if i.NetPublic == (roster.Key{}) || !ed25519.Verify(i.NetPublic[:], i.signedMessage(data[:signed]), data[signed:]) {
		return Invite{}, ErrInvite
	}
	var err error
	i.Bootstrap, err = parseBootstrap(data[inviteHeader:signed])
	if err != nil {
		return Invite{}, err
	}
	if err := i.Validate(); err != nil {
		return Invite{}, err
	}
	return i, nil
}

// The strict decoder checks the final bits but still skips CR and LF.
// Reject both before decoding to require canonical unpadded text.
func decode(text, prefix string, minBytes, maxBytes int) []byte {
	encoding := base64.RawURLEncoding.Strict()
	if len(text) < len(prefix)+encoding.EncodedLen(minBytes) || len(text) > len(prefix)+encoding.EncodedLen(maxBytes) ||
		text[:len(prefix)] != prefix {
		return nil
	}
	body := text[len(prefix):]
	if strings.ContainsAny(body, "\r\n") {
		return nil
	}
	data, err := encoding.DecodeString(body)
	if err != nil {
		return nil
	}
	return data
}
