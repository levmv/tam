package roster

import (
	"errors"
	"net/netip"
	"slices"

	"tam/internal/session/envelope"
)

const (
	FormatVersion       = 2
	PayloadVersion      = 1
	SourceVersion       = 4
	LegacySourceVersion = 3
	NodeViewSection     = 1
	NodeServicesSection = 2
	SourceSection       = 3
	MaxMembers          = 254
	MaxParents          = 32
	MaxSections         = 509
	MaxGroups           = 64
	MaxRules            = 4096
	MaxRuleIntervals    = 128
	MaxInboundIntervals = 8192
	// Container ceilings bound authenticated metadata independently of the local
	// own-policy budget. An otherwise valid update with an oversized own view
	// must remain recognizable so policy acceptance can block participation.
	MaxSourceBytes   = 8 << 20
	MaxViewBytes     = 32 << 20
	MaxModuleBytes   = 4 << 20
	MaxBodyBytes     = 64 << 20
	MaxServiceBytes  = 32 << 10
	DefaultViewBytes = 2 << 20
	// Limit the port sets shared by both filter directions to leave room
	// for old and new kernel tables during replacement.
	DefaultViewStoredIntervals = 16 << 10
	// Retain the larger codec ceiling for probes of previously accepted views.
	MaxViewStoredIntervals = 1 << 19
	MaxHeaderBytes         = 48 + 40*MaxParents
	SignatureSize          = 64
	// MaxDocumentBytes bounds stored bytes in a complete receive assembly,
	// including the largest signed header; each retained file has this budget.
	MaxDocumentBytes = MaxHeaderBytes + SignatureSize + MaxBodyBytes
)

// supportedSourceVersion reports whether the decoder can open a Source payload
// version. Legacy v3 rosters migrate mobile exit ownership onto each profile.
func supportedSourceVersion(version uint16) bool {
	return version == SourceVersion || version == LegacySourceVersion
}

var (
	ErrSize      = errors.New("roster: size limit exceeded")
	ErrValue     = errors.New("roster: invalid field value")
	ErrJSON      = errors.New("roster: invalid JSON schema")
	ErrVersion   = errors.New("roster: unsupported version")
	ErrSignature = errors.New("roster: invalid signature")
	ErrHash      = errors.New("roster: hash mismatch")
	ErrNetwork   = errors.New("roster: network identity or prefixes changed")
	ErrHistory   = errors.New("roster: missing or incompatible linear history")
	ErrSection   = errors.New("roster: section authentication failed")
	ErrRandom    = errors.New("roster: randomness unavailable")
)

// Limits bounds local plaintext processing and the total accepted body. Section
// metadata is checked against the container ceilings, not View/Source/Module:
// those local byte budgets are enforced before loading or opening a section.
// ViewIntervals bounds stored dictionary intervals before allocation.
// Repeated references share one entry. Separately stored copies count again.
// Every budget must be positive. Publishing enforces all budgets before signing.
type Limits struct {
	Source, View, Module, Body int
	ViewIntervals              int
}

func DefaultLimits() Limits {
	return Limits{MaxSourceBytes, DefaultViewBytes, MaxModuleBytes, MaxBodyBytes, DefaultViewStoredIntervals}
}

func (l Limits) Validate() error {
	if l.Source < 1 || l.Source > MaxSourceBytes || l.View < 1 || l.View > MaxViewBytes ||
		l.Module < 1 || l.Module > MaxModuleBytes || l.Body < 1 || l.Body > MaxBodyBytes ||
		l.ViewIntervals < 1 || l.ViewIntervals > MaxViewStoredIntervals {
		return ErrSize
	}
	return nil
}

func (l Limits) sectionLimit(typ uint8) int {
	switch typ {
	case NodeViewSection:
		return l.View
	case NodeServicesSection:
		return l.Module
	case SourceSection:
		return l.Source
	}
	return 0
}

type Key [32]byte
type NetID [16]byte
type WrappedKey [80]byte
type Ciphertext []byte

// Identity binds a node's X25519 handshake key and Ed25519 signing key to its
// NodeID. Changing either key creates a new node identity.
type Identity struct {
	NodeID     uint8 `json:"node_id"`
	DHPublic   Key   `json:"dh_pub"`
	SignPublic Key   `json:"sign_pub"`
}

// NodeRef references a node by NodeID and its current X25519 public key. If the
// ID is reassigned to a different DH key, existing group memberships and rules
// fail validation until explicitly updated, preventing silent reuse of rights.
type NodeRef struct {
	NodeID   uint8 `json:"node_id"`
	DHPublic Key   `json:"dh_pub"`
}

func (i Identity) Ref() NodeRef { return NodeRef{i.NodeID, i.DHPublic} }

// Member is a public Service.Members entry containing SHA-256 hashes of a node's
// X25519 and Ed25519 public keys, without revealing the keys or hostname. A node
// can check whether its identity was removed or replaced before decrypting an
// update's sections.
type Member struct {
	NodeID   uint8 `json:"node_id"`
	DHHash   Key   `json:"dh_hash"`
	SignHash Key   `json:"sign_hash"`
}

// Service is the roster's unencrypted network metadata. NetPublic verifies
// document signatures; AdminPublic is the X25519 recipient key for Source.
// These keys, NetID and the IP prefixes cannot change after installation.
// Members are sorted by NodeID and have unique hashes within each key kind.
type Service struct {
	NetID       NetID        `json:"net_id"`
	NetPublic   Key          `json:"net_public"`
	AdminPublic Key          `json:"admin_public"`
	IPv4        netip.Prefix `json:"ipv4"`
	IPv6        netip.Prefix `json:"ipv6"`
	Members     []Member     `json:"members"`
}

// Descriptor identifies a section's recipient, type and plaintext size.
// Recipient 0 is reserved for the administrator; PlainLength excludes the AEAD
// tag. An unknown nonzero PayloadVersion is valid metadata, allowing callers to
// authenticate an update before deciding whether they can use its contents.
type Descriptor struct {
	Recipient      uint8  `json:"recipient_node_id"`
	KeyHash        Key    `json:"recipient_key_hash"`
	Type           uint8  `json:"section_type"`
	PayloadVersion uint16 `json:"payload_version"`
	PlainLength    uint32 `json:"plain_length"`
}

// Section wraps a fresh 32-byte key in an 80-byte Noise N message, then carries
// PlainLength+16 bytes of ciphertext under that key. Only the recipient opens it;
// the document signature supplies authorship, which Noise N alone does not.
type Section struct {
	Descriptor
	WrappedKey WrappedKey `json:"wrapped_key"`
	Ciphertext Ciphertext `json:"ciphertext"`
}

// Body has one source section, one view per member and optional service sections.
// Sections use (recipient,type) order with no duplicates. Peer payloads stay opaque.
type Body struct {
	Service  Service   `json:"service"`
	Sections []Section `json:"sections"`
}

// Functions enables services on this node; it grants no caller rights.
// ExitIPv6 requires Exit and enables full-tunnel L3 IPv6 VPN egress.
type Functions struct {
	Relay    bool `json:"relay"`
	Exit     bool `json:"exit"`
	Lan      bool `json:"lan"`
	ExitIPv6 bool `json:"exit_ipv6,omitzero"`
}

// The maximum rate keeps the bytes-per-second value within the kernel profile.
const (
	ExitBytesPerMbps = 125_000
	MaxExitMbps      = (1<<32 - 1) / ExitBytesPerMbps
)

// Profile identifies a transport in the pair's access policy.
type Profile string

const (
	TCP Profile = "tcp"
	UDP Profile = "udp"
	WSS Profile = "wss"
)

// Endpoint configures a listener and its advertised dial destination. A node
// may have one IPv4 and one IPv6 listener per IP profile, and one WSS listener.
// Endpoints are sorted by Name. Bind addresses and Unix socket paths stay in
// the node's own view. IP dial addresses use the listener's address family.
type Endpoint struct {
	Name      string           `json:"name"`
	Profile   Profile          `json:"profile"`
	Listen    netip.AddrPort   `json:"listen"`
	Addresses []netip.AddrPort `json:"addresses"`
	Envelope  envelope.KeySet  `json:"-"`
	WSSSocket string           `json:"wss_socket,omitempty"`
	WSSURL    string           `json:"-"` // Includes the private Upgrade path.
}

type RelayMode uint8

const (
	RelayNone RelayMode = iota
	RelayAll
	RelayList
)

// RelaySelection configures this node's background connections to relays.
// Only RelayList stores node references, in NodeID order. The compiler skips
// the node itself and any peer without the relay role.
type RelaySelection struct {
	Mode  RelayMode `json:"mode"`
	Nodes []NodeRef `json:"nodes"`
}

type SourceNode struct {
	Identity  Identity  `json:"identity"`
	Name      string    `json:"name"`
	Functions Functions `json:"functions"`
	// ExitMaxMbps caps the total bandwidth of this node's Internet exit.
	// Zero leaves the bandwidth to the local daemon configuration.
	ExitMaxMbps   uint32         `json:"exit_max_mbps,omitzero"`
	Endpoints     []Endpoint     `json:"endpoints"`
	ConnectRelays RelaySelection `json:"connect_relays"`
}

// Group is a non-nested set of nodes for access rules. "members" is implicit,
// and stored group names have no special authorization semantics.
type Group struct {
	Name    string    `json:"name"`
	Members []NodeRef `json:"members"`
}

// Selector identifies a rule's source or destination:
//   - "group" sets Group and leaves Node nil.
//   - "members" selects all nodes and leaves both Group and Node unset.
//   - "node" sets Node and leaves Group empty.
//
// Selectors sort lexicographically by Kind (group, members, node), then by
// group name or NodeID. Rules sort by source selector, then destination selector.
type Selector struct {
	Kind  string   `json:"kind"`
	Node  *NodeRef `json:"node,omitzero"`
	Group string   `json:"group,omitzero"`
}

// Interval is inclusive [lo,hi], 1..65535. Lists are sorted, disjoint and do not
// touch; the compiler unions rules without enumerating every allowed port.
type Interval [2]uint16

// Rights governs new A->B connections. Replies use kernel connection state;
// TCP/UDP does not imply Echo/Exit/Lan. Source rules can retain disabled service
// grants; compiled incoming service grants require the service to be enabled.
type Rights struct {
	TCP  []Interval `json:"tcp"`
	UDP  []Interval `json:"udp"`
	Echo bool       `json:"echo"`
	Exit bool       `json:"exit"`
	Lan  bool       `json:"lan"`
}

func (r Rights) Empty() bool {
	return len(r.TCP) == 0 && len(r.UDP) == 0 && !r.Echo && !r.Exit && !r.Lan
}

// Equal compares canonical grants. Nil and empty port lists both grant no ports.
func (r Rights) Equal(other Rights) bool {
	return r.Echo == other.Echo && r.Exit == other.Exit && r.Lan == other.Lan &&
		slices.Equal(r.TCP, other.TCP) && slices.Equal(r.UDP, other.UDP)
}

// Proxy admits the service channel. The proxy checks Exit or Lan again for
// the actual destination once it has parsed the request and resolved the name.
func (r Rights) Proxy() bool { return r.Exit || r.Lan }

type Rule struct {
	Source      Selector `json:"source"`
	Destination Selector `json:"destination"`
	Rights      Rights   `json:"rights"`
}

// Source is administrator-only plaintext, not a daemon configuration. Nodes use
// ID order, groups use name order and rules use selector-pair order. A selector
// pair occurs once; empty rules are rejected instead of silently normalized.
type Source struct {
	PayloadVersion uint16         `json:"payload_version"`
	Nodes          []SourceNode   `json:"nodes"`
	Groups         []Group        `json:"groups"`
	Rules          []Rule         `json:"rules"`
	DNSAliases     []DNSAlias     `json:"dns_aliases,omitzero"` // Name order.
	MobileEntries  []MobileEntry  `json:"-"`                    // NodeID order.
	MobileClients  []MobileClient `json:"-"`                    // Name order.
}

// LocalNode intentionally omits source groups and relay selectors.
type LocalNode struct {
	Identity    Identity   `json:"identity"`
	Name        string     `json:"name"`
	Functions   Functions  `json:"functions"`
	ExitMaxMbps uint32     `json:"exit_max_mbps,omitzero"`
	Endpoints   []Endpoint `json:"endpoints"`
}

// Peer provides a remote node's public keys and advertised capabilities. Some
// peers appear only so the local node can verify their signed LSAs. ExitIPv6
// is disclosed only when the recipient has an outbound Exit grant to this peer.
// Session permission requires an Admission entry; application access requires
// Inbound/Outbound grants.
type Peer struct {
	Identity Identity `json:"identity"`
	Relay    bool     `json:"relay"`
	ExitIPv6 bool     `json:"exit_ipv6,omitzero"`
}
type Grant struct {
	Node   NodeRef `json:"node"`
	Rights Rights  `json:"rights"`
}

// Admission lets either peer initiate an E2E session and use diagnostic CTRL.
// Inbound and Outbound govern IP traffic and services.
//
// Profiles is a wire-format bitmask of direct link transports (empty limits an
// admission to relayed sessions). The ACL compiler currently emits all profiles
// {TCP, UDP, WSS} for every admitted pair because Source has no per-pair
// transport selector; the field is retained for PayloadVersion 1 compatibility.
type Admission struct {
	Node     NodeRef   `json:"node"`
	Profiles []Profile `json:"profiles"`
	// UDPEnvelope holds the peer's IPv4 and IPv6 receive credentials. An
	// admitted link can reply without learning the peer's dial addresses.
	UDPEnvelope [2]envelope.KeySet `json:"-"`
}
type Name struct {
	NodeID uint8  `json:"node_id"`
	Name   string `json:"name"`
}
type DialEndpoint struct {
	Name      string           `json:"name"`
	Profile   Profile          `json:"profile"`
	Addresses []netip.AddrPort `json:"addresses"`
	Envelope  envelope.KeySet  `json:"-"` // TCP uses the listener's key for both directions.
	WSSURL    string           `json:"-"`
}
type Dial struct {
	Node      NodeRef        `json:"node"`
	Endpoints []DialEndpoint `json:"endpoints"`
}

// LSAGrant tells a relay which authors' signed LSAs it may forward to Recipient
// and which targets it may describe in ROUTE replies to that recipient. The
// compiler sets Authors to Recipient's own NodeView.LSAAuthors list.
type LSAGrant struct {
	Recipient NodeRef `json:"recipient"`
	Authors   []uint8 `json:"authors"`
}

// Module declares an optional service and its section version. Its section
// metadata is checked separately by Document.ModuleSection.
type Module struct {
	Type           uint8  `json:"section_type"`
	PayloadVersion uint16 `json:"payload_version"`
}

// NodeView is the policy and peer directory compiled for one node. Source rules
// and group selectors have been resolved into pairwise grants and admissions.
//
// Node lists are sorted by NodeID; Modules is sorted by section type. Peers
// excludes Self and supplies keys for session admission and LSA verification.
// Compiled views include Self in Names and LSAAuthors. Other names and dial
// addresses are disclosed only for Outbound destinations and selected Background
// relays, so incoming-only callers do not appear in that directory.
//
// Only relays receive LSAGrants, with one entry per admitted peer. Decoded TCP
// and UDP interval slices may be shared between grants and must remain read-only.
type NodeView struct {
	PayloadVersion uint16      `json:"payload_version"`
	Self           LocalNode   `json:"self"`
	Peers          []Peer      `json:"peers"`
	Inbound        []Grant     `json:"inbound"`
	Outbound       []Grant     `json:"outbound"`
	Admissions     []Admission `json:"admissions"`
	Background     []NodeRef   `json:"background"`
	Names          []Name      `json:"names"`
	Dial           []Dial      `json:"dial"`
	LSAAuthors     []uint8     `json:"lsa_authors"`
	LSAGrants      []LSAGrant  `json:"lsa_grants"`
	Modules        []Module    `json:"modules"`
}
