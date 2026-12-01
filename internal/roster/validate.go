package roster

import (
	"crypto/sha256"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"tam/internal/keys"
	"tam/internal/session/envelope"
)

func validID(id uint8) bool  { return id != 0 && id != 255 }
func KeyHash(public Key) Key { return Key(sha256.Sum256(public[:])) }

// ValidLabel accepts 1..63 lowercase ASCII letters, digits and hyphens, starting
// with a letter and ending with a letter or digit.
func ValidLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// ValidNodeName accepts labels other than node-<digits> (such as node-1 or
// node-007). That spelling is reserved for numeric node-ID aliases in DNS/CLI.
func ValidNodeName(s string) bool {
	if !ValidLabel(s) {
		return false
	}
	if tail, ok := strings.CutPrefix(s, "node-"); ok && tail != "" {
		alias := true
		for _, c := range []byte(tail) {
			if c < '0' || c > '9' {
				alias = false
			}
		}
		if alias {
			return false
		}
	}
	return true
}

func ValidateService(s Service) error {
	if s.NetPublic == (Key{}) || s.AdminPublic == (Key{}) || s.NetID != NetID(keys.NetID([32]byte(s.NetPublic))) {
		return ErrNetwork
	}
	if !s.IPv4.IsValid() || !s.IPv4.Addr().Is4() || s.IPv4.Bits() != 24 || s.IPv4 != s.IPv4.Masked() ||
		!s.IPv6.IsValid() || !s.IPv6.Addr().Is6() || s.IPv6.Addr().As16()[0] != 0xfd || s.IPv6.Bits() != 48 ||
		s.IPv6 != s.IPv6.Masked() || s.IPv6.Addr().Zone() != "" {
		return ErrValue
	}
	if len(s.Members) > MaxMembers {
		return ErrSize
	}
	dh, sign := make(map[Key]bool, len(s.Members)), make(map[Key]bool, len(s.Members))
	var previous uint8
	for _, member := range s.Members {
		if !validID(member.NodeID) || member.NodeID <= previous || member.DHHash == (Key{}) || member.SignHash == (Key{}) || dh[member.DHHash] || sign[member.SignHash] {
			return ErrValue
		}
		previous = member.NodeID
		dh[member.DHHash], sign[member.SignHash] = true, true
	}
	return nil
}

func (s Service) Member(id uint8) (Member, bool) {
	for _, member := range s.Members {
		if member.NodeID == id {
			return member, true
		}
	}
	return Member{}, false
}

func CheckIdentity(identity Identity, service Service) error {
	member, ok := service.Member(identity.NodeID)
	if !ok || !validID(identity.NodeID) || identity.DHPublic == (Key{}) || identity.SignPublic == (Key{}) ||
		member.DHHash != KeyHash(identity.DHPublic) || member.SignHash != KeyHash(identity.SignPublic) {
		return ErrValue
	}
	return nil
}

func profilesValid(profiles []Profile) bool {
	var previous Profile
	for _, p := range profiles {
		if (p != TCP && p != UDP && p != WSS) || p <= previous {
			return false
		}
		previous = p
	}
	return len(profiles) <= 3
}

func hasProfile(profiles []Profile, profile Profile) bool {
	return slices.Contains(profiles, profile)
}

func validAddress(address netip.AddrPort, listen bool) bool {
	if !address.IsValid() || address.Port() == 0 {
		return false
	}
	a := address.Addr()
	if a.Is4In6() || a.Zone() != "" || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return listen || !a.IsUnspecified()
}

func addressesValid(addresses []netip.AddrPort, family int) bool {
	if len(addresses) > 16 {
		return false
	}
	var previous netip.AddrPort
	for _, address := range addresses {
		if !validAddress(address, false) || (previous.IsValid() && previous.Compare(address) >= 0) {
			return false
		}
		if family == 4 && !address.Addr().Is4() || family == 6 && address.Addr().Is4() {
			return false
		}
		previous = address
	}
	return true
}

const (
	maxEndpoints = 5 // UDP4, UDP6, TCP4, TCP6, WSS.
	MaxWSSURL    = 1024
	maxWSSSocket = 107 // Linux sockaddr_un.sun_path, leaving room for NUL.
)

// ValidWSSURL requires a DNS name for TLS and an explicit Upgrade path.
func ValidWSSURL(raw string) bool {
	if len(raw) > MaxWSSURL {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "wss" || u.User != nil || u.ForceQuery || u.RawQuery != "" ||
		strings.Contains(raw, "#") || !strings.HasPrefix(u.Path, "/") || u.Path == "/" {
		return false
	}
	host := u.Hostname()
	if host == "" || len(host) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	if u.Host != host {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 || u.Host != host+":"+u.Port() {
			return false
		}
	}
	return validHostname(strings.ToLower(host))
}

// endpointSlot checks a profile and its compatible fields. address represents
// the family's first dial address or a local listener.
func endpointSlot(profile Profile, address netip.AddrPort, wssURL string, keys envelope.KeySet) (int, error) {
	if profile == WSS {
		if address.IsValid() || !ValidWSSURL(wssURL) || keys != (envelope.KeySet{}) {
			return 0, ErrValue
		}
		return 4, nil
	}
	if profile != UDP && profile != TCP {
		return 0, ErrVersion
	}
	if !address.IsValid() || wssURL != "" || !keys.Valid() || profile == TCP && keys.Current == (envelope.Secret{}) {
		return 0, ErrValue
	}
	index := 0
	if address.Addr().Is6() {
		index++
	}
	if profile == TCP {
		index += 2
	}
	return index, nil
}

func validateEndpoints(endpoints []Endpoint) error {
	if len(endpoints) > maxEndpoints {
		return ErrSize
	}
	previous := ""
	var used [maxEndpoints]bool
	for _, endpoint := range endpoints {
		index, err := endpointSlot(endpoint.Profile, endpoint.Listen, endpoint.WSSURL, endpoint.Envelope)
		if err != nil {
			return err
		}
		if !ValidLabel(endpoint.Name) || endpoint.Name <= previous || used[index] {
			return ErrValue
		}
		if endpoint.Profile == WSS {
			if len(endpoint.Addresses) != 0 || !ValidWSSSocket(endpoint.WSSSocket) {
				return ErrValue
			}
		} else {
			family := 6
			if endpoint.Listen.Addr().Is4() {
				family = 4
			}
			if endpoint.WSSSocket != "" || !validAddress(endpoint.Listen, true) || !addressesValid(endpoint.Addresses, family) {
				return ErrValue
			}
		}
		used[index], previous = true, endpoint.Name
	}
	return nil
}

// ValidWSSSocket requires a clean, absolute filesystem path for a Unix socket.
func ValidWSSSocket(socket string) bool {
	return len(socket) <= maxWSSSocket && path.IsAbs(socket) && socket != "/" &&
		path.Clean(socket) == socket && !strings.ContainsRune(socket, 0)
}

func validateLocal(identity Identity, name string, endpoints []Endpoint, service Service) error {
	if err := CheckIdentity(identity, service); err != nil {
		return err
	}
	if !ValidNodeName(name) {
		return ErrValue
	}
	return validateEndpoints(endpoints)
}

func ValidateRights(rights Rights, maxIntervals int) error {
	if len(rights.TCP) > maxIntervals || len(rights.UDP) > maxIntervals {
		return ErrSize
	}
	for _, intervals := range [][]Interval{rights.TCP, rights.UDP} {
		var last int
		for _, interval := range intervals {
			if interval[0] == 0 || interval[0] > interval[1] || last != 0 && int(interval[0]) <= last+1 {
				return ErrValue
			}
			last = int(interval[1])
		}
	}
	return nil
}

func refValid(ref NodeRef, identities *[256]Identity) bool {
	return validID(ref.NodeID) && identities[ref.NodeID].NodeID == ref.NodeID && identities[ref.NodeID].DHPublic == ref.DHPublic
}

func refsValid(refs []NodeRef, identities *[256]Identity) bool {
	var previous uint8
	for _, ref := range refs {
		if ref.NodeID <= previous || !refValid(ref, identities) {
			return false
		}
		previous = ref.NodeID
	}
	return len(refs) <= MaxMembers
}

func selectorValid(selector Selector, identities *[256]Identity, groups map[string]bool) bool {
	switch selector.Kind {
	case "members":
		return selector.Node == nil && selector.Group == ""
	case "node":
		return selector.Node != nil && selector.Group == "" && refValid(*selector.Node, identities)
	case "group":
		return selector.Node == nil && groups[selector.Group]
	}
	return false
}

// CompareSelector orders canonical administrative rule selectors.
func CompareSelector(a, b Selector) int {
	if order := strings.Compare(a.Kind, b.Kind); order != 0 {
		return order
	}
	switch a.Kind {
	case "node":
		return int(a.Node.NodeID) - int(b.Node.NodeID)
	case "group":
		return strings.Compare(a.Group, b.Group)
	}
	return 0
}

// ValidateSource checks schema limits, current identity references and canonical
// ordering. It preserves source grants to disabled services; resolving rules and
// filtering them into effective pairs is the compiler's separate responsibility.
func ValidateSource(src Source, service Service) error {
	if src.PayloadVersion != SourceVersion {
		return ErrVersion
	}
	if err := ValidateService(service); err != nil {
		return err
	}
	if len(src.Nodes) != len(service.Members) || len(src.Groups) > MaxGroups || len(src.Rules) > MaxRules {
		return ErrSize
	}
	var identities [256]Identity
	names := make(map[string]bool, len(src.Nodes))
	var previous uint8
	for _, n := range src.Nodes {
		if n.Identity.NodeID <= previous || names[n.Name] || n.ExitMaxMbps > MaxExitMbps || n.Functions.ExitIPv6 && !n.Functions.Exit {
			return ErrValue
		}
		if err := validateLocal(n.Identity, n.Name, n.Endpoints, service); err != nil {
			return err
		}
		identities[n.Identity.NodeID], names[n.Name], previous = n.Identity, true, n.Identity.NodeID
	}
	groups := make(map[string]bool, len(src.Groups))
	lastName := ""
	for _, group := range src.Groups {
		if !ValidLabel(group.Name) || group.Name == "members" || group.Name <= lastName || !refsValid(group.Members, &identities) {
			return ErrValue
		}
		groups[group.Name], lastName = true, group.Name
	}
	for _, n := range src.Nodes {
		r := n.ConnectRelays
		switch r.Mode {
		case RelayNone, RelayAll:
			if len(r.Nodes) != 0 {
				return ErrValue
			}
		case RelayList:
			if len(r.Nodes) == 0 || !refsValid(r.Nodes, &identities) {
				return ErrValue
			}
		default:
			return ErrValue
		}
	}
	var last *Rule
	for i := range src.Rules {
		rule := &src.Rules[i]
		if !selectorValid(rule.Source, &identities, groups) || !selectorValid(rule.Destination, &identities, groups) || rule.Rights.Empty() {
			return ErrValue
		}
		if err := ValidateRights(rule.Rights, MaxRuleIntervals); err != nil {
			return err
		}
		if last != nil {
			order := CompareSelector(last.Source, rule.Source)
			if order > 0 || order == 0 && CompareSelector(last.Destination, rule.Destination) >= 0 {
				return ErrValue
			}
		}
		last = rule
	}
	if err := validateDNSAliases(src.DNSAliases, func(ref NodeRef) bool { return refValid(ref, &identities) }); err != nil {
		return err
	}
	return validateMobileSource(src, &identities)
}

// CheckNetwork enforces the pins retained from the first installed document.
func CheckNetwork(next, installed Service) error {
	if next.NetID != installed.NetID || next.NetPublic != installed.NetPublic || next.AdminPublic != installed.AdminPublic || next.IPv4 != installed.IPv4 || next.IPv6 != installed.IPv6 {
		return ErrNetwork
	}
	return nil
}
