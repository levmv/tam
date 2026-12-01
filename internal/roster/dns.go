package roster

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	MaxDNSAliases = 128
	maxDNSName    = 253
)

// DNSAlias gives an application hostname the ordinary mesh addresses of Node.
// Names are exact, lowercase and stored without the final DNS root dot.
type DNSAlias struct {
	Name string  `json:"name"`
	Node NodeRef `json:"node"`
}

func ValidDNSAliasName(name string) bool {
	if len(name) > maxDNSName || !strings.Contains(name, ".") ||
		strings.HasSuffix(name, ".tam") || strings.HasSuffix(name, ".local") || strings.HasSuffix(name, ".localhost") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	return validHostname(name)
}

func validHostname(name string) bool {
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return false
			}
		}
	}
	return name != ""
}

// CanResolve provides service names to the destination itself and to callers
// with a TCP grant. Transport neighbors can have mesh names without this grant.
func (v NodeView) CanResolve(node NodeRef) bool {
	if node == v.Self.Identity.Ref() {
		return true
	}
	i, ok := slices.BinarySearchFunc(v.Outbound, node.NodeID, func(grant Grant, id uint8) int {
		return int(grant.Node.NodeID) - int(id)
	})
	return ok && v.Outbound[i].Node == node && len(v.Outbound[i].Rights.TCP) != 0
}

func validateDNSAliases(aliases []DNSAlias, allowed func(NodeRef) bool) error {
	if len(aliases) > MaxDNSAliases {
		return ErrSize
	}
	last := ""
	for _, alias := range aliases {
		if alias.Name <= last || !ValidDNSAliasName(alias.Name) || !allowed(alias.Node) {
			return ErrValue
		}
		last = alias.Name
	}
	return nil
}
