package netpolicy

import (
	"crypto/sha256"
	"encoding/binary"

	"tam/internal/roster"
	"tam/internal/rostersync"
)

type permissionGroup struct {
	direction, protocol string
	portSet             int
	nodes               []uint8
}
type permissionSets struct {
	ports  [][]roster.Interval
	groups []permissionGroup
	echo   [2][]uint8
}

// Share each distinct port set across peers, directions and IP families.
// Expanding address/port concatenations would multiply a reused view dictionary
// by the number of peers and turn a small policy into a large kernel ruleset.
func collectSets(p *rostersync.Policy) permissionSets {
	var s permissionSets
	if p == nil {
		return s
	}
	type groupKey struct {
		direction, protocol string
		ports               int
	}
	portIDs := make(map[[32]byte]int)
	groups := make(map[groupKey]int)
	for direction, grants := range [][]roster.Grant{p.View.Inbound, p.View.Outbound} {
		name := "in"
		if direction == 1 {
			name = "out"
		}
		for _, g := range grants {
			if g.Rights.Echo {
				s.echo[direction] = append(s.echo[direction], g.Node.NodeID)
			}
			for protocol, ports := range [][]roster.Interval{g.Rights.TCP, g.Rights.UDP} {
				if len(ports) == 0 {
					continue
				}
				h := sha256.New()
				var raw [4]byte
				for _, p := range ports {
					binary.BigEndian.PutUint16(raw[:2], p[0])
					binary.BigEndian.PutUint16(raw[2:], p[1])
					_, _ = h.Write(raw[:])
				}
				var sum [32]byte
				h.Sum(sum[:0])
				id, exists := portIDs[sum]
				if !exists {
					id = len(s.ports)
					portIDs[sum] = id
					s.ports = append(s.ports, ports)
				}
				proto := "tcp"
				if protocol == 1 {
					proto = "udp"
				}
				key := groupKey{name, proto, id}
				group, exists := groups[key]
				if !exists {
					group = len(s.groups)
					groups[key] = group
					s.groups = append(s.groups, permissionGroup{direction: name, protocol: proto, portSet: id})
				}
				s.groups[group].nodes = append(s.groups[group].nodes, g.Node.NodeID)
			}
		}
	}
	return s
}
