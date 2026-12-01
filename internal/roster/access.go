package roster

// Access describes local grants without repeating shared rights or port sets.
// References are one-based. A zero port-set reference means no ports.
type Access struct {
	Names    []Name        `json:"names"`
	PortSets [][]Interval  `json:"port_sets"`
	Rights   []rightRef    `json:"rights"`
	Inbound  []AccessGrant `json:"inbound"`
	Outbound []AccessGrant `json:"outbound"`
}

type AccessGrant struct {
	NodeID uint8  `json:"node_id"`
	Rights uint16 `json:"rights"`
}

// CompactAccess builds tables from the immutable grants of a validated view.
func CompactAccess(names []Name, inbound, outbound []Grant) Access {
	var d dictionary
	references := func(grants []Grant) []AccessGrant {
		if len(grants) == 0 {
			return nil
		}
		refs := make([]AccessGrant, 0, len(grants))
		for _, g := range grants {
			refs = append(refs, AccessGrant{g.Node.NodeID, d.rightID(g.Rights)})
		}
		return refs
	}
	access := Access{Names: names, Inbound: references(inbound), Outbound: references(outbound)}
	access.PortSets, access.Rights = d.ports, d.rights
	return access
}

// GrantRights resolves a reference from the control socket. The returned
// intervals borrow the access table and must remain immutable.
func (a Access) GrantRights(id uint16) (Rights, bool) {
	if id == 0 || int(id) > len(a.Rights) {
		return Rights{}, false
	}
	ref := a.Rights[id-1]
	if int(ref.TCP) > len(a.PortSets) || int(ref.UDP) > len(a.PortSets) || ref.Flags&^7 != 0 {
		return Rights{}, false
	}
	return expandRights(a.PortSets, ref), true
}
