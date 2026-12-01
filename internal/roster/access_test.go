package roster

import (
	"encoding/json/v2"
	"slices"
	"testing"
)

func TestCompactAccessSharesLargePortSets(t *testing.T) {
	ports := make([]Interval, MaxInboundIntervals)
	for i := range ports {
		port := uint16(2*i + 1)
		ports[i] = Interval{port, port}
	}
	var outbound []Grant
	for id := 2; id <= MaxMembers; id++ {
		outbound = append(outbound, Grant{Node: NodeRef{NodeID: uint8(id)}, Rights: Rights{TCP: ports, UDP: ports, Echo: true}})
	}
	access := CompactAccess(nil, nil, outbound)
	if len(access.PortSets) != 1 || len(access.Rights) != 1 || len(access.Outbound) != MaxMembers-1 {
		t.Fatal("repeated grants expanded the port or rights table")
	}
	data, err := json.Marshal(access)
	if err != nil || len(data) > 256<<10 {
		t.Fatalf("shared access output has %d bytes: %v", len(data), err)
	}
	var decoded Access
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	last := decoded.Outbound[len(decoded.Outbound)-1]
	rights, ok := decoded.GrantRights(last.Rights)
	if !ok || last.NodeID != MaxMembers || !rights.Echo || !slices.Equal(rights.TCP, ports) || !slices.Equal(rights.UDP, ports) {
		t.Fatal("the compact view changed the grant")
	}
}
