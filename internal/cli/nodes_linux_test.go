package cli

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"tam/internal/acl"
	"tam/internal/ctl"
	"tam/internal/join"
	"tam/internal/keys"
	"tam/internal/node"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestApproveNodeWithGroups(t *testing.T) {
	f, err := testnet.New([32]byte{1}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	newRequest := func(seed byte) join.Request {
		key := keys.DeriveNode([32]byte{seed})
		defer key.Close()
		return join.Request{DHPublic: roster.Key(key.DHPublic()), SignPublic: roster.Key(key.SignPublic())}
	}
	configure := func(n *roster.SourceNode) error {
		n.Functions.Exit = true
		return nil
	}
	approve := func(request join.Request, groups []string, replace bool) (uint8, bool, error) {
		return approveNode(&f.Service, &f.Source, request, "server", groups, replace, 1, configure)
	}
	request := newRequest(2)
	if _, _, err := approve(request, []string{"exits", "missing"}, false); err == nil {
		t.Fatal("approval accepted an unknown group")
	}
	if len(f.Service.Members) != 1 || len(f.Source.Nodes) != 1 || len(f.Source.Groups[0].Members) != 0 {
		t.Fatal("invalid group left a partial approval")
	}
	id, changed, err := approve(request, []string{"exits", "exits"}, false)
	if id != 2 || !changed || err != nil {
		t.Fatalf("approval returned %d, %t, %v", id, changed, err)
	}
	policy, err := acl.Compile(f.Service, f.Source, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, _ := policy.View(1)
	if len(view.Outbound) != 1 || !view.Outbound[0].Rights.Exit {
		t.Fatal("the initial approval did not enable the shared exit")
	}
	if _, changed, err := approve(request, []string{"trusted"}, false); changed || err != nil || len(f.Source.Groups[1].Members) != 1 {
		t.Fatalf("reissuing changed the approved policy: %t, %v", changed, err)
	}
	mismatch := request
	mismatch.SignPublic = newRequest(3).SignPublic
	if _, _, err := approve(mismatch, nil, false); err == nil {
		t.Fatal("reissued an invitation with a different signing key")
	}
	old := f.Source.Nodes[1].Identity.Ref()
	entryNode := f.Source.Nodes[0].Identity.Ref()
	client := roster.MobileClient{Name: "phone", Entry: old, Exit: old, Mesh: true, Secret: [16]byte{1}, Salt: [16]byte{2}}
	other := roster.MobileClient{Name: "friend", Entry: entryNode, Exit: old, Mesh: false, Secret: [16]byte{3}, Salt: [16]byte{4}}
	f.Source.MobileEntries = []roster.MobileEntry{
		{Node: entryNode, MobileListener: roster.MobileListener{Socket: "/run/tam/mobile-a.sock", URL: "wss://a.example.test/mobile"}},
		{Node: old, MobileListener: roster.MobileListener{Socket: "/run/tam/mobile.sock", URL: "wss://server.example.test/mobile"}},
	}
	f.Source.MobileClients = []roster.MobileClient{other, client}
	f.Source.DNSAliases = []roster.DNSAlias{{Name: "app.example.net", Node: old}}
	if replacement, changed, err := approve(newRequest(3), []string{"trusted"}, true); replacement != id || !changed || err != nil {
		t.Fatalf("replacement returned %d, %t, %v", replacement, changed, err)
	}
	ref := f.Source.Nodes[1].Identity.Ref()
	for _, group := range f.Source.Groups {
		if members := group.Members; len(members) == 0 || members[len(members)-1] != ref {
			t.Fatalf("replacement lost membership in %s", group.Name)
		}
	}
	replacedFriend, replacedPhone := f.Source.MobileClients[0], f.Source.MobileClients[1]
	if replacedPhone.Entry != ref || replacedPhone.Exit != ref || !replacedPhone.Mesh ||
		replacedPhone.Secret == client.Secret || replacedPhone.Salt == client.Salt {
		t.Fatal("replacement left an old entry credential, exit identity, or lost mesh scope")
	}
	if replacedFriend.Entry != entryNode || replacedFriend.Exit != ref || replacedFriend.Mesh ||
		replacedFriend.Secret != other.Secret || replacedFriend.Salt != other.Salt {
		t.Fatal("replacing an exit node did not retarget another entry's profile without rotating its secret")
	}
	if _, err := acl.Compile(f.Service, f.Source, roster.DefaultLimits()); err != nil {
		t.Fatalf("replacement left stale service settings: %v", err)
	}
	removeNode(&f.Service, &f.Source, 1)
	if len(f.Source.MobileEntries) != 1 || len(f.Source.MobileClients) != 1 {
		t.Fatalf("removing replaced node left stale mobile entries/clients: %+v %+v", f.Source.MobileEntries, f.Source.MobileClients)
	}
	if f.Source.MobileClients[0].Exit != (roster.NodeRef{}) || f.Source.MobileClients[0].Mesh {
		t.Fatalf("removing exit node did not clear profile exit: %+v", f.Source.MobileClients[0])
	}
	if _, err := acl.Compile(f.Service, f.Source, roster.DefaultLimits()); err != nil {
		t.Fatalf("removing exit node left an uncompilable roster: %v", err)
	}
}

func TestRemovingLastSelectedRelayLeavesBackgroundDisabled(t *testing.T) {
	f, err := testnet.New([32]byte{4}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	f.Source.Nodes[1].Functions.Relay = true
	f.Source.Nodes[2].Functions.Relay = true
	f.Source.Nodes[0].ConnectRelays = roster.RelaySelection{
		Mode:  roster.RelayList,
		Nodes: []roster.NodeRef{f.Source.Nodes[1].Identity.Ref()},
	}
	removeNode(&f.Service, &f.Source, 1)
	policy, err := acl.Compile(f.Service, f.Source, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	view, _ := policy.View(1)
	if len(view.Background) != 0 {
		t.Fatalf("removing the last explicit relay selected other background relays: %v", view.Background)
	}
}

type peerConfirmationBackend map[uint8]error

func (b peerConfirmationBackend) Control(_ context.Context, c node.Control) (node.Action, error) {
	if c.Kind != node.ControlPeerRoster {
		return node.Action{}, node.ErrUnsupported
	}
	err, ok := b[c.Peer]
	if !ok {
		err = node.ErrUnknownPeer
	}
	return node.Action{}, err
}

func (peerConfirmationBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func TestAwaitPeerRosterKeepsCheckingOtherPeers(t *testing.T) {
	c, _ := testCLIWithBackend(t, peerConfirmationBackend{1: node.ErrBusy, 2: nil, 4: nil})
	pending := rosterConfirmation{NodeRef: roster.NodeRef{NodeID: 1, DHPublic: roster.Key{1}}}
	ready := rosterConfirmation{NodeRef: roster.NodeRef{NodeID: 2, DHPublic: roster.Key{2}}}
	unknown := rosterConfirmation{NodeRef: roster.NodeRef{NodeID: 3, DHPublic: roster.Key{3}}}
	listener := rosterConfirmation{NodeRef: roster.NodeRef{NodeID: 4, DHPublic: roster.Key{4}}, fallback: true}
	rev := cliRevision(roster.Revision{Version: 1, Hash: roster.Key{4}})
	if got, err := c.awaitPeerRoster(t.Context(), rev, pending, listener, unknown, ready); err != nil || got != ready.NodeRef {
		t.Fatalf("got %v, %v, want confirmation from the ready node", got, err)
	}
	if got, err := c.awaitPeerRoster(t.Context(), rev, unknown, listener); err != nil || got != listener.NodeRef {
		t.Fatalf("got %v, %v, want confirmation from the fallback", got, err)
	}
}

type nodeListBackend []node.VisibleNode

func (b nodeListBackend) Control(_ context.Context, c node.Control) (node.Action, error) {
	if c.Kind != node.ControlNodeList {
		return node.Action{}, node.ErrUnsupported
	}
	return node.Action{Target: []node.VisibleNode(b)}, nil
}

func (nodeListBackend) ImportRoster(context.Context, io.Reader) (roster.Revision, error) {
	return roster.Revision{}, node.ErrUnsupported
}

func TestNodeListCLI(t *testing.T) {
	entries := nodeListBackend{
		{NodeID: 1, Name: "laptop", IPv4: netip.MustParseAddr("10.77.0.1"), IPv6: netip.MustParseAddr("fd00:0:0:1::1"), Local: true},
		{NodeID: 2, Name: "home", IPv4: netip.MustParseAddr("10.77.0.2"), IPv6: netip.MustParseAddr("fd00:0:0:2::1")},
	}
	c, out := testCLIWithBackend(t, entries)
	if code := c.run(t.Context(), []string{"node", "list", "--json"}); code != ctl.ExitOK {
		t.Fatalf("node list returned %d: %s", code, out)
	}
	var reply ctl.Response
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil || reply.Version != ctl.Version || !slices.Equal(reply.Nodes, entries) {
		t.Fatalf("invalid node list JSON: %v, %s", err, out)
	}
	out.Reset()
	c.json = false
	if code := c.run(t.Context(), []string{"node", "list"}); code != ctl.ExitOK ||
		!slices.Equal(strings.Fields(out.String()), []string{"NAME", "ID", "IPv4", "IPv6", "laptop", "(local)", "1", "10.77.0.1", "fd00:0:0:1::1", "home", "2", "10.77.0.2", "fd00:0:0:2::1"}) {
		t.Fatalf("node list returned %d: %s", code, out)
	}
}
