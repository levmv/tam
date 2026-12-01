package rostersync

import (
	"bytes"
	"errors"
	"testing"

	"tam/internal/keys"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func encryptedBody(t *testing.T, d *roster.Document) roster.Body {
	t.Helper()
	body := roster.Body{Service: d.Service()}
	for _, id := range append([]uint8{0}, memberIDs(d.Service())...) {
		for _, typ := range []uint8{roster.NodeViewSection, roster.NodeServicesSection, roster.SourceSection} {
			if _, found := d.Section(id, typ); !found {
				continue
			}
			section, err := d.ReadSection(id, typ)
			if err != nil {
				t.Fatal(err)
			}
			body.Sections = append(body.Sections, section)
		}
	}
	return body
}

func memberIDs(service roster.Service) []uint8 {
	var ids []uint8
	for _, m := range service.Members {
		ids = append(ids, m.NodeID)
	}
	return ids
}

func resigned(t *testing.T, f *testnet.Network, body roster.Body) *roster.Document {
	t.Helper()
	raw, err := roster.SignDocument(f.Keys, 1, nil, body, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	d, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestOpenLocalOwnFailureBlocksButForeignFailureIsOpaque(t *testing.T) {
	f, _, _, _ := fixture(t)
	_, original := document(t, f, 1)
	for _, foreign := range []bool{false, true} {
		body := encryptedBody(t, original)
		id := uint8(1)
		if foreign {
			id = 2
			body.Sections[0].PayloadVersion++
		}
		for i := range body.Sections {
			if body.Sections[i].Recipient == id {
				body.Sections[i].Ciphertext[0] ^= 1
			}
		}
		local, err := OpenLocal(resigned(t, f, body), f.Service, f.Nodes[0])
		if err != nil {
			t.Fatal("valid container rejected", err)
		}
		if foreign {
			if local.Policy == nil || local.Err != nil {
				t.Fatal("foreign payloads affected own policy", local.Err)
			}
		} else if local.Policy != nil || !errors.Is(local.Err, roster.ErrSection) {
			t.Fatal("bad own view retained permissions", local.Err)
		}
	}
	body := encryptedBody(t, original)
	for i := range body.Sections {
		if body.Sections[i].Recipient == 1 {
			body.Sections[i].PayloadVersion++
		}
	}
	local, err := OpenLocal(resigned(t, f, body), f.Service, f.Nodes[0])
	if err != nil || local.Policy != nil || local.Err != roster.ErrVersion {
		t.Fatal("unknown own version did not block", err, local)
	}
}

func TestStoredPortBudgetAtPublicationAndReception(t *testing.T) {
	f, err := testnet.New([32]byte{41}, 66, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	from := f.Source.Nodes[0].Identity.Ref()
	f.Source.Rules = nil
	for i, peer := range f.Source.Nodes[1:65] {
		to := peer.Identity.Ref()
		// Each of the 128 sets has 128 intervals, with a different offset
		// per destination and protocol. Each recipient is well below the
		// separate inbound limit.
		var sets [2][]roster.Interval
		for protocol := range sets {
			for j := range 128 {
				port := uint16(1 + i + 64*protocol + 128*j)
				sets[protocol] = append(sets[protocol], roster.Interval{port, port})
			}
		}
		f.Source.Rules = append(f.Source.Rules, roster.Rule{
			Source:      roster.Selector{Kind: "node", Node: &from},
			Destination: roster.Selector{Kind: "node", Node: &to},
			Rights:      roster.Rights{TCP: sets[0], UDP: sets[1]},
		})
	}
	limits := roster.DefaultLimits()
	raw, err := f.Publish(1, nil, limits)
	if err != nil {
		t.Fatalf("publication at the limit: %v", err)
	}
	atLimit, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	local, err := OpenLocal(atLimit, f.Service, f.Nodes[0])
	if err != nil || local.Err != nil || local.Policy == nil || len(local.Policy.View.Outbound) != 64 {
		t.Fatalf("opening policy at the limit: local=%v err=%v", local, err)
	}

	to := f.Source.Nodes[65].Identity.Ref()
	f.Source.Rules = append(f.Source.Rules, roster.Rule{
		Source:      roster.Selector{Kind: "node", Node: &from},
		Destination: roster.Selector{Kind: "node", Node: &to},
		Rights:      roster.Rights{TCP: []roster.Interval{{22, 22}}},
	})
	parent := []roster.Revision{atLimit.Revision()}
	if raw, err := f.Publish(2, parent, limits); raw != nil || !errors.Is(err, roster.ErrSize) {
		t.Fatalf("publication over the limit: signed=%t err=%v", raw != nil, err)
	}

	previous := limits
	previous.ViewIntervals = roster.MaxViewStoredIntervals
	raw, err = f.Publish(2, parent, previous)
	if err != nil {
		t.Fatal(err)
	}
	received, err := roster.ParseDocument(raw, f.Service.NetPublic, limits)
	if err != nil {
		t.Fatalf("local budget rejected the signed container: %v", err)
	}
	local, err = OpenLocal(received, f.Service, f.Nodes[0])
	if err != nil || local.Policy != nil || !errors.Is(local.Err, roster.ErrSize) || local.Revision != received.Revision() {
		t.Fatalf("oversized local policy: local=%v err=%v", local, err)
	}
	local, err = OpenLocal(received, f.Service, f.Nodes[65])
	if err != nil || local.Err != nil || local.Policy == nil || len(local.Policy.View.Inbound) != 1 {
		t.Fatalf("oversized foreign policy affected own permissions: local=%v err=%v", local, err)
	}
}

func TestOpenLocalOptionalModuleDoesNotBlockCore(t *testing.T) {
	f, _, _, _ := fixture(t)
	_, original := document(t, f, 1)
	body := encryptedBody(t, original)
	view, err := original.OpenView(1, f.Nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	view.Modules = []roster.Module{{Type: roster.NodeServicesSection, PayloadVersion: 1}}
	plain, err := roster.EncodeView(*view, f.Service, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var sections []roster.Section
	for _, section := range body.Sections {
		if section.Recipient == 1 {
			section.PlainLength = uint32(len(plain))
			section, err = roster.SealSection(roster.Context{NetID: f.Service.NetID, Format: roster.FormatVersion, Version: 1, Descriptor: section.Descriptor}, view.Self.Identity.DHPublic, plain, bytes.NewReader(bytes.Repeat([]byte{37}, 256)), roster.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			sections = append(sections, section)
			// Unsupported optional payloads leave the verified core view usable.
			settings := roster.Section{Descriptor: roster.Descriptor{Recipient: 1, KeyHash: section.KeyHash, Type: roster.NodeServicesSection, PayloadVersion: 1, PlainLength: 1}, Ciphertext: make([]byte, 17)}
			sections = append(sections, settings)
		} else {
			sections = append(sections, section)
		}
	}
	body.Sections = sections
	local, err := OpenLocal(resigned(t, f, body), f.Service, f.Nodes[0])
	if err != nil || local.Policy == nil || local.Err != nil || local.ModuleErr == nil {
		t.Fatal("optional module blocked core or disappeared from status", err, local)
	}
}

func TestKernelComparisonIncludesIdentityButIgnoresDirectory(t *testing.T) {
	f, _, _, _ := fixture(t)
	_, original := document(t, f, 1)
	a, err := OpenLocal(original, f.Service, f.Nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	f.Source.Nodes[1].Name = "renamed"
	_, renamed := document(t, f, 2, original.Revision())
	b, err := OpenLocal(renamed, f.Service, f.Nodes[0])
	if err != nil || !KernelEqual(a.Policy, b.Policy) {
		t.Fatal("name-only change requires kernel work", err)
	}
	replacement := keys.DeriveNode([32]byte{11})
	defer replacement.Close()
	f.Source.Nodes[1].Identity.SignPublic = roster.Key(replacement.SignPublic())
	f.Service.Members[1].SignHash = roster.KeyHash(roster.Key(replacement.SignPublic()))
	_, changed := document(t, f, 3, renamed.Revision())
	c, err := OpenLocal(changed, f.Service, f.Nodes[0])
	if err != nil || KernelEqual(b.Policy, c.Policy) {
		t.Fatal("identity replacement at unchanged IP/allow skipped connection cleanup", err)
	}
}

func TestAccessEqualDetectsExitIPv6Change(t *testing.T) {
	f, _, _, _ := fixture(t)
	f.Source.Nodes[1].Functions = roster.Functions{Exit: true, ExitIPv6: false}
	from, to := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Rules = []roster.Rule{{
		Source:      roster.Selector{Kind: "node", Node: &from},
		Destination: roster.Selector{Kind: "node", Node: &to},
		Rights:      roster.Rights{Exit: true},
	}}
	_, v1 := document(t, f, 1)
	clientBefore, err := OpenLocal(v1, f.Service, f.Nodes[0])
	if err != nil || clientBefore.Policy == nil {
		t.Fatal(err, clientBefore)
	}
	exitBefore, err := OpenLocal(v1, f.Service, f.Nodes[1])
	if err != nil || exitBefore.Policy == nil {
		t.Fatal(err, exitBefore)
	}

	f.Source.Nodes[1].Functions.ExitIPv6 = true
	_, v2 := document(t, f, 2, v1.Revision())
	clientAfter, err := OpenLocal(v2, f.Service, f.Nodes[0])
	if err != nil || clientAfter.Policy == nil {
		t.Fatal(err, clientAfter)
	}
	exitAfter, err := OpenLocal(v2, f.Service, f.Nodes[1])
	if err != nil || exitAfter.Policy == nil {
		t.Fatal(err, exitAfter)
	}
	if AccessEqual(clientBefore.Policy, clientAfter.Policy) || KernelEqual(clientBefore.Policy, clientAfter.Policy) {
		t.Fatal("toggling Peer.ExitIPv6 must invalidate client kernel policy")
	}
	if AccessEqual(exitBefore.Policy, exitAfter.Policy) || KernelEqual(exitBefore.Policy, exitAfter.Policy) {
		t.Fatal("toggling Self.Functions.ExitIPv6 must invalidate exit kernel policy")
	}
}
