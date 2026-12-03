package acl_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"testing"

	"tam/internal/roster"
)

func TestMobileProfileRightsWithoutReissuingSecrets(t *testing.T) {
	n := fixture(t, 4, true)
	s := &n.Source
	ref := func(id uint8) roster.NodeRef { return s.Nodes[id-1].Identity.Ref() }
	listener := roster.MobileListener{Socket: "/run/tam/mobile.sock", URL: "wss://entry.example.test/mobile"}
	s.Nodes[2].Functions.Exit, s.Nodes[3].Functions.Exit = true, true
	s.MobileEntries = []roster.MobileEntry{{Node: ref(1), MobileListener: listener}}
	s.MobileClients = []roster.MobileClient{
		{Name: "friend", Entry: ref(1), Exit: ref(4), Mesh: false, Secret: [16]byte{2}, Salt: [16]byte{4}},
		{Name: "phone", Entry: ref(1), Exit: ref(3), Mesh: true, Secret: [16]byte{1}, Salt: [16]byte{3}},
	}
	limits := roster.DefaultLimits()
	publish := func(version uint64, parents ...roster.Revision) *roster.Document {
		t.Helper()
		raw, err := n.Publish(version, parents, limits)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roster.ParseDocument(raw, n.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	open := func(doc *roster.Document) *roster.MobileView {
		t.Helper()
		view, err := doc.OpenView(1, n.Nodes[0])
		if err != nil || len(view.Modules) != 1 {
			t.Fatalf("opening the entry's node view: %v", err)
		}
		if len(view.Outbound) != 0 {
			t.Fatal("mobile settings widened the entry's mesh permissions")
		}
		if _, err := doc.OpenNodeServices(*view, n.Nodes[1]); err == nil {
			t.Fatal("another node decrypted the entry's mobile settings")
		}
		mobile, err := doc.OpenNodeServices(*view, n.Nodes[0])
		if err != nil {
			t.Fatal(err)
		}
		if mobile.Mobile == nil {
			t.Fatal("the entry has no mobile settings")
		}
		return mobile.Mobile
	}

	first := publish(1)
	before := open(first)
	if before.MobileListener != listener || len(before.Verifiers) != 2 {
		t.Fatal("the entry did not receive its listener and two verifiers")
	}
	if _, ok := first.Section(2, roster.NodeServicesSection); ok {
		t.Fatal("another node received a mobile section")
	}
	for i, client := range s.MobileClients {
		digest := sha256.Sum224([]byte(base64.RawURLEncoding.EncodeToString(client.Secret[:])))
		var header [56]byte
		hex.Encode(header[:], digest[:])
		v := before.Verifiers[i]
		if v.Salt != client.Salt || v.Digest != roster.MobileDigest(client.Salt, header) ||
			v.Exit != client.Exit || v.Mesh != client.Mesh {
			t.Fatalf("profile %s received wrong verifier: got %+v", client.Name, v)
		}
	}

	// Updating per-profile exit and mesh rights keeps the same credentials.
	s.MobileClients[0].Mesh = true
	s.MobileClients[1].Exit = ref(4)
	s.MobileClients[1].Mesh = false
	second := publish(2, first.Revision())
	after := open(second)
	if after.MobileListener != before.MobileListener || len(after.Verifiers) != 2 {
		t.Fatal("updating profile rights altered the listener or verifier count")
	}
	for i := range before.Verifiers {
		if after.Verifiers[i].Salt != before.Verifiers[i].Salt || after.Verifiers[i].Digest != before.Verifiers[i].Digest {
			t.Fatalf("updating profile %s rotated its credential", s.MobileClients[i].Name)
		}
		if after.Verifiers[i].Exit != s.MobileClients[i].Exit || after.Verifiers[i].Mesh != s.MobileClients[i].Mesh {
			t.Fatalf("updating profile %s did not propagate rights: got %+v", s.MobileClients[i].Name, after.Verifiers[i])
		}
	}
	admin, err := second.OpenSource(roster.LocalNetworkKey{Network: n.Keys})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(admin.MobileEntries, s.MobileEntries) || !slices.Equal(admin.MobileClients, s.MobileClients) {
		t.Fatal("the administrative source lost mobile settings")
	}
	s.MobileClients = s.MobileClients[1:]
	third := publish(3, second.Revision())
	if remaining := open(third).Verifiers; !slices.Equal(remaining, after.Verifiers[1:]) {
		t.Fatal("revoking friend changed phone's verifier")
	}
	s.MobileClients = nil
	if _, ok := publish(4, third.Revision()).Section(1, roster.NodeServicesSection); ok {
		t.Fatal("the entry kept a module after its last profile was removed")
	}
}
