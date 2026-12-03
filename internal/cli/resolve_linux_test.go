package cli

import (
	"io"
	"slices"
	"strings"
	"testing"

	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestResolveRejectsOverlongHashes(t *testing.T) {
	valid := strings.Repeat("a", 64)
	long := valid + "aa"
	for _, args := range [][]string{
		{"--use", long, "--expect", valid},
		{"--use", valid, "--expect", long},
	} {
		c := cli{out: io.Discard, errOut: io.Discard}
		if got := c.resolveConflict(t.Context(), args); got != ctl.ExitUsage {
			t.Fatalf("overlong hash returned exit %d", got)
		}
	}
}

func TestSourceChangesCoversMobileAndDNS(t *testing.T) {
	f, err := testnet.New([32]byte{91}, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n0, n1, n2 := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref(), f.Source.Nodes[2].Identity.Ref()
	entry := roster.MobileEntry{
		Node:           n0,
		MobileListener: roster.MobileListener{Socket: "/run/tam/mobile.sock", URL: "wss://entry.example.test/_secret_old"},
	}
	friend := roster.MobileClient{Name: "friend", Entry: n0, Exit: n1, Mesh: false, Secret: [16]byte{1}, Salt: [16]byte{2}}
	phone := roster.MobileClient{Name: "phone", Entry: n0, Exit: n1, Mesh: true, Secret: [16]byte{3}, Salt: [16]byte{4}}

	base := f.Source
	base.MobileEntries = []roster.MobileEntry{entry}
	base.MobileClients = []roster.MobileClient{friend, phone}
	base.DNSAliases = []roster.DNSAlias{{Name: "app.example.net", Node: n1}}

	// Renaming an exit node must not emit spurious mobile profile changes.
	renamed := base
	renamed.Nodes = slices.Clone(base.Nodes)
	renamed.Nodes[1].Name = "exit-renamed"
	renameChanges := sourceChanges(&base, &renamed)
	if len(renameChanges) != 1 || renameChanges[0] != "Node host-002 renamed to exit-renamed" {
		t.Fatalf("renaming an exit node emitted unexpected mobile profile diffs: %v", renameChanges)
	}

	// Changing only friend's Exit/Mesh must be reported explicitly (never "Same source settings").
	other := base
	other.MobileEntries = slices.Clone(base.MobileEntries)
	other.MobileClients = slices.Clone(base.MobileClients)
	other.DNSAliases = slices.Clone(base.DNSAliases)
	other.MobileClients[0].Exit = n2
	other.MobileClients[0].Mesh = true
	changes := sourceChanges(&base, &other)
	if len(changes) != 1 || !strings.Contains(changes[0], "Mobile profile friend") ||
		!strings.Contains(changes[0], "exit: host-002") || !strings.Contains(changes[0], "exit: host-003, mesh") {
		t.Fatalf("unexpected diff for mobile profile right change: %v", changes)
	}

	// Path-only mobile listener change must not disclose the private WSS path.
	other.MobileEntries[0].URL = "wss://entry.example.test/_secret_new"
	other.MobileClients[1].Secret = [16]byte{9}
	other.MobileClients = append(other.MobileClients, roster.MobileClient{Name: "tablet", Entry: n0, Mesh: true, Secret: [16]byte{5}, Salt: [16]byte{6}})
	other.DNSAliases[0].Node = n2
	changes = sourceChanges(&base, &other)
	joined := strings.Join(changes, "\n")
	if strings.Contains(joined, "_secret_old") || strings.Contains(joined, "_secret_new") {
		t.Fatalf("sourceChanges leaked private mobile WSS path:\n%s", joined)
	}
	for _, want := range []string{
		"Mobile entry on host-001 path changed",
		"Mobile profile friend on host-001 changed from exit: host-002 to exit: host-003, mesh",
		"Mobile profile phone on host-001 credentials changed",
		"Mobile profile tablet on host-001 added (mesh)",
		"DNS alias app.example.net changed from host-002 to host-003",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in changes:\n%s", want, joined)
		}
	}
}
