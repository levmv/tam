package main

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"tam/internal/acl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestPreparedFileReceiver(t *testing.T) {
	dir := t.TempDir()
	limits := roster.DefaultLimits()
	if err := publish(2, "broad", dir, limits); err != nil {
		t.Fatal(err)
	}
	if err := receive(dir, limits); err != nil {
		t.Fatal(err)
	}
}

func TestPublisherRefusesBeforeWritingDocument(t *testing.T) {
	dir := t.TempDir()
	if err := publish(64, "distinct", dir, roster.DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "document-0")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected policy produced a signed document", err)
	}
}

func TestMaximumSourceSnapshot(t *testing.T) {
	for _, scenario := range []string{"rule-limit", "unique-rules"} {
		t.Run(scenario, func(t *testing.T) {
			n, err := testnet.New([32]byte{73}, 2, true)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(n.Close)
			if err := configure(n, scenario); err != nil {
				t.Fatal(err)
			}
			p, err := acl.Compile(n.Service, n.Source, roster.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			// A compiler snapshot must remain readable at the combined structural
			// limits, not merely produce schema-valid bytes for a small fixture.
			source := p.Source()
			if len(source.Groups) != roster.MaxGroups || len(source.Rules) != roster.MaxRules || len(source.Rules[0].Rights.TCP) != roster.MaxRuleIntervals {
				t.Fatal("maximum source did not survive snapshot decoding")
			}
			expected, err := json.Marshal(n.Source, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			actual, err := json.Marshal(source, json.Deterministic(true))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(expected, actual) {
				t.Fatal("source snapshot changed resolved rules or identity references")
			}
		})
	}
}
