package testnet

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"tam/internal/keys"
	"tam/internal/roster"
)

func TestReproducibleProductionDocuments(t *testing.T) {
	limits := roster.DefaultLimits()
	a, err := New([32]byte{9}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := New([32]byte{9}, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	first, err := a.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	same, err := b.Publish(1, nil, limits)
	if err != nil || !bytes.Equal(first, same) {
		t.Fatal("fixture is not reproducible", err)
	}
	root, err := roster.ParseDocument(first, a.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	source, err := root.OpenSource(roster.LocalNetworkKey{Network: a.Keys})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := roster.EncodeSource(*source, a.Service, limits)
	want, _ := roster.EncodeSource(a.Source, a.Service, limits)
	if !bytes.Equal(encoded, want) {
		t.Fatal("production source did not round trip")
	}
	seen := make(map[roster.WrappedKey]bool)
	check := func(d *roster.Document) {
		t.Helper()
		for i, node := range a.Nodes {
			id := uint8(i + 1)
			v, err := d.OpenView(id, node)
			if err != nil || v.Self.Identity != a.Source.Nodes[i].Identity {
				t.Fatal("production view did not round trip", err)
			}
			if _, err := d.OpenView(id, a.Nodes[(i+1)%len(a.Nodes)]); err == nil {
				t.Fatal("another identity opened the view")
			}
		}
		for id := uint8(0); id <= 3; id++ {
			typ := uint8(roster.NodeViewSection)
			if id == 0 {
				typ = roster.SourceSection
			}
			s, ok := d.Section(id, typ)
			if !ok || seen[s.WrappedKey] {
				t.Fatal("missing section or reused sealing randomness")
			}
			seen[s.WrappedKey] = true
		}
	}
	check(root)
	parents := []roster.Revision{root.Revision()}
	var siblings [][]byte
	for branch := 0; branch < 2; branch++ {
		// Identical plaintext on sibling branches must still be resealed.
		raw, err := a.Publish(2, parents, limits)
		if err != nil {
			t.Fatal(err)
		}
		d, err := roster.ParseDocument(raw, a.Service.NetPublic, limits)
		if err != nil {
			t.Fatal(err)
		}
		check(d)
		for i := range a.Nodes {
			id := uint8(i + 1)
			oldView, _ := root.OpenView(id, a.Nodes[i])
			newView, _ := d.OpenView(id, a.Nodes[i])
			oldBytes, _ := roster.EncodeView(*oldView, a.Service, limits)
			newBytes, _ := roster.EncodeView(*newView, a.Service, limits)
			if !bytes.Equal(oldBytes, newBytes) {
				t.Fatal("revision or branch changed compiled plaintext")
			}
		}
		siblings = append(siblings, raw)
	}
	if bytes.Equal(siblings[0], siblings[1]) {
		t.Fatal("sibling revisions reused entropy")
	}
	corrupt := slices.Clone(first)
	corrupt[len(corrupt)-1] ^= 1
	if _, err := roster.ParseDocument(corrupt, a.Service.NetPublic, limits); !errors.Is(err, roster.ErrHash) {
		t.Fatal("fixture bypassed production integrity check", err)
	}
}

func TestCloseEndsFixtureKeyLifetimes(t *testing.T) {
	n, err := New([32]byte{9}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	n.Close()
	n.Close()
	if !n.Keys.IsClosed() || n.NetSecret != [32]byte{} || n.random.seed != [32]byte{} || n.random.block != [32]byte{} {
		t.Fatal("closed fixture retained keys or entropy")
	}
	for i, node := range n.Nodes {
		if !node.IsClosed() || n.NodeSecrets[i] != [32]byte{} {
			t.Fatal("closed fixture retained node secrets")
		}
	}
	if raw, err := n.Publish(1, nil, roster.DefaultLimits()); err != keys.ErrClosed || raw != nil {
		t.Fatalf("closed fixture published: %v", err)
	}
	if _, err := n.random.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("closed fixture continued its entropy stream")
	}
}

func TestLimitsAndEntropyStream(t *testing.T) {
	for _, count := range []int{0, 255} {
		if _, err := New([32]byte{}, count, false); !errors.Is(err, roster.ErrSize) {
			t.Fatal("invalid node count accepted", err)
		}
	}
	a := stream{seed: [32]byte{1}, used: 32}
	b := a
	x, y := make([]byte, 129), make([]byte, 129)
	if _, err := io.ReadFull(&a, x); err != nil {
		t.Fatal(err)
	}
	for i := range y {
		if _, err := b.Read(y[i : i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(x, y) {
		t.Fatal("read chunking changed entropy")
	}
	last := stream{counter: ^uint64(0), used: 32}
	if n, err := last.Read(make([]byte, 33)); n != 32 || !errors.Is(err, io.EOF) {
		t.Fatal("stream counter wrapped", n, err)
	}
}

func TestExactSerializedBodyBudget(t *testing.T) {
	n, err := New([32]byte{7}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	limits := roster.DefaultLimits()
	raw, err := n.Publish(1, nil, limits)
	if err != nil {
		t.Fatal(err)
	}
	d, err := roster.ParseDocument(raw, n.Service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	limits.Body = len(raw) - len(d.HeaderBytes())
	if _, err := n.Publish(1, nil, limits); err != nil {
		t.Fatal("exact body budget rejected", err)
	}
	limits.Body--
	if _, err := n.Publish(1, nil, limits); !errors.Is(err, roster.ErrSize) {
		t.Fatal("body exceeded budget by a byte", err)
	}
}
