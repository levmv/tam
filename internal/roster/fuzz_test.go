package roster

import (
	"bytes"
	"testing"
)

func FuzzServiceBinary(f *testing.F) {
	fixture := testFixture(f, 2)
	seed, err := encodeService(fixture.service)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"members":[]}`))
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > MaxServiceBytes {
			return
		}
		before := bytes.Clone(src)
		service, err := decodeService(src)
		if !bytes.Equal(before, src) {
			t.Fatal("service decoder modified input")
		}
		if err != nil {
			return
		}
		encoded, err := encodeService(service)
		if err != nil || !bytes.Equal(encoded, src) {
			t.Fatal("service encoding changed accepted bytes")
		}
	})
}

func FuzzSourceBinary(f *testing.F) {
	fixture := testFixture(f, 2)
	seed, err := EncodeSource(fixture.source, fixture.service, DefaultLimits())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	ref := fixture.source.Nodes[0].Identity.Ref()
	fixture.source.Rules = []Rule{{Source: Selector{Kind: "node", Node: &ref}, Destination: Selector{Kind: "members"}, Rights: Rights{TCP: []Interval{{22, 22}}, UDP: []Interval{{53, 53}}, Echo: true}}}
	dictionarySeed, err := EncodeSource(fixture.source, fixture.service, DefaultLimits())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(dictionarySeed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"nodes":[null]}`))
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > 65536 {
			return
		}
		before := bytes.Clone(src)
		value, err := DecodeSource(src, fixture.service, DefaultLimits())
		if !bytes.Equal(before, src) {
			t.Fatal("source decoder modified input")
		}
		if err != nil {
			return
		}
		canonical, err := EncodeSource(*value, fixture.service, DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := DecodeSource(canonical, fixture.service, DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		again, err := EncodeSource(*parsed, fixture.service, DefaultLimits())
		if err != nil || !bytes.Equal(canonical, again) {
			t.Fatal("source canonicalization is not stable")
		}
	})
}

func FuzzNodeViewBinary(f *testing.F) {
	fixture, view := richView(f)
	seed, err := EncodeView(view, fixture.service, DefaultLimits())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	view.Self.Functions.Relay = true
	view.LSAGrants = []LSAGrant{{Recipient: view.Peers[0].Identity.Ref(), Authors: []uint8{1, 2}}}
	relaySeed, err := EncodeView(view, fixture.service, DefaultLimits())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(relaySeed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"self":null}`))
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > 65536 {
			return
		}
		before := bytes.Clone(src)
		value, err := DecodeView(src, fixture.service, DefaultLimits())
		if !bytes.Equal(before, src) {
			t.Fatal("view decoder modified input")
		}
		if err != nil {
			return
		}
		canonical, err := EncodeView(*value, fixture.service, DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := DecodeView(canonical, fixture.service, DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		again, err := EncodeView(*parsed, fixture.service, DefaultLimits())
		if err != nil || !bytes.Equal(canonical, again) {
			t.Fatal("view canonicalization is not stable")
		}
	})
}

func FuzzSignedHeader(f *testing.F) {
	fixture := testFixture(f, 1)
	_, document := fixtureDocument(f, fixture, 1, nil)
	f.Add(document.HeaderBytes())
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, src []byte) {
		before := bytes.Clone(src)
		header, err := ParseSignedHeader(src, Key(fixture.network.SignPublic()), DefaultLimits())
		if !bytes.Equal(src, before) {
			t.Fatal("header parser modified input")
		}
		if err == nil && !bytes.Equal(header.Bytes(), src) {
			t.Fatal("header encoding changed authenticated bytes")
		}
	})
}

func FuzzDocument(f *testing.F) {
	fixture := testFixture(f, 1)
	raw, _ := fixtureDocument(f, fixture, 1, nil)
	f.Add(raw)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > 65536 {
			return
		}
		before := bytes.Clone(src)
		document, err := ParseDocument(src, Key(fixture.network.SignPublic()), DefaultLimits())
		if !bytes.Equal(src, before) {
			t.Fatal("document parser modified input")
		}
		if err == nil && !bytes.Equal(documentBytes(t, document), src) {
			t.Fatal("document lost its original signed bytes")
		}
	})
}

// The signed-document fuzzer usually stops at signature/hash verification.
// Exercise the binary container and opaque section descriptors directly as well.
func FuzzBody(f *testing.F) {
	fixture := testFixture(f, 1)
	body := fixtureBody(f, fixture, 1)
	limits := Limits{Source: 65536, View: 65536, Module: 65536, Body: 65536, ViewIntervals: MaxViewStoredIntervals}
	seed, err := encodeBody(body, limits)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"sections":[]}`))
	f.Add([]byte(`{"service":null}`))
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) > limits.Body {
			return
		}
		before := bytes.Clone(src)
		body, err := decodeBody(src, limits)
		if !bytes.Equal(before, src) {
			t.Fatal("body decoder modified authenticated input")
		}
		if err != nil {
			return
		}
		// Container validity is independent of smaller local plaintext budgets.
		// Re-encoding opaque metadata therefore uses the global type ceilings.
		encodingLimits := limits
		encodingLimits.Source, encodingLimits.View, encodingLimits.Module = MaxSourceBytes, MaxViewBytes, MaxModuleBytes
		canonical, err := encodeBody(body, encodingLimits)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := decodeBody(canonical, limits)
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateBody(parsed, encodingLimits); err != nil {
			t.Fatal(err)
		}
		again, err := encodeBody(parsed, encodingLimits)
		if err != nil || !bytes.Equal(canonical, again) {
			t.Fatal("body canonicalization is not stable")
		}
	})
}

func FuzzSectionOpen(f *testing.F) {
	context, section, private := smallSection(f)
	f.Add(append(section.WrappedKey[:], section.Ciphertext...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, src []byte) {
		if len(src) < 80 || len(src) > 1024 {
			return
		}
		before := bytes.Clone(src)
		candidate := Section{Descriptor: context.Descriptor, WrappedKey: WrappedKey(src[:80]), Ciphertext: src[80:]}
		plain, err := OpenSection(context, candidate, private, DefaultLimits())
		if !bytes.Equal(before, src) {
			t.Fatal("section open modified input")
		}
		if err == nil && len(plain) != int(context.PlainLength) {
			t.Fatal("authenticated section length mismatch")
		}
	})
}
