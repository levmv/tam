package roster

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestPlainSigningAndIndexedCiphertexts(t *testing.T) {
	f := testFixture(t, 3)
	limits := DefaultLimits()
	var plain []PlainSection
	source, err := EncodeSource(f.source, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	plain = append(plain, PlainSection{Recipient: 0, Type: SourceSection, PayloadVersion: SourceVersion, Public: f.service.AdminPublic, Plain: source})
	for _, v := range f.views {
		b, err := EncodeView(v, f.service, limits)
		if err != nil {
			t.Fatal(err)
		}
		plain = append(plain, PlainSection{Recipient: v.Self.Identity.NodeID, Type: NodeViewSection, PayloadVersion: PayloadVersion, Public: v.Self.Identity.DHPublic, Plain: b})
	}
	raw, err := SignPayloads(LocalNetworkKey{Network: f.network}, 1, nil, f.service, plain, fixtureEntropy(1, 64*len(plain)), limits)
	if err != nil {
		t.Fatal(err)
	}
	expected, d := fixtureDocument(t, f, 1, nil)
	if !bytes.Equal(raw, expected) {
		t.Fatal("direct sealing differs from separately sealed sections")
	}
	original := bytes.Clone(raw)
	parsed, err := ParseDocument(raw, f.service.NetPublic, limits)
	if err != nil {
		t.Fatal(err)
	}
	bodyOffset := len(d.HeaderBytes())
	pos := bodyOffset + 6 + int(binary.LittleEndian.Uint32(raw[bodyOffset:bodyOffset+4]))
	for _, input := range plain {
		section, ok := parsed.Section(input.Recipient, input.Type)
		if !ok {
			t.Fatal("missing section")
		}
		start := pos + sectionPrefixBytes
		if section.Offset != int64(start) {
			t.Fatal("incorrect ciphertext offset")
		}
		loaded, err := parsed.ReadSection(input.Recipient, input.Type)
		if err != nil {
			t.Fatal(err)
		}
		if &loaded.Ciphertext[0] == &raw[start] || cap(loaded.Ciphertext) != len(loaded.Ciphertext) {
			t.Fatal("ciphertext is not independently owned")
		}
		pos = start + len(loaded.Ciphertext)
	}
	if pos != len(raw) {
		t.Fatal("section cursor missed the document boundary")
	}
	if _, err := parsed.OpenSource(LocalNetworkKey{Network: f.network}); err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.OpenView(1, f.nodes[0]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, raw) {
		t.Fatal("opening a section modified signed bytes")
	}
}

func TestBinaryBodyBoundsAndPins(t *testing.T) {
	f := testFixture(t, 1)
	limits := DefaultLimits()
	body := fixtureBody(t, f, 1)
	encoded, err := encodeBody(body, limits)
	if err != nil {
		t.Fatal(err)
	}
	metaLen := int(binary.LittleEndian.Uint32(encoded[:4]))
	countAt := 4 + metaLen
	first := countAt + 2
	for name, mutate := range map[string]func([]byte){
		"empty metadata":       func(b []byte) { binary.LittleEndian.PutUint32(b[:4], 0) },
		"large metadata":       func(b []byte) { binary.LittleEndian.PutUint32(b[:4], MaxServiceBytes+1) },
		"overflow metadata":    func(b []byte) { binary.LittleEndian.PutUint32(b[:4], ^uint32(0)) },
		"large section count":  func(b []byte) { binary.LittleEndian.PutUint16(b[countAt:], MaxSections+1) },
		"missing sections":     func(b []byte) { binary.LittleEndian.PutUint16(b[countAt:], 0) },
		"wrong admin pin":      func(b []byte) { b[first+1] ^= 1 },
		"wrong recipient":      func(b []byte) { b[first] = 1 },
		"unknown section":      func(b []byte) { b[first+33] = 255 },
		"zero payload version": func(b []byte) { binary.LittleEndian.PutUint16(b[first+34:], 0) },
		"zero plaintext":       func(b []byte) { binary.LittleEndian.PutUint32(b[first+36:], 0) },
		"oversized plaintext":  func(b []byte) { binary.LittleEndian.PutUint32(b[first+36:], MaxSourceBytes+1) },
		"overflow plaintext":   func(b []byte) { binary.LittleEndian.PutUint32(b[first+36:], ^uint32(0)) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(encoded)
			mutate(bad)
			if _, err := decodeBody(bad, limits); err == nil {
				t.Fatal("malformed binary body accepted")
			}
		})
	}
	for _, size := range []int{0, 1, 3, 5, first, first + 39, first + 119, len(encoded) - 1} {
		if _, err := decodeBody(encoded[:size], limits); err == nil {
			t.Fatalf("truncation at %d accepted", size)
		}
	}
	if _, err := decodeBody(append(bytes.Clone(encoded), 0), limits); err == nil {
		t.Fatal("trailing body bytes accepted")
	}
	// Smaller local plaintext budgets do not invalidate the common container.
	limits.Source = int(body.Sections[0].PlainLength) - 1
	if _, err := decodeBody(encoded, limits); err != nil {
		t.Fatalf("local source budget hid a valid container: %v", err)
	}
}

func TestServiceBinaryRejectsPaddingAndOldJSON(t *testing.T) {
	f := testFixture(t, 1)
	b, err := encodeService(f.service)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append(bytes.Clone(b), 0), []byte(`{"members":[]}`), make([]byte, MaxServiceBytes+1)} {
		if _, err := decodeService(bad); err == nil {
			t.Fatal("unsupported service encoding accepted")
		}
	}
}
