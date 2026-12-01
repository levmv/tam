package roster

import (
	"bytes"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"testing"
)

func TestIndependentPayloadVectors(t *testing.T) {
	b, err := os.ReadFile("../../testdata/vectors/roster-payload.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Service    Service  `json:"service"`
		Source     Source   `json:"source"`
		View       NodeView `json:"view"`
		ServiceHex string   `json:"service_hex"`
		SourceHex  string   `json:"source_hex"`
		ViewHex    string   `json:"view_hex"`
	}
	if err := json.Unmarshal(b, &v, json.RejectUnknownMembers(true)); err != nil {
		t.Fatal(err)
	}
	// The JSON fields and Python-packed bytes are independent of the production
	// normalizer and codecs. Check each direction against its own expectation.
	limits := DefaultLimits()
	t.Run("service", func(t *testing.T) {
		want := unhex(t, v.ServiceHex)
		got, err := encodeService(v.Service)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("service encoding mismatch: %v", err)
		}
		decoded, err := decodeService(want)
		if err != nil || !reflect.DeepEqual(decoded, v.Service) {
			t.Fatalf("service fields mismatch: %v", err)
		}
	})
	t.Run("source", func(t *testing.T) {
		want := unhex(t, v.SourceHex)
		got, err := EncodeSource(v.Source, v.Service, limits)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("source encoding mismatch: %v", err)
		}
		decoded, err := DecodeSource(want, v.Service, limits)
		if err != nil {
			t.Fatal(err)
		}
		checkLogicalEqual(t, v.Source, *decoded)
	})
	t.Run("view", func(t *testing.T) {
		want := unhex(t, v.ViewHex)
		got, err := EncodeView(v.View, v.Service, limits)
		if err != nil || !bytes.Equal(want, got) {
			t.Fatalf("view encoding mismatch: %v", err)
		}
		decoded, err := DecodeView(want, v.Service, limits)
		if err != nil {
			t.Fatal(err)
		}
		checkLogicalEqual(t, v.View, *decoded)
	})
}

func checkLogicalEqual(t testing.TB, want, got any) {
	t.Helper()
	a, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(got)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("logical fields differ: %v\nwant %s\ngot  %s", err, a, b)
	}
}

func TestBinaryPayloadFramingAndOwnership(t *testing.T) {
	f, view := richView(t)
	limits := DefaultLimits()
	for _, kind := range []string{"service", "source", "view"} {
		t.Run(kind, func(t *testing.T) {
			var encode func() ([]byte, error)
			var decode func([]byte) error
			switch kind {
			case "service":
				encode = func() ([]byte, error) { return encodeService(f.service) }
				decode = func(b []byte) error { _, err := decodeService(b); return err }
			case "source":
				encode = func() ([]byte, error) { return EncodeSource(f.source, f.service, limits) }
				decode = func(b []byte) error { _, err := DecodeSource(b, f.service, limits); return err }
			case "view":
				encode = func() ([]byte, error) { return EncodeView(view, f.service, limits) }
				decode = func(b []byte) error { _, err := DecodeView(b, f.service, limits); return err }
			}
			b, err := encode()
			if err != nil {
				t.Fatal(err)
			}
			for n := range len(b) {
				if err := decode(b[:n]); err == nil {
					t.Fatalf("truncation at %d accepted", n)
				}
			}
			for _, bad := range [][]byte{append(bytes.Clone(b), 0), []byte(`{}`), []byte(` {"payload_version":1}`)} {
				if err := decode(bad); err == nil {
					t.Fatal("trailing data or old JSON accepted")
				}
			}
			bad := bytes.Clone(b)
			bad[2] ^= 1
			if err := decode(bad); err != ErrValue {
				t.Fatalf("wrong payload kind: %v", err)
			}
			if kind != "service" {
				for _, version := range []uint16{0, 42, 65535} {
					bad := bytes.Clone(b)
					binary.LittleEndian.PutUint16(bad[4:], version)
					if err := decode(bad); err != ErrVersion {
						t.Fatalf("version %d: %v", version, err)
					}
				}
			}
		})
	}
	b, err := EncodeView(view, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	limits.View = len(b)
	decoded, err := DecodeView(b, f.service, limits)
	if err != nil {
		t.Fatal(err)
	}
	clear(b)
	checkLogicalEqual(t, view, *decoded)
	if _, err := EncodeView(view, f.service, limits); err != nil {
		t.Fatal("exact view byte limit rejected", err)
	}
	limits.View--
	if _, err := EncodeView(view, f.service, limits); !errors.Is(err, ErrSize) {
		t.Fatal("view encoder exceeded byte limit", err)
	}
	if _, err := DecodeView(make([]byte, limits.View+1), f.service, limits); err != ErrSize {
		t.Fatal("view decoder exceeded byte limit", err)
	}
}

func TestBinaryCountsBeforeAllocation(t *testing.T) {
	// Check each width and collection ceiling with enough and too few bytes.
	// A failed count must return zero, so callers cannot allocate its claim.
	for _, c := range []struct {
		max, min int
		small    bool
	}{
		{MaxMembers, 65, false}, {MaxMembers - 1, 73, false}, {MaxGroups, 3, false},
		{MaxRules, 4, false}, {2 * MaxRules, 6, false}, {2 * (MaxMembers - 1), 5, false},
		{MaxRuleIntervals, 4, false}, {MaxInboundIntervals, 4, false},
		{63, 1, true}, {2, 10, true}, {16, 7, true}, {1, 3, true},
	} {
		for _, n := range []int{0, c.max - 1, c.max, c.max + 1} {
			for _, available := range []int{n*c.min - 1, n * c.min, n*c.min + 1} {
				if available < 0 {
					continue
				}
				b := make([]byte, 2+available)
				binary.LittleEndian.PutUint16(b, uint16(n))
				if c.small {
					b = b[1:]
					b[0] = byte(n)
				}
				r := newCodecReader(b, len(b))
				got := r.count(c.max, c.min, c.small)
				valid := n <= c.max && available >= n*c.min
				if valid && (r.err != nil || got != n) || !valid && (r.err != ErrSize || got != 0) {
					t.Fatalf("max=%d min=%d n=%d bytes=%d: count=%d err=%v", c.max, c.min, n, available, got, r.err)
				}
			}
		}
	}
}

func TestBinaryReservedFlagsAndAddresses(t *testing.T) {
	f := testFixture(t, 1)
	n := f.views[0].Self
	n.Name, n.Endpoints = "a", nil
	b, err := encodeBinary(256, func(w *codecWriter) { w.local(n) })
	if err != nil {
		t.Fatal(err)
	}
	b[67] = 128 // The flags follow the identity and length-prefixed name.
	r := newCodecReader(b, 256)
	r.local()
	if r.finish() != ErrValue {
		t.Fatal("reserved function bits accepted")
	}
	for _, family := range []uint8{0, 5, 255} {
		r := newCodecReader([]byte{family, 1, 2}, 3)
		r.address()
		if r.finish() != ErrValue {
			t.Fatal("unknown address family accepted")
		}
	}
	// A family-6 IPv4-mapped address must not create an alternate spelling.
	f.source.Nodes[0].Endpoints[0].Listen = netip.MustParseAddrPort("[::ffff:192.0.2.1]:1234")
	if _, err := EncodeSource(f.source, f.service, DefaultLimits()); err == nil {
		t.Fatal("mapped IPv4 accepted")
	}
}

func TestDictionaryIntervalBoundsAndSharing(t *testing.T) {
	f, v := richView(t)
	v.Inbound = v.Outbound
	b, err := EncodeView(v, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeView(b, f.service, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if &decoded.Inbound[0].Rights.TCP[0] != &decoded.Outbound[0].Rights.TCP[0] {
		t.Fatal("decoded view copied shared intervals")
	}
	for _, max := range []int{MaxRuleIntervals, MaxInboundIntervals} {
		for _, n := range []int{max - 1, max, max + 1} {
			t.Run(fmt.Sprintf("%d/%d", max, n), func(t *testing.T) {
				ports := make([]Interval, n)
				for i := range ports {
					ports[i] = Interval{uint16(2*i + 1), uint16(2*i + 1)}
				}
				// Write a larger permitted count so the reader independently
				// enforces the selected schema's interval bound.
				wire, err := encodeBinary(65536, func(w *codecWriter) { w.dictionary([][]Interval{ports}, []rightRef{{TCP: 1}}, 1, max+1) })
				if err != nil {
					t.Fatal(err)
				}
				r := newCodecReader(wire, 65536)
				ps, rs := r.dictionary(1, max, 2*max)
				if n > max {
					if r.finish() != ErrSize {
						t.Fatal("interval count exceeded")
					}
					return
				}
				if err := r.finish(); err != nil {
					t.Fatal(err)
				}
				if _, err := readDictionary(ps, rs, 1, max); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
