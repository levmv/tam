package roster

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestOwnBudgetDoesNotHideSignedUpdate(t *testing.T) {
	f := testFixture(t, 1)
	body := fixtureBody(t, f, 1)
	wide := DefaultLimits()
	wide.View = MaxViewBytes
	plain := make([]byte, DefaultViewBytes+1)
	context := Context{NetID: f.service.NetID, Format: FormatVersion, Version: 1, Descriptor: body.Sections[1].Descriptor}
	context.PlainLength = uint32(len(plain))
	var err error
	body.Sections[1], err = SealSection(context, f.views[0].Self.Identity.DHPublic, plain, fixtureEntropy(72, 64), wide)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := SignDocument(f.network, 1, nil, body, wide)
	if err != nil {
		t.Fatal(err)
	}
	r := &observedReader{source: bytes.NewReader(raw)}
	d, err := ReadDocument(r, int64(len(raw)), f.service.NetPublic, DefaultLimits())
	if err != nil {
		t.Fatalf("own byte budget rejected the common container: %v", err)
	}
	// Local refusal precedes ciphertext loading, even with a now-failing source.
	r.err = errors.New("must not read oversized own ciphertext")
	calls := r.calls
	if _, err := d.OpenView(1, f.nodes[0]); err != ErrSize || r.calls != calls {
		t.Fatalf("late/unbounded own-budget refusal: %v", err)
	}
	if d.Revision().Version != 1 || len(d.HeaderBytes()) == 0 {
		t.Fatal("unusable own view lost authenticated revision")
	}
}

func TestStoredIntervalBudgetCountsStorage(t *testing.T) {
	f, v := richView(t)
	v.Inbound = []Grant{{Node: v.Outbound[0].Node, Rights: Rights{TCP: []Interval{{22, 22}}}}}
	limits := DefaultLimits()
	limits.ViewIntervals = 1
	b, err := EncodeView(v, f.service, limits)
	if err != nil {
		t.Fatal("equal sets were not interned before accounting", err)
	}
	if _, err := DecodeView(b, f.service, limits); err != nil {
		t.Fatal(err)
	}

	payload := viewPayload(v)
	payload.PortSets = append(payload.PortSets, []Interval{{22, 22}})
	payload.Rights = append(payload.Rights, rightRef{TCP: 2})
	payload.Peers[0].Inbound = 2
	b, err = encodeViewRecord(payload, limits.View)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeView(b, f.service, limits); err != ErrSize {
		t.Fatal("separately stored duplicate sets bypassed storage quota", err)
	}
	limits.ViewIntervals = 2
	if _, err := DecodeView(b, f.service, limits); err != nil {
		t.Fatal("exact storage budget rejected", err)
	}
	limits.ViewIntervals = 1
	v.Inbound[0].Rights.TCP[0] = Interval{23, 23}
	if _, err := EncodeView(v, f.service, limits); !errors.Is(err, ErrSize) || !strings.Contains(err.Error(), "stored view intervals") {
		t.Fatal("publisher failed to identify storage limit", err)
	}
	for _, n := range []int{0, -1, MaxViewStoredIntervals + 1} {
		limits.ViewIntervals = n
		if limits.Validate() != ErrSize {
			t.Fatal("invalid interval budget accepted")
		}
	}
}

func TestAggregateDictionaryBudgetBoundary(t *testing.T) {
	for _, total := range []int{MaxViewStoredIntervals - 1, MaxViewStoredIntervals, MaxViewStoredIntervals + 1} {
		var sets [][]Interval
		remaining := total
		for remaining != 0 {
			p := make([]Interval, min(remaining, MaxInboundIntervals))
			for i := range p {
				p[i] = Interval{uint16(i*2 + 1), uint16(i*2 + 1)}
			}
			sets = append(sets, p)
			remaining -= len(p)
		}
		b, err := encodeBinary(3<<20, func(w *codecWriter) { w.dictionary(sets, nil, 2*(MaxMembers-1), MaxInboundIntervals) })
		if err != nil {
			t.Fatal(err)
		}
		r := newCodecReader(b, 3<<20)
		decoded, _ := r.dictionary(2*(MaxMembers-1), MaxInboundIntervals, MaxViewStoredIntervals)
		allocated := 0
		for _, p := range decoded {
			allocated += len(p)
		}
		if total > MaxViewStoredIntervals {
			if r.finish() != ErrSize || allocated > MaxViewStoredIntervals {
				t.Fatal("aggregate quota checked after allocation")
			}
		} else if err := r.finish(); err != nil || allocated != total {
			t.Fatal("valid aggregate boundary rejected", err)
		}
	}
}
