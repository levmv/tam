package wire

import (
	"bytes"
	"encoding/hex"
	json "encoding/json/v2"
	"net/netip"
	"os"
	"reflect"
	"testing"
)

const (
	testIndex    = 0x01020304
	testReceiver = 0x05060708
	testCounter  = 0x0102030405060708
)

func readVectors(t testing.TB, name string) map[string][]byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/vectors/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Version     int    `json:"version"`
		Description string `json:"description"`
		Vectors     []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &file); err != nil {
		t.Fatal(err)
	}
	if file.Version != 1 || len(file.Vectors) == 0 {
		t.Fatal("invalid vector file")
	}
	result := make(map[string][]byte)
	for _, v := range file.Vectors {
		if _, exists := result[v.Name]; exists {
			t.Fatalf("duplicate vector %q", v.Name)
		}
		b, err := hex.DecodeString(v.Hex)
		if err != nil {
			t.Fatal(err)
		}
		result[v.Name] = b
	}
	return result
}

func sequence(n, start int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(start + i)
	}
	return p
}

// The expected values are independent of the production encoder. The checked-in
// byte fixtures were packed independently using Python's struct module.
func checkVector[T any](t *testing.T, src []byte, want T, decode func([]byte) (T, error), encode func([]byte, T) (int, error)) {
	t.Helper()
	if len(src) == 0 {
		t.Fatal("missing vector")
	}
	before := bytes.Clone(src)
	got, err := decode(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(src, before) {
		t.Fatal("decoder modified its input")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("decoded value: got %#v, want %#v", got, want)
	}
	dst := bytes.Repeat([]byte{0xb7}, len(src)+7)
	n, err := encode(dst, want)
	if err != nil || n != len(src) || !bytes.Equal(dst[:n], src) {
		t.Fatalf("encoding mismatch: n=%d err=%v bytes=%x", n, err, dst)
	}
	if !bytes.Equal(dst[n:], bytes.Repeat([]byte{0xb7}, 7)) {
		t.Fatal("encoder wrote past its output")
	}
	if !bytes.Equal(src, before) {
		t.Fatal("codec modified its input")
	}
	inPlace := bytes.Clone(src)
	view, err := decode(inPlace)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := encode(inPlace, view); err != nil || n != len(src) || !bytes.Equal(inPlace, src) {
		t.Fatalf("in-place encoding mismatch: n=%d err=%v", n, err)
	}
	for _, size := range []int{0, len(src) - 1} {
		clear(dst)
		if n, err := encode(dst[:size], want); n != 0 || err == nil {
			t.Fatalf("accepted short output buffer of length %d", size)
		}
		if !bytes.Equal(dst, make([]byte, len(dst))) {
			t.Fatal("failed encoder modified its output")
		}
	}
}

func TestLinkVectors(t *testing.T) {
	vectors := readVectors(t, "link")
	for _, tc := range []struct {
		name string
		want LinkMessage
	}{
		{"init", LinkMessage{Kind: KindInit, SenderIndex: testIndex, Payload: sequence(116, 0)}},
		{"resp", LinkMessage{Kind: KindResp, SenderIndex: testIndex, ReceiverIndex: testReceiver, Payload: sequence(68, 128)}},
		{"data", LinkMessage{Kind: KindData, ReceiverIndex: testIndex, Counter: testCounter, Payload: bytes.Repeat([]byte{0xa5}, 24)}},
	} {
		t.Run(tc.name, func(t *testing.T) { checkVector(t, vectors[tc.name], tc.want, DecodeLink, EncodeLink) })
	}
}

func TestFrameVectors(t *testing.T) {
	vectors := readVectors(t, "frame")
	for _, tc := range []struct {
		name string
		typ  Type
	}{
		{"data", TypeData}, {"ctrl", TypeControl}, {"e2e_init", TypeE2EInit}, {"e2e_resp", TypeE2EResp},
		{"probe", TypeProbe}, {"probe_reply", TypeProbeReply}, {"probe_mtu", TypeProbe},
		{"path_challenge", TypePathChallenge}, {"path_response", TypePathResponse}, {"e2e_confirm", TypeE2EConfirm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := vectors[tc.name]
			want := Frame{Header: Header{Type: tc.typ, TTL: 8, Src: 1, Dst: 2}, Body: src[8:]}
			checkVector(t, src, want, DecodeFrame, EncodeFrame)
		})
	}
}

func TestProtectedVectors(t *testing.T) {
	vectors := readVectors(t, "frame")
	for _, tc := range []struct {
		name string
		typ  Type
		size int
	}{{"data", TypeData, 17}, {"ctrl", TypeControl, 20}, {"e2e_confirm", TypeE2EConfirm, 20}} {
		t.Run(tc.name, func(t *testing.T) {
			checkVector(t, vectors[tc.name][8:], Protected{KeyID: testIndex, Counter: testCounter, Ciphertext: bytes.Repeat([]byte{0xa5}, tc.size)},
				func(src []byte) (Protected, error) { return DecodeProtected(src, tc.typ) },
				func(dst []byte, p Protected) (int, error) { return EncodeProtected(dst, p, tc.typ) })
		})
	}
}

func TestHandshakeVectors(t *testing.T) {
	vectors := readVectors(t, "frame")
	for _, response := range []bool{false, true} {
		name, want := "e2e_init", Handshake{SenderIndex: testIndex, Noise: sequence(116, 0)}
		if response {
			name, want = "e2e_resp", Handshake{SenderIndex: testIndex, ReceiverIndex: testReceiver, Noise: sequence(68, 128)}
		}
		t.Run(name, func(t *testing.T) {
			checkVector(t, vectors[name][8:], want,
				func(src []byte) (Handshake, error) { return DecodeHandshake(src, response) },
				func(dst []byte, h Handshake) (int, error) { return EncodeHandshake(dst, h, response) })
		})
	}
}

func TestPayloadVectors(t *testing.T) {
	v := readVectors(t, "payload")
	t.Run("init", func(t *testing.T) {
		checkVector(t, v["init"], InitPayload{MinVersion: 1, MaxVersion: 2, SenderIndex: testIndex, BootEpoch: 9, InitSeq: 11}, DecodeInitPayload, EncodeInitPayload)
	})
	t.Run("resp", func(t *testing.T) {
		checkVector(t, v["resp"], RespPayload{SelectedVersion: 1, SenderIndex: testIndex, ReceiverIndex: testReceiver, BootEpoch: 9}, DecodeRespPayload, EncodeRespPayload)
	})
	for _, tc := range []struct {
		name string
		op   Confirm
	}{{"confirm_request", ConfirmRequest}, {"confirm_reply", ConfirmReply}} {
		t.Run(tc.name, func(t *testing.T) { checkVector(t, v[tc.name], tc.op, DecodeConfirm, EncodeConfirm) })
	}
}

func TestProbeVectors(t *testing.T) {
	v := readVectors(t, "frame")
	for _, name := range []string{"probe", "probe_reply", "probe_mtu"} {
		t.Run(name, func(t *testing.T) {
			response := name == "probe_reply"
			want := Probe{ID: testCounter, Stamp: 123456789, RosterVersion: 7, RosterHash: [32]byte(sequence(32, 0)), SentPackets: 10, ReceivedPackets: 20, Padding: []byte{}}
			if response {
				want.Observed = netip.MustParseAddrPort("198.51.100.7:54321")
			}
			if name == "probe_mtu" {
				want.Flags, want.Padding = ProbeFlagMTU, bytes.Repeat([]byte{0xa5}, 1214)
			}
			checkVector(t, v[name][8:], want,
				func(src []byte) (Probe, error) { return DecodeProbe(src, response) },
				func(dst []byte, p Probe) (int, error) { return EncodeProbe(dst, p, response) })
		})
	}
	for _, address := range []string{"[2001:db8::1]:12345", "198.51.100.7:12345"} {
		t.Run(address, func(t *testing.T) {
			p := Probe{ID: 1, Observed: netip.MustParseAddrPort(address)}
			var dst [ProbeHeaderSize]byte
			n, err := EncodeProbe(dst[:], p, true)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecodeProbe(dst[:n], true)
			if err != nil || got.Observed != p.Observed || got.RosterVersion != 0 || got.RosterHash != [32]byte{} {
				t.Fatalf("observed address/bootstrap round trip: %#v, %v", got, err)
			}
		})
	}
}

func TestPathVectors(t *testing.T) {
	v := readVectors(t, "frame")
	for _, name := range []string{"path_challenge", "path_response"} {
		t.Run(name, func(t *testing.T) { checkVector(t, v[name][8:], [16]byte(sequence(16, 0)), DecodePath, EncodePath) })
	}
}

func TestControlVectors(t *testing.T) {
	v := readVectors(t, "payload")
	for _, name := range []string{"keepalive", "echo_request_short", "echo_reply_short", "echo_request_full", "echo_reply_full"} {
		t.Run(name, func(t *testing.T) {
			want := Control{Op: ControlKeepalive}
			if name != "keepalive" {
				want.Op, want.RequestID = ControlEchoRequest, [16]byte(sequence(16, 0))
				want.Padding = bytes.Repeat([]byte{0xa5}, len(v[name])-20)
				if name == "echo_reply_short" || name == "echo_reply_full" {
					want.Op, want.RosterVersion = ControlEchoReply, 7
					want.RosterHash = [32]byte(sequence(32, 0))
					want.FirstHop, want.Transport = 2, TransportUDP
					want.Padding = bytes.Repeat([]byte{0xa5}, len(v[name])-64)
				}
			}
			checkVector(t, v[name], want, DecodeControl, EncodeControl)
		})
	}
}

func TestRouteControlVectors(t *testing.T) {
	v := readVectors(t, "payload")
	id := [16]byte(sequence(16, 0))
	checkVector(t, v["route_request"], Control{Op: ControlRouteRequest, RequestID: id, Route: RouteReport{Target: 7}}, DecodeControl, EncodeControl)
	reply := Control{Op: ControlRouteReply, RequestID: id, Route: RouteReport{Target: 7, NextHop: 2, Transport: TransportUDP, Relay: true,
		Generation: 0x0102030405060708, RosterVersion: 9, RosterHash: [32]byte(sequence(32, 0)), CostMS: 250,
		MTU: RouteMTUConfirmed, MTUSize: MaxLinkMessage, RTTMicroseconds: 12345, RTTAgeMS: 100, MTUAgeMS: 200}}
	checkVector(t, v["route_reply"], reply, DecodeControl, EncodeControl)
	reply.Route = RouteReport{Target: 7, RosterVersion: 9, RosterHash: reply.Route.RosterHash}
	var raw [RouteReplySize]byte
	if _, err := EncodeControl(raw[:], reply); err != nil {
		t.Fatal("could not encode no-route reply", err)
	}
	checkVector(t, raw[:], reply, DecodeControl, EncodeControl)
	reply.Padding = []byte{1}
	if _, err := EncodeControl(raw[:], reply); err != ErrSize {
		t.Fatalf("route reply accepted padding: %v", err)
	}
}
