package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
)

func decodeError[T any](decode func([]byte) (T, error)) func([]byte) error {
	return func(src []byte) error { _, err := decode(src); return err }
}

func TestSizeBounds(t *testing.T) {
	links, frames, payloads := readVectors(t, "link"), readVectors(t, "frame"), readVectors(t, "payload")
	type sizeCase struct {
		name   string
		seed   []byte
		min    int
		max    int
		decode func([]byte) error
		fix    func([]byte)
	}
	frameProtected := func(typ Type) func([]byte) error {
		return decodeError(func(p []byte) (Protected, error) { return DecodeProtected(p, typ) })
	}
	probe := func(response bool) func([]byte) error {
		return decodeError(func(p []byte) (Probe, error) { return DecodeProbe(p, response) })
	}
	fixProbe := func(p []byte) {
		if len(p) >= ProbeHeaderSize {
			binary.LittleEndian.PutUint16(p[92:94], uint16(len(p)-ProbeHeaderSize))
		}
	}
	cases := []sizeCase{
		{"link/init", links["init"], 124, 124, decodeError(DecodeLink), nil},
		{"link/resp", links["resp"], 80, 80, decodeError(DecodeLink), nil},
		{"link/data", links["data"], 40, 1348, decodeError(DecodeLink), nil},
		{"protected/data", frames["data"][8:], 29, 1308, frameProtected(TypeData), nil},
		{"protected/ctrl", frames["ctrl"][8:], 32, 1308, frameProtected(TypeControl), nil},
		{"protected/confirm", frames["e2e_confirm"][8:], 32, 32, frameProtected(TypeE2EConfirm), nil},
		{"handshake/init", frames["e2e_init"][8:], 120, 120, decodeError(func(p []byte) (Handshake, error) { return DecodeHandshake(p, false) }), nil},
		{"handshake/resp", frames["e2e_resp"][8:], 76, 76, decodeError(func(p []byte) (Handshake, error) { return DecodeHandshake(p, true) }), nil},
		{"payload/init", payloads["init"], 20, 20, decodeError(DecodeInitPayload), nil},
		{"payload/resp", payloads["resp"], 20, 20, decodeError(DecodeRespPayload), nil},
		{"payload/confirm", payloads["confirm_request"], 4, 4, decodeError(DecodeConfirm), nil},
		{"payload/path", frames["path_challenge"][8:], 16, 16, decodeError(DecodePath), nil},
		{"probe/short", frames["probe"][8:], 94, 222, probe(false), fixProbe},
		{"probe/reply", frames["probe_reply"][8:], 94, 222, probe(true), fixProbe},
		{"probe/mtu", frames["probe_mtu"][8:], 1308, 1308, probe(false), fixProbe},
		{"control/keepalive", payloads["keepalive"], 4, 4, decodeError(DecodeControl), nil},
		{"control/route_request", payloads["route_request"], RouteRequestSize, RouteRequestSize, decodeError(DecodeControl), nil},
		{"control/route_reply", payloads["route_reply"], RouteReplySize, RouteReplySize, decodeError(DecodeControl), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, size := range []int{0, 1, 3, tc.min - 1, tc.min, tc.min + 1, tc.max - 1, tc.max, tc.max + 1} {
				p := make([]byte, size)
				copy(p, tc.seed)
				if tc.fix != nil {
					tc.fix(p)
				}
				err := tc.decode(p)
				if want := size >= tc.min && size <= tc.max; (err == nil) != want {
					t.Errorf("length %d: got %v, want valid=%v", size, err, want)
				}
			}
		})
	}
	for _, name := range []string{"echo_request_short", "echo_reply_short"} {
		t.Run("control/"+name, func(t *testing.T) {
			for _, size := range []int{0, 3, 4, 63, 64, 65, 1279, 1280, 1281} {
				p := make([]byte, size)
				copy(p, payloads[name])
				_, err := DecodeControl(p)
				if (err == nil) != (size == 64 || size == 1280) {
					t.Errorf("length %d: %v", size, err)
				}
			}
		})
	}
}

func TestInvalidFields(t *testing.T) {
	links, frames, payloads := readVectors(t, "link"), readVectors(t, "frame"), readVectors(t, "payload")
	type invalidCase struct {
		name   string
		seed   []byte
		decode func([]byte) error
		start  int
		value  []byte
		want   error
	}
	var cases []invalidCase
	add := func(name string, seed []byte, decode func([]byte) error, start int, value []byte, want error) {
		cases = append(cases, invalidCase{name, seed, decode, start, value, want})
	}
	zero := func(n int) []byte { return make([]byte, n) }
	maxCounter := bytes.Repeat([]byte{0xff}, 8)
	for _, name := range []string{"init", "resp", "data"} {
		add("link/"+name+"/index", links[name], decodeError(DecodeLink), 4, zero(4), ErrValue)
	}
	add("link/resp/receiver", links["resp"], decodeError(DecodeLink), 8, zero(4), ErrValue)
	add("link/data/counter", links["data"], decodeError(DecodeLink), 8, maxCounter, ErrValue)
	add("link/kind", links["data"], decodeError(DecodeLink), 0, []byte{4}, ErrType)
	for _, field := range []struct {
		name string
		at   int
		val  byte
	}{
		{"ttl_zero", 1, 0}, {"ttl_max", 1, MaxTTL + 1}, {"src_zero", 2, 0}, {"src_reserved", 2, 255},
		{"dst_zero", 3, 0}, {"dst_reserved", 3, 255},
	} {
		add("frame/"+field.name, frames["data"], decodeError(DecodeFrame), field.at, []byte{field.val}, ErrValue)
	}
	for _, at := range []int{6, 7} {
		add(fmt.Sprintf("frame/reserved_%d", at), frames["data"], decodeError(DecodeFrame), at, []byte{1}, ErrReserved)
	}
	for _, typ := range []byte{0, 14, 255} {
		add(fmt.Sprintf("frame/type_%d", typ), frames["data"], decodeError(DecodeFrame), 0, []byte{typ}, ErrType)
	}
	for _, name := range []string{"ctrl", "probe", "probe_reply", "path_challenge", "path_response", "e2e_init", "e2e_resp", "e2e_confirm"} {
		add("frame/"+name+"/flow", frames[name], decodeError(DecodeFrame), 4, []byte{1}, ErrValue)
	}
	for _, name := range []string{"data", "ctrl", "e2e_confirm"} {
		typ := Type(frames[name][0])
		decode := decodeError(func(p []byte) (Protected, error) { return DecodeProtected(p, typ) })
		add("protected/"+name+"/key", frames[name][8:], decode, 0, zero(4), ErrValue)
		add("protected/"+name+"/counter", frames[name][8:], decode, 4, maxCounter, ErrValue)
	}
	for _, name := range []string{"e2e_init", "e2e_resp"} {
		response := name == "e2e_resp"
		decode := decodeError(func(p []byte) (Handshake, error) { return DecodeHandshake(p, response) })
		add("handshake/"+name+"/sender", frames[name][8:], decode, 0, zero(4), ErrValue)
	}
	add("handshake/receiver", frames["e2e_resp"][8:], decodeError(func(p []byte) (Handshake, error) { return DecodeHandshake(p, true) }), 4, zero(4), ErrValue)
	for _, field := range []struct {
		name  string
		at, n int
	}{
		{"min_version", 0, 2}, {"sender_index", 4, 4}, {"boot_epoch", 8, 8}, {"init_seq", 16, 4},
	} {
		add("init/"+field.name, payloads["init"], decodeError(DecodeInitPayload), field.at, zero(field.n), ErrValue)
	}
	add("init/version_range", payloads["init"], decodeError(DecodeInitPayload), 2, zero(2), ErrValue)
	for _, field := range []struct{ at, n int }{{0, 2}, {4, 4}, {8, 4}, {12, 8}} {
		add(fmt.Sprintf("resp/zero_%d", field.at), payloads["resp"], decodeError(DecodeRespPayload), field.at, zero(field.n), ErrValue)
	}
	for _, at := range []int{2, 3} {
		add(fmt.Sprintf("resp/reserved_%d", at), payloads["resp"], decodeError(DecodeRespPayload), at, []byte{1}, ErrReserved)
	}
	add("confirm/op", payloads["confirm_request"], decodeError(DecodeConfirm), 0, []byte{2}, ErrValue)
	for _, at := range []int{1, 2, 3} {
		add(fmt.Sprintf("confirm/reserved_%d", at), payloads["confirm_request"], decodeError(DecodeConfirm), at, []byte{1}, ErrReserved)
		add(fmt.Sprintf("control/reserved_%d", at), payloads["echo_request_short"], decodeError(DecodeControl), at, []byte{1}, ErrReserved)
	}
	add("control/op", payloads["echo_request_short"], decodeError(DecodeControl), 0, []byte{255}, ErrType)
	add("control/route/request_target", payloads["route_request"], decodeError(DecodeControl), 20, []byte{255}, ErrValue)
	add("control/route/request_reserved", payloads["route_request"], decodeError(DecodeControl), 21, []byte{1}, ErrReserved)
	add("control/route/reply_flags", payloads["route_reply"], decodeError(DecodeControl), 23, []byte{8}, ErrReserved)
	add("control/route/reply_mtu", payloads["route_reply"], decodeError(DecodeControl), 74, zero(2), ErrValue)
	add("control/route/reply_nohop", payloads["route_reply"], decodeError(DecodeControl), 21, []byte{0}, ErrValue)
	add("control/reply/version", payloads["echo_reply_short"], decodeError(DecodeControl), 20, zero(8), ErrValue)
	for _, v := range []byte{0, 255} {
		add(fmt.Sprintf("control/reply/hop_%d", v), payloads["echo_reply_short"], decodeError(DecodeControl), 60, []byte{v}, ErrValue)
	}
	for _, v := range []byte{0, 4, 255} {
		add(fmt.Sprintf("control/reply/transport_%d", v), payloads["echo_reply_short"], decodeError(DecodeControl), 61, []byte{v}, ErrValue)
	}
	for _, at := range []int{62, 63} {
		add(fmt.Sprintf("control/reply/reserved_%d", at), payloads["echo_reply_short"], decodeError(DecodeControl), at, []byte{1}, ErrReserved)
	}
	probeDecode := decodeError(func(p []byte) (Probe, error) { return DecodeProbe(p, false) })
	replyDecode := decodeError(func(p []byte) (Probe, error) { return DecodeProbe(p, true) })
	add("probe/id", frames["probe"][8:], probeDecode, 0, zero(8), ErrValue)
	add("probe/revision", frames["probe"][8:], probeDecode, 16, zero(8), ErrValue)
	add("probe/hash", frames["probe"][8:], probeDecode, 24, zero(32), ErrValue)
	add("probe/flags", frames["probe"][8:], probeDecode, 72, []byte{2}, ErrValue)
	add("probe/short_mtu", frames["probe"][8:], probeDecode, 72, []byte{1}, ErrSize)
	add("probe/long_short", frames["probe_mtu"][8:], probeDecode, 72, []byte{0}, ErrSize)
	add("probe/padding_length", frames["probe"][8:], probeDecode, 92, []byte{1}, ErrSize)
	add("probe/family", frames["probe"][8:], probeDecode, 73, []byte{5}, ErrValue)
	add("probe/absent_port", frames["probe"][8:], probeDecode, 74, []byte{1}, ErrReserved)
	add("probe/absent_address", frames["probe"][8:], probeDecode, 76, []byte{1}, ErrReserved)
	add("probe/request_address", frames["probe_reply"][8:], probeDecode, 0, []byte{1}, ErrValue)
	add("probe/reply/port", frames["probe_reply"][8:], replyDecode, 74, zero(2), ErrValue)
	add("probe/reply/v4_tail", frames["probe_reply"][8:], replyDecode, 80, []byte{1}, ErrReserved)
	add("probe/reply/unspecified", frames["probe_reply"][8:], replyDecode, 76, zero(4), ErrValue)
	add("probe/reply/multicast", frames["probe_reply"][8:], replyDecode, 76, []byte{224}, ErrValue)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := bytes.Clone(tc.seed)
			copy(p[tc.start:], tc.value)
			if err := tc.decode(p); err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
