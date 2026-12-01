package envelope

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"tam/internal/wire"
)

func hexBytes(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEnvelopeVectors(t *testing.T) {
	var vectors struct {
		Secret  string
		Records []struct {
			Name, Mode, Nonce, Message, Record string
			PadTo                              int `json:"pad_to"`
		}
	}
	raw, err := os.ReadFile("../../../testdata/vectors/envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	secret := Secret(hexBytes(t, vectors.Secret))
	for _, v := range vectors.Records {
		t.Run(v.Mode+"/"+v.Name, func(t *testing.T) {
			message, expected := hexBytes(t, v.Message), hexBytes(t, v.Record)
			random := bytes.NewReader(hexBytes(t, v.Nonce))
			buf := make([]byte, len(expected))
			copy(buf, message)
			var record, plain []byte
			switch v.Mode {
			case "udp":
				codec, err := NewDatagram(secret)
				if err != nil {
					t.Fatal(err)
				}
				record, err = codec.Seal(buf, buf[:len(message)], v.PadTo, random)
				if err != nil || !bytes.Equal(record, expected) {
					t.Fatalf("seal got %x, %v", record, err)
				}
				plain, err = codec.Open(record[nonceSize:], record)
				if err != nil {
					t.Fatal(err)
				}
			case "udp/masked":
				codec, err := NewDatagram(secret)
				if err != nil {
					t.Fatal(err)
				}
				record, err = codec.MaskData(buf, buf[:len(message)], random)
				if err != nil || !bytes.Equal(record, expected) {
					t.Fatalf("mask got %x, %v", record, err)
				}
				var ok bool
				if plain, ok = codec.UnmaskData(record); !ok {
					t.Fatal("could not unmask DATA vector")
				}
			case "tcp/dialer", "tcp/listener":
				direction := FromDialer
				if v.Mode == "tcp/listener" {
					direction = FromListener
				}
				codec, err := NewStream(secret, direction)
				if err != nil {
					t.Fatal(err)
				}
				record, err = codec.Seal(buf, buf[:len(message)], v.PadTo, random)
				if err != nil || !bytes.Equal(record, expected) {
					t.Fatalf("seal got %x, %v", record, err)
				}
				header, err := codec.OpenHeader(record[:StreamHeaderSize])
				if err != nil || header.BodySize() != len(record)-StreamHeaderSize {
					t.Fatalf("bad header size %d, %v", header.BodySize(), err)
				}
				body := record[StreamHeaderSize:]
				plain, err = header.Open(body, body)
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatalf("unknown mode %q", v.Mode)
			}
			if !bytes.Equal(plain, message) {
				t.Fatalf("open got %x, want %x", plain, message)
			}
			if _, err := wire.DecodeLink(plain); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDatagramBoundsAndFailedKeyTrial(t *testing.T) {
	current, err := NewDatagram(Secret{1})
	if err != nil {
		t.Fatal(err)
	}
	old, err := NewDatagram(Secret{2})
	if err != nil {
		t.Fatal(err)
	}
	var packet [MaxDatagram + 1]byte
	message := bytes.Repeat([]byte{8}, wire.MaxLinkMessage)
	record, err := old.Seal(packet[:], message, 0, strings.NewReader(strings.Repeat("x", nonceSize)))
	if len(record) != MaxDatagram || err != nil {
		t.Fatalf("full datagram: %d, %v", len(record), err)
	}
	var scratch [wire.MaxLinkMessage + sizeField]byte
	if _, err := current.Open(scratch[:], record); !errors.Is(err, ErrAuth) {
		t.Fatalf("unrelated key opened a record: %v", err)
	}
	plain, err := old.Open(scratch[:], record)
	if err != nil || !bytes.Equal(plain, message) {
		t.Fatalf("key trial modified input: %v", err)
	}
	for _, size := range []int{0, nonceSize + minBody - 1, MaxDatagram + 1} {
		if _, err := old.Open(scratch[:], packet[:size]); !errors.Is(err, ErrSize) {
			t.Fatalf("open accepted size %d: %v", size, err)
		}
	}
	packet[MaxDatagram-1] ^= 1
	if _, err := old.Open(scratch[:], record); !errors.Is(err, ErrAuth) {
		t.Fatalf("open accepted a modified tag: %v", err)
	}
	if _, err := old.Seal(packet[:MaxDatagram-1], message, 0, strings.NewReader("")); !errors.Is(err, ErrSize) {
		t.Fatalf("seal accepted short dst: %v", err)
	}
	if _, err := old.Seal(packet[:], message, MaxDatagram, strings.NewReader("")); !errors.Is(err, ErrSize) {
		t.Fatalf("seal accepted oversized padding: %v", err)
	}
	if _, err := old.Seal(packet[:], message, 0, strings.NewReader("short")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("seal ignored entropy failure: %v", err)
	}
}

func TestStreamAuthenticatesLengthAndBindsBody(t *testing.T) {
	dialer, err := NewStream(Secret{3}, FromDialer)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := NewStream(Secret{3}, FromListener)
	if err != nil {
		t.Fatal(err)
	}
	message := bytes.Repeat([]byte{7}, MaxStreamMessage)
	var a, b [MaxStreamRecord]byte
	for i, buf := range [][]byte{a[:], b[:]} {
		random := bytes.NewReader(bytes.Repeat([]byte{byte(i + 1)}, nonceSize))
		record, err := dialer.Seal(buf, message, 0, random)
		if len(record) != MaxStreamRecord || err != nil {
			t.Fatalf("full record: %d, %v", len(record), err)
		}
	}
	header, err := dialer.OpenHeader(a[:StreamHeaderSize])
	if err != nil || header.BodySize() != MaxStreamBody {
		t.Fatalf("full body: %d, %v", header.BodySize(), err)
	}
	if _, err := listener.OpenHeader(a[:StreamHeaderSize]); !errors.Is(err, ErrAuth) {
		t.Fatalf("listener key accepted dialer's length: %v", err)
	}
	if _, err := dialer.OpenHeader(a[:StreamHeaderSize-1]); !errors.Is(err, ErrSize) {
		t.Fatalf("accepted truncated header: %v", err)
	}
	var scratch [MaxStreamMessage + sizeField]byte
	if _, err := header.Open(scratch[:], b[StreamHeaderSize:]); !errors.Is(err, ErrAuth) {
		t.Fatalf("accepted a different record's body: %v", err)
	}
	if _, err := header.Open(scratch[:], a[StreamHeaderSize:len(a)-1]); !errors.Is(err, ErrSize) {
		t.Fatalf("accepted truncated body: %v", err)
	}
	a[nonceSize] ^= 1
	if _, err := dialer.OpenHeader(a[:StreamHeaderSize]); !errors.Is(err, ErrAuth) {
		t.Fatalf("accepted altered length: %v", err)
	}
	plain, err := header.Open(scratch[:], a[StreamHeaderSize:])
	if err != nil || !bytes.Equal(plain, message) {
		t.Fatalf("header did not own its prefix: %v", err)
	}

	for i, n := range []int{0, minBody - 1, MaxStreamBody + 1, 65535} {
		var malformed [StreamHeaderSize]byte
		malformed[0] = byte(i + 3)
		nonce := malformed[:nonceSize]
		size := binary.LittleEndian.AppendUint16(nil, uint16(n))
		dialer.length.Seal(malformed[nonceSize:nonceSize], nonce, size, nil)
		if _, err := dialer.OpenHeader(malformed[:]); !errors.Is(err, ErrSize) {
			t.Fatalf("accepted authenticated length %d: %v", n, err)
		}
	}
}
