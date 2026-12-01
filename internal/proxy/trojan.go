package proxy

import (
	"encoding/binary"
	"errors"
	"io"
)

const (
	TrojanConnect = 1
	TrojanDNS     = 3 // UDP ASSOCIATE is used only for DNS.
)

var errTrojan = errors.New("invalid Trojan request")

func ReadTrojanPassword(r io.Reader) ([56]byte, error) {
	var header [58]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || header[56] != '\r' || header[57] != '\n' {
		return [56]byte{}, errTrojan
	}
	return [56]byte(header[:56]), nil
}

func ReadTrojanRequest(r io.Reader) (byte, Target, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil || header[0] != TrojanConnect && header[0] != TrojanDNS {
		return 0, Target{}, errTrojan
	}
	target, err := readTarget(r, header[1])
	if err != nil || readTrojanSeparator(r) != nil {
		return 0, Target{}, errTrojan
	}
	return header[0], target, nil
}

func readTrojanSeparator(r io.Reader) error {
	var separator [2]byte
	if _, err := io.ReadFull(r, separator[:]); err != nil || separator != [2]byte{'\r', '\n'} {
		return errTrojan
	}
	return nil
}

func ReadTrojanDatagram(r io.Reader, buffer []byte) (Target, []byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:1]); err != nil {
		return Target{}, nil, err
	}
	target, err := readTarget(r, header[0])
	if err != nil {
		return Target{}, nil, errTrojan
	}
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Target{}, nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n == 0 || n > len(buffer) || readTrojanSeparator(r) != nil {
		return Target{}, nil, errTrojan
	}
	_, err = io.ReadFull(r, buffer[:n])
	return target, buffer[:n], err
}

func WriteTrojanDatagram(w io.Writer, target Target, packet []byte) error {
	if len(packet) == 0 || len(packet) > 65535 {
		return errTrojan
	}
	header := appendTarget(nil, target)
	header = binary.BigEndian.AppendUint16(header, uint16(len(packet)))
	_, err := w.Write(append(append(header, '\r', '\n'), packet...))
	return err
}
