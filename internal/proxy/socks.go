// Package proxy parses local CONNECTs and carries them over mesh SOCKS5.
package proxy

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strings"
)

const (
	Success     byte = 0
	Failure     byte = 1
	Denied      byte = 2
	Unreachable byte = 4
	Refused     byte = 5
	BadCommand  byte = 7
	BadAddress  byte = 8
)

const (
	noAuth   byte = 0
	userPass byte = 2
)

var errSOCKS = errors.New("invalid SOCKS5 message")

type Target struct {
	Address netip.Addr
	Name    string
	Port    uint16
}

// readSOCKSConnect reads exactly one request. A local username selects an exit.
// The mesh listener accepts only the identity already checked by the caller.
func readSOCKSConnect(conn io.ReadWriter, local bool) (string, Target, error) {
	var header [4]byte
	var names [255]byte
	if _, err := io.ReadFull(conn, header[:2]); err != nil {
		return "", Target{}, err
	}
	if header[0] != 5 || header[1] == 0 {
		return "", Target{}, errSOCKS
	}
	methods := names[:header[1]]
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", Target{}, err
	}
	method := noAuth
	if local && slices.Contains(methods, userPass) {
		method = userPass
	} else if !slices.Contains(methods, noAuth) {
		_, _ = conn.Write([]byte{5, 255})
		return "", Target{}, errSOCKS
	}
	if _, err := conn.Write([]byte{5, method}); err != nil {
		return "", Target{}, err
	}
	var user string
	if method == userPass {
		if _, err := io.ReadFull(conn, header[:2]); err != nil || header[0] != 1 || header[1] == 0 {
			return "", Target{}, errSOCKS
		}
		if _, err := io.ReadFull(conn, names[:header[1]]); err != nil {
			return "", Target{}, err
		}
		user = string(names[:header[1]])
		// RFC 1929 carries a password. On loopback only the username has
		// meaning, so consume the password without retaining it.
		if _, err := io.ReadFull(conn, header[:1]); err != nil {
			return "", Target{}, err
		}
		if _, err := io.ReadFull(conn, names[:header[0]]); err != nil {
			return "", Target{}, err
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return "", Target{}, err
		}
	}
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return "", Target{}, err
	}
	if header[0] != 5 || header[2] != 0 {
		return "", Target{}, errSOCKS
	}
	if header[1] != 1 {
		_ = socksReply(conn, BadCommand, netip.AddrPort{})
		return "", Target{}, errSOCKS
	}
	target, err := readTarget(conn, header[3])
	if err != nil || target.Port == 0 {
		_ = socksReply(conn, BadAddress, netip.AddrPort{})
		return "", Target{}, errSOCKS
	}
	return user, target, nil
}

func readTarget(r io.Reader, kind byte) (target Target, err error) {
	var raw [255]byte
	switch kind {
	case 1:
		_, err = io.ReadFull(r, raw[:4])
		target.Address = netip.AddrFrom4([4]byte(raw[:4]))
	case 4:
		_, err = io.ReadFull(r, raw[:16])
		target.Address = netip.AddrFrom16([16]byte(raw[:16])).Unmap()
	case 3:
		if _, err := io.ReadFull(r, raw[:1]); err != nil {
			return Target{}, err
		}
		name := raw[:raw[0]]
		if _, err = io.ReadFull(r, name); err == nil {
			target.Name, err = DNSName(string(name))
		}
	default:
		return Target{}, errSOCKS
	}
	if err != nil {
		return Target{}, err
	}
	_, err = io.ReadFull(r, raw[:2])
	target.Port = binary.BigEndian.Uint16(raw[:2])
	return target, err
}

func appendTarget(out []byte, target Target) []byte {
	if target.Name != "" {
		out = append(out, 3, byte(len(target.Name)))
		out = append(out, target.Name...)
	} else if target.Address.Is4() {
		out = append(out, 1)
		addr := target.Address.As4()
		out = append(out, addr[:]...)
	} else {
		out = append(out, 4)
		addr := target.Address.As16()
		out = append(out, addr[:]...)
	}
	return binary.BigEndian.AppendUint16(out, target.Port)
}

// Connect passes a parsed request to the mesh SOCKS listener without
// resolving the destination on the calling node.
func Connect(conn io.ReadWriter, target Target) (byte, netip.AddrPort, error) {
	var raw [4]byte
	if _, err := conn.Write([]byte{5, 1, noAuth}); err != nil {
		return Failure, netip.AddrPort{}, err
	}
	if _, err := io.ReadFull(conn, raw[:2]); err != nil || raw[0] != 5 || raw[1] != noAuth {
		return Failure, netip.AddrPort{}, errSOCKS
	}
	if _, err := conn.Write(appendTarget([]byte{5, 1, 0}, target)); err != nil {
		return Failure, netip.AddrPort{}, err
	}
	if _, err := io.ReadFull(conn, raw[:]); err != nil || raw[0] != 5 || raw[2] != 0 || raw[1] > BadAddress {
		return Failure, netip.AddrPort{}, errSOCKS
	}
	if raw[1] != Success {
		return raw[1], netip.AddrPort{}, nil
	}
	bound, err := readTarget(conn, raw[3])
	if err != nil || !bound.Address.IsValid() {
		return Failure, netip.AddrPort{}, errSOCKS
	}
	return Success, netip.AddrPortFrom(bound.Address, bound.Port), nil
}

func socksReply(w io.Writer, code byte, bound netip.AddrPort) error {
	if !bound.IsValid() {
		bound = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	_, err := w.Write(appendTarget([]byte{5, code, 0}, Target{Address: bound.Addr(), Port: bound.Port()}))
	return err
}

// DNSName normalizes an ASCII hostname without applying a resolver search list.
func DNSName(raw string) (string, error) {
	name := strings.TrimSuffix(raw, ".")
	if len(name) == 0 || len(name) > 253 {
		return "", errSOCKS
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errSOCKS
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", errSOCKS
			}
		}
	}
	return strings.ToLower(name), nil
}

func MeshName(name string) bool { return name == "tam" || strings.HasSuffix(name, ".tam") }
