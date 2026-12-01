package proxy

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const maxHTTPHeader = 8 << 10

type Request struct {
	User   string
	Target Target
	http   bool
	early  []byte
}

// ReadRequest accepts HTTP CONNECT on loopback and keeps any tunnel bytes read
// along with the headers. The mesh service uses SOCKS5 exclusively.
func ReadRequest(socket io.ReadWriter, local bool) (Request, error) {
	if !local {
		_, target, err := readSOCKSConnect(socket, false)
		return Request{Target: target}, err
	}
	reader := bufio.NewReader(socket)
	first, err := reader.Peek(1)
	if err != nil {
		return Request{}, err
	}
	request := Request{http: first[0] != 5}
	if request.http {
		var status string
		request.User, request.Target, status = readHTTPConnect(reader)
		if status != "" {
			_ = httpReply(socket, status)
			return Request{}, errors.New("invalid HTTP CONNECT request")
		}
	} else {
		stream := struct {
			io.Reader
			io.Writer
		}{reader, socket}
		request.User, request.Target, err = readSOCKSConnect(stream, true)
		if err != nil {
			return Request{}, err
		}
	}
	request.early, _ = reader.Peek(reader.Buffered())
	return request, nil
}

// Reply sends the request's protocol-specific result. On success, bytes that
// followed the header in the same read are forwarded before starting the relay.
func (r Request) Reply(client io.Writer, code byte, bound netip.AddrPort, next io.Writer) error {
	var err error
	if r.http {
		status := "502 Bad Gateway"
		switch code {
		case Success:
			status = "200 Connection Established"
		case Denied:
			status = "403 Forbidden"
		case NoExit:
			status = "407 Proxy Authentication Required"
		}
		err = httpReply(client, status)
	} else {
		if code == NoExit {
			code = Denied
		}
		err = socksReply(client, code, bound)
	}
	if err == nil && code == Success && len(r.early) != 0 {
		_, err = next.Write(r.early)
	}
	return err
}

// NoExit asks a local client to select an exit when no default is set.
const NoExit byte = 0xff

func readHTTPConnect(r *bufio.Reader) (string, Target, string) {
	const badRequest = "400 Bad Request"
	const authRequired = "407 Proxy Authentication Required"
	remaining := maxHTTPHeader
	line := func() (string, bool) {
		raw, err := r.ReadSlice('\n')
		remaining -= len(raw)
		if err != nil || remaining < 0 || len(raw) < 2 || raw[len(raw)-2] != '\r' {
			return "", false
		}
		return string(raw[:len(raw)-2]), true
	}
	start, ok := line()
	method, rest, space := strings.Cut(start, " ")
	authority, version, separator := strings.Cut(rest, " ")
	if !ok || !space || !separator || version != "HTTP/1.1" && version != "HTTP/1.0" {
		return "", Target{}, badRequest
	}
	if method != "CONNECT" {
		return "", Target{}, "405 Method Not Allowed"
	}
	target, ok := httpTarget(authority)
	if !ok {
		return "", Target{}, badRequest
	}
	var user string
	for {
		header, ok := line()
		if !ok {
			return "", Target{}, badRequest
		}
		if header == "" {
			return user, target, ""
		}
		name, value, colon := strings.Cut(header, ":")
		if !colon || !headerName(name) {
			return "", Target{}, badRequest
		}
		for _, b := range []byte(value) {
			if b < ' ' && b != '\t' || b == 0x7f {
				return "", Target{}, badRequest
			}
		}
		value = strings.Trim(value, " \t")
		switch {
		case strings.EqualFold(name, "Transfer-Encoding"), strings.EqualFold(name, "Content-Length") && value != "0":
			return "", Target{}, badRequest
		case strings.EqualFold(name, "Proxy-Authorization"):
			if user != "" {
				return "", Target{}, badRequest
			}
			// On loopback, the Basic username selects the gateway. The
			// password is discarded.
			user = basicUsername(value)
			if user == "" {
				return "", Target{}, authRequired
			}
		}
	}
}

func httpTarget(authority string) (Target, bool) {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return Target{}, false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return Target{}, false
	}
	target := Target{Port: uint16(number)}
	if address, err := netip.ParseAddr(host); err == nil {
		target.Address = address.Unmap()
		return target, address.Zone() == "" && (authority[0] == '[') == address.Is6()
	}
	if strings.HasPrefix(authority, "[") {
		return Target{}, false
	}
	target.Name, err = DNSName(host)
	return target, err == nil
}

func headerName(name string) bool {
	if name == "" {
		return false
	}
	for _, b := range []byte(name) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b))) {
			return false
		}
	}
	return true
}

func basicUsername(value string) string {
	scheme, encoded, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimLeft(encoded, " "))
	if err != nil {
		return ""
	}
	user, _, colon := strings.Cut(string(raw), ":")
	if !colon || len(user) > 255 {
		return ""
	}
	return user
}

func httpReply(w io.Writer, status string) error {
	response := "HTTP/1.1 " + status + "\r\n"
	if status != "200 Connection Established" {
		response += "Connection: close\r\nContent-Length: 0\r\n"
		if status == "407 Proxy Authentication Required" {
			response += "Proxy-Authenticate: Basic realm=\"tam\"\r\n"
		} else if status == "405 Method Not Allowed" {
			response += "Allow: CONNECT\r\n"
		}
	}
	_, err := io.WriteString(w, response+"\r\n")
	return err
}
