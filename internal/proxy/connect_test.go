package proxy

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestHTTPConnectRejectsUnsupportedRequests(t *testing.T) {
	const connect = "CONNECT example.org:443 HTTP/1.1\r\n"
	for _, tc := range []struct {
		name, request, status string
	}{
		{"other method", "GET http://example.org/ HTTP/1.1\r\n\r\n", "405"},
		{"request body", connect + "Content-Length: 1\r\n\r\nx", "400"},
		{"chunked transfer", connect + "Transfer-Encoding: chunked\r\n\r\n", "400"},
		{"invalid authority", "CONNECT https://example.org:443 HTTP/1.1\r\n\r\n", "400"},
		{"duplicate login", connect + strings.Repeat("Proxy-Authorization: Basic bm9kZS0yOg==\r\n", 2) + "\r\n", "400"},
		{"invalid login", connect + "Proxy-Authorization: Basic *\r\n\r\n", "407"},
		{"oversized header", connect + strings.Repeat("X-Test: some data\r\n", 500) + "\r\n", "400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var response bytes.Buffer
			conn := struct {
				io.Reader
				io.Writer
			}{strings.NewReader(tc.request), &response}
			if _, err := ReadRequest(conn, true); err == nil || !strings.HasPrefix(response.String(), "HTTP/1.1 "+tc.status+" ") {
				t.Fatalf("response %q, error %v", &response, err)
			}
		})
	}
}
