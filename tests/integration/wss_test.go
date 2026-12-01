//go:build linux && integration

package integration

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"

	"tam/internal/ctl"
	"tam/internal/linuxio"
	"tam/internal/roster"
	"tam/internal/testnet"
	"tam/internal/wire"
)

const wssProxyAddress = "127.0.0.1:10443"

func TestLinuxWSSTransport(t *testing.T) {
	if !isolated(t) {
		return
	}
	cert, key := testWSSCertificate(t)
	socket := filepath.Join(t.TempDir(), "ws.sock")
	f, err := testnet.New([32]byte{143}, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Source.Nodes[1].Endpoints = []roster.Endpoint{{
		Name: "wss", Profile: roster.WSS, WSSSocket: socket, WSSURL: "wss://localhost:10443/link-test",
	}}
	raw, err := f.Publish(1, nil, roster.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, raw)
	startWSSProxy(t, hosts[0], cert, key, socket, "")
	hosts[1].start(t, 2)
	waitStatus(t, hosts[1], func(s *ctl.Status) bool { return s.DataReady })
	hosts[0].start(t, 1, "SSL_CERT_FILE="+cert)
	waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.DataReady })
	fullTransportEcho(t, hosts, 0, wire.TransportWSS)
	fullTransportEcho(t, hosts, 1, wire.TransportWSS)
	waitStreamAccounting(t, hosts)
	hosts[1].stop()
	waitStatus(t, hosts[0], func(s *ctl.Status) bool { return s.UsableLinks == 0 })
	hosts[1].start(t, 2)
	waitStatus(t, hosts[1], func(s *ctl.Status) bool { return s.DataReady })
	fullTransportEcho(t, hosts, 0, wire.TransportWSS)
}

func TestWSSDialHandshake(t *testing.T) {
	if !isolated(t) {
		return
	}
	cert, key := testWSSCertificate(t)
	t.Setenv("SSL_CERT_FILE", cert)
	trusted, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = testWSSCertificate(t)
	unknown, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		cert    tls.Certificate
		alpn    []string
		want    error
		upgrade bool
	}{
		{"untrusted certificate", unknown, []string{"http/1.1"}, linuxio.ErrWSSTLS, false},
		{"no ALPN", trusted, []string{}, linuxio.ErrWSSALPN, false},
		{"HTTP/2 only", trusted, []string{"h2"}, linuxio.ErrWSSALPN, false},
		{"invalid Upgrade response", trusted, []string{"http/1.1"}, linuxio.ErrWSSUpgrade, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var request, offeredHTTP11 atomic.Bool
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				request.Store(true)
				w.WriteHeader(http.StatusOK)
			}))
			s.Config.ErrorLog = log.New(io.Discard, "", 0)
			s.TLS = &tls.Config{Certificates: []tls.Certificate{tc.cert}, NextProtos: tc.alpn,
				GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
					offeredHTTP11.Store(slices.Equal(info.SupportedProtos, []string{"http/1.1"}))
					return nil, nil
				}}
			s.StartTLS()
			defer s.Close()
			port := strconv.Itoa(s.Listener.Addr().(*net.TCPAddr).Port)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			conn, err := linuxio.DialWSS(ctx, &net.Dialer{}, "wss://localhost:"+port+"/upgrade-test", nil)
			if conn != nil {
				_ = conn.Close()
			}
			if !errors.Is(err, tc.want) || request.Load() != tc.upgrade {
				t.Fatalf("want %v and HTTP request=%t, got %v and HTTP request=%t", tc.want, tc.upgrade, err, request.Load())
			}
			if !offeredHTTP11.Load() {
				t.Fatal("the client did not restrict its offer to HTTP/1.1")
			}
		})
	}
	t.Run("frame buffered with Upgrade response", func(t *testing.T) {
		const message = "first buffered record"
		frame := ws.MustCompileFrame(ws.NewBinaryFrame([]byte(message)))
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			response := fmt.Appendf(nil, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n",
				base64.StdEncoding.EncodeToString(sum[:]))
			if _, err := conn.Write(append(response, frame...)); err != nil {
				t.Error(err)
			}
		}))
		s.TLS = &tls.Config{Certificates: []tls.Certificate{trusted}, NextProtos: []string{"http/1.1"}}
		s.StartTLS()
		defer s.Close()
		port := strconv.Itoa(s.Listener.Addr().(*net.TCPAddr).Port)
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		conn, err := linuxio.DialWSS(ctx, &net.Dialer{}, "wss://localhost:"+port+"/upgrade-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// Cancelling the handshake context must leave an upgraded socket open.
		cancel()
		got, err := conn.Read(time.Now().Add(time.Second))
		if err != nil || string(got) != message {
			t.Fatalf("buffered frame: got %d bytes, %v", len(got), err)
		}
	})
}

func testWSSCertificate(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, block := range map[string]*pem.Block{
		certPath: {Type: "CERTIFICATE", Bytes: cert}, keyPath: {Type: "EC PRIVATE KEY", Bytes: der},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func startWSSProxy(t *testing.T, host *cliHost, cert, key, socket, mode string) func() {
	t.Helper()
	cmd := exec.Command("nsenter", "-t", strconv.Itoa(host.command.Process.Pid), "-n", os.Args[0], "-test.run", "^TestWSSProxyProcess$", "-test.v")
	cmd.Env = append(os.Environ(), "TAM_WSS_TEST_SOCKET="+socket, "TAM_WSS_TEST_CERT="+cert, "TAM_WSS_TEST_KEY="+key, "TAM_WSS_TEST_MODE="+mode)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	t.Cleanup(stop)
	lines := bufio.NewScanner(stdout)
	for lines.Scan() {
		if lines.Text() == "WSS proxy ready" {
			return stop
		}
		t.Log(lines.Text())
	}
	t.Fatalf("WSS proxy did not start: %v", lines.Err())
	return nil
}

func TestWSSProxyProcess(t *testing.T) {
	socket := os.Getenv("TAM_WSS_TEST_SOCKET")
	if socket == "" {
		t.Skip("WSS proxy subprocess only")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("TAM_WSS_TEST_CERT"), os.Getenv("TAM_WSS_TEST_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", wssProxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "localhost"})
	proxy.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	proxy.ErrorLog = log.New(io.Discard, "", 0)
	var handler http.Handler = proxy
	protocols := []string{"http/1.1"}
	switch os.Getenv("TAM_WSS_TEST_MODE") {
	case "no-alpn":
		protocols = nil
	case "no-upgrade":
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	case "silent-noise":
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err == nil {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}
		})
	}
	s := &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0)}
	fmt.Println("WSS proxy ready")
	if err := s.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: protocols})); err != nil {
		t.Fatal(err)
	}
}
