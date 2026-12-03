//go:build linux && integration

package integration

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"golang.org/x/net/dns/dnsmessage"

	"tam/internal/ctl"
	"tam/internal/roster"
	"tam/internal/testnet"
)

func TestMobileEntry(t *testing.T) {
	if !isolated(t) {
		return
	}
	f, err := testnet.New([32]byte{142}, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	self, remote := f.Source.Nodes[0].Identity.Ref(), f.Source.Nodes[1].Identity.Ref()
	f.Source.Nodes[0].Functions.Exit = true
	f.Source.Nodes[1].Functions.Exit = true
	for i := range f.Source.Nodes {
		f.Source.Nodes[i].Endpoints = []roster.Endpoint{{Name: "udp", Profile: roster.UDP,
			Listen:    netip.MustParseAddrPort("0.0.0.0:10000"),
			Addresses: []netip.AddrPort{netip.MustParseAddrPort(fmt.Sprintf("192.0.2.%d:10000", i+1))}}}
	}
	f.Source.Rules = []roster.Rule{{Source: roster.Selector{Kind: "node", Node: &self},
		Destination: roster.Selector{Kind: "node", Node: &remote},
		Rights:      roster.Rights{Exit: true, TCP: []roster.Interval{{8443, 8443}}}}}
	socketDir := filepath.Join(t.TempDir(), "listener")
	socket := filepath.Join(socketDir, "mobile.sock")
	const entryURL = "wss://entry.example.test/mobile-path"
	f.Source.MobileEntries = []roster.MobileEntry{{Node: self,
		MobileListener: roster.MobileListener{Socket: socket, URL: entryURL}}}
	client := roster.MobileClient{Name: "phone", Entry: self, Exit: remote, Mesh: true, Secret: [16]byte{1}, Salt: [16]byte{2}}
	guest := roster.MobileClient{Name: "guest", Entry: self, Exit: self, Mesh: false, Secret: [16]byte{3}, Salt: [16]byte{4}}
	f.Source.MobileClients = []roster.MobileClient{guest, client}
	f.Source.DNSAliases = []roster.DNSAlias{{Name: "app.example.test", Node: remote}}

	var revision roster.Revision
	publish := func() []byte {
		t.Helper()
		var parents []roster.Revision
		if revision.Version != 0 {
			parents = []roster.Revision{revision}
		}
		raw, err := f.Publish(revision.Version+1, parents, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		doc, err := roster.ParseDocument(raw, f.Service.NetPublic, roster.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		revision = doc.Revision()
		return raw
	}
	var upstreamMu sync.Mutex
	var upstreamQueries []string
	recordUpstreamQuery := func(name string) {
		upstreamMu.Lock()
		upstreamQueries = append(upstreamQueries, name)
		upstreamMu.Unlock()
	}
	hosts := prepareCLIHosts(t, buildTam(t), f, publish())
	for i, h := range hosts {
		edge, wan := fmt.Sprintf("mwan%d", i), fmt.Sprintf("medge%d", i)
		runIP(t, "link", "add", edge, "type", "veth", "peer", "name", wan)
		runIP(t, "link", "set", wan, "netns", strconv.Itoa(h.command.Process.Pid))
		gateway := fmt.Sprintf("198.51.100.%d", i*4+2)
		source := fmt.Sprintf("198.51.100.%d", i*4+1)
		gateway6 := fmt.Sprintf("2606:4700:10%d::2", i)
		source6 := fmt.Sprintf("2606:4700:10%d::1", i)
		runIP(t, "addr", "add", gateway+"/30", "dev", edge)
		runIP(t, "-6", "addr", "add", gateway6+"/64", "dev", edge, "nodad")
		runIP(t, "link", "set", edge, "up")
		inHost(t, h.testHost, "ip", "addr", "add", source+"/30", "dev", wan)
		inHost(t, h.testHost, "ip", "-6", "addr", "add", source6+"/64", "dev", wan, "nodad")
		inHost(t, h.testHost, "ip", "link", "set", wan, "up")
		inHost(t, h.testHost, "ip", "route", "add", "45.1.2.0/24", "via", gateway)
		inHost(t, h.testHost, "ip", "-6", "route", "add", "2606:4700:200::/64", "via", gateway6)
		upstream := gateway + ":5300"
		startDNSUpstreamObserved(t, upstream, [4]byte{45, 1, 2, byte(19 + i)}, recordUpstreamQuery)
		h.daemonArgs = []string{"--proxy-dns", upstream}
		h.start(t, i+1)
		waitStatus(t, h, func(s *ctl.Status) bool { return s.DataReady })
	}
	entry := hosts[0]
	waitMesh(t, entry)
	waitStatus(t, entry, func(s *ctl.Status) bool {
		return s.DataReady && slices.ContainsFunc(s.Issues, func(i ctl.Issue) bool {
			return i.Code == "mobile_listener" && strings.Contains(i.Message, socket)
		})
	})
	if err := os.Mkdir(socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, entry, func(s *ctl.Status) bool {
		return !slices.ContainsFunc(s.Issues, func(i ctl.Issue) bool { return i.Code == "mobile_listener" })
	})
	dns, _ := f.Service.Address(1, false, false)
	internal, _ := f.Service.Address(2, false, false)
	listen := func(host *cliHost, address netip.Addr, port uint16) {
		t.Helper()
		target := netip.AddrPortFrom(address, port)
		if result := host.request(t, hostCommand{Operation: "listen", Network: "tcp", Address: target.String()}); result.Error != "" {
			t.Fatal(result.Error)
		}
	}
	listen(hosts[1], internal, 8443)
	listen(hosts[1], internal, 8444)
	listen(entry, dns, 8443)
	public := netip.MustParseAddr("45.1.2.20")
	public6 := netip.MustParseAddr("2606:4700:200::20")
	runIP(t, "addr", "add", public.String()+"/32", "dev", "lo")
	runIP(t, "-6", "addr", "add", public6.String()+"/128", "dev", "lo", "nodad")
	serveRemoteAddr := func(network string, addr netip.Addr) {
		t.Helper()
		ext, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, 8443)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ext.Close() })
		go func() {
			for {
				c, err := ext.AcceptTCP()
				if err != nil {
					return
				}
				go func(c *net.TCPConn) {
					_ = c.SetDeadline(time.Now().Add(20 * time.Second))
					_, _ = io.WriteString(c, c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().String())
					_, _ = io.Copy(io.Discard, c)
					_ = c.Close()
				}(c)
			}
		}()
	}
	serveRemoteAddr("tcp4", public)
	serveRemoteAddr("tcp6", public6)

	passwordHash := func(secret [16]byte) []byte {
		digest := sha256.Sum224([]byte(base64.RawURLEncoding.EncodeToString(secret[:])))
		return hex.AppendEncode(nil, digest[:])
	}
	valid := passwordHash(client.Secret)
	guestPass := passwordHash(guest.Secret)
	u, _ := url.Parse(entryURL)
	open := func(cmd, kind byte, addr []byte, port uint16, password []byte) (net.Conn, io.Reader) {
		t.Helper()
		wsURL := *u
		wsURL.Scheme = "ws"
		c, err := net.DialTimeout("unix", socket, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		buffered, _, err := (ws.Dialer{}).Upgrade(c, &wsURL)
		if err != nil {
			t.Fatal(err)
		}
		r := io.Reader(c)
		if buffered != nil {
			r = buffered
		}
		// Fragment the header across messages. The WebSocket stream must
		// leave later bytes in place for DNS or application payload.
		header := append(bytes.Clone(password), '\r', '\n', cmd, kind)
		header = append(append(binary.BigEndian.AppendUint16(append(header, addr...), port), '\r'), '\n')
		if err := wsutil.WriteClientMessage(c, ws.OpBinary, header[:19]); err != nil {
			t.Fatal(err)
		}
		if err := wsutil.WriteClientMessage(c, ws.OpBinary, header[19:]); err != nil {
			t.Fatal(err)
		}
		return c, r
	}
	read := func(r io.Reader) []byte {
		t.Helper()
		data, err := wsutil.ReadServerBinary(rwReader{Reader: r})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	queryMessage := func(password []byte, name string, udp bool) dnsmessage.Message {
		t.Helper()
		command := byte(1)
		if udp {
			command = 3
		}
		c, r := open(command, 1, dns.AsSlice(), 53, password)
		defer c.Close()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 21, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		raw, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		packet := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
		if udp {
			packet = append([]byte{1}, dns.AsSlice()...)
			packet = binary.BigEndian.AppendUint16(packet, 53)
			packet = append(binary.BigEndian.AppendUint16(packet, uint16(len(raw))), '\r', '\n')
		}
		if err := wsutil.WriteClientMessage(c, ws.OpBinary, append(packet, raw...)); err != nil {
			t.Fatal(err)
		}
		got := read(r)
		var answer dnsmessage.Message
		if header := len(packet); len(got) < header || answer.Unpack(got[header:]) != nil {
			t.Fatalf("bad DNS response for %s", name)
		}
		return answer
	}
	queryFor := func(password []byte, name string, udp bool) netip.Addr {
		t.Helper()
		answer := queryMessage(password, name, udp)
		if len(answer.Answers) != 1 {
			t.Fatalf("expected 1 DNS answer for %s, got rcode=%v answers=%d", name, answer.RCode, len(answer.Answers))
		}
		return netip.AddrFrom4(answer.Answers[0].Body.(*dnsmessage.AResource).A)
	}
	query := func(name string, udp bool) netip.Addr {
		t.Helper()
		return queryFor(valid, name, udp)
	}
	for _, udp := range []bool{false, true} {
		if addr := query("app.example.test.", udp); addr != internal {
			t.Fatalf("internal DNS returned %s", addr)
		}
	}
	if addr := query("ordinary.example.", false); addr != public {
		t.Fatalf("external DNS used a different exit: %s", addr)
	}
	// The internet-only guest profile on the same entry uses its own local exit
	// (self, without an ACL self-grant) and must not resolve .tam names or custom
	// mesh aliases to internal addresses.
	if answer := queryMessage(guestPass, "node-2.tam.", false); answer.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("guest resolved .tam name: rcode=%v answers=%d", answer.RCode, len(answer.Answers))
	}
	if addr := queryFor(guestPass, "app.example.test.", false); addr != netip.MustParseAddr("45.1.2.19") {
		t.Fatalf("guest resolved custom mesh alias internally instead of via its exit: %s", addr)
	}
	if addr := queryFor(guestPass, "ordinary.example.", false); addr != netip.MustParseAddr("45.1.2.19") {
		t.Fatalf("guest external DNS did not use local exit: %s", addr)
	}

	checkExitFor := func(password []byte, kind byte, target netip.Addr, want string) (net.Conn, io.Reader) {
		t.Helper()
		c, r := open(1, kind, target.AsSlice(), 8443, password)
		if got := string(read(r)); got != want {
			t.Fatalf("external service received the connection from %s, want %s", got, want)
		}
		return c, r
	}
	checkExit := func(kind byte, target netip.Addr, want string) (net.Conn, io.Reader) {
		t.Helper()
		return checkExitFor(valid, kind, target, want)
	}
	// Two profiles on the same entry concurrently use distinct exits.
	internet, outside := checkExit(1, public, "198.51.100.5")
	internet6, outside6 := checkExit(4, public6, "2606:4700:101::1")
	guestNet, _ := checkExitFor(guestPass, 1, public, "198.51.100.1")
	_ = guestNet.Close()
	guestNet6, _ := checkExitFor(guestPass, 4, public6, "2606:4700:100::1")
	_ = guestNet6.Close()

	expectClosed := func(c net.Conn, r io.Reader) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		_, err := wsutil.ReadServerBinary(rwReader{Reader: r})
		var failure net.Error
		if err == nil || errors.As(err, &failure) && failure.Timeout() {
			t.Fatalf("connection remained open: %v", err)
		}
		_ = c.Close()
	}
	c, r := open(1, 1, internal.AsSlice(), 8443, make([]byte, 56))
	expectClosed(c, r)
	c, r = open(1, 1, internal.AsSlice(), 8444, valid)
	expectClosed(c, r)
	c, r = open(1, 1, dns.AsSlice(), 8443, valid)
	expectClosed(c, r)
	// Guest has Mesh=false and must be denied mesh TCP even on ports granted to the entry node,
	// including mesh .tam and reverse DNS zone targets (even when entry == exit).
	c, r = open(1, 1, internal.AsSlice(), 8443, guestPass)
	expectClosed(c, r)
	domainTarget := append([]byte{byte(len("node-2.tam"))}, "node-2.tam"...)
	c, r = open(1, 3, domainTarget, 8443, guestPass)
	expectClosed(c, r)
	a4 := internal.As4()
	revName := fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", a4[3], a4[2], a4[1], a4[0])
	revTarget := append([]byte{byte(len(revName))}, revName...)
	c, r = open(1, 3, revTarget, 8443, guestPass)
	expectClosed(c, r)
	upstreamMu.Lock()
	leaked := slices.Clone(upstreamQueries)
	upstreamMu.Unlock()
	for _, q := range leaked {
		if q == revName+"." || strings.HasSuffix(q, ".tam.") {
			t.Fatalf("external DNS upstream received internal mesh query %q (all queries: %v)", q, leaked)
		}
	}

	c, r = open(1, 1, internal.AsSlice(), 8443, valid)
	echo := func() {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(4 * time.Second))
		if err := wsutil.WriteClientMessage(c, ws.OpBinary, []byte("hello")); err != nil {
			t.Fatal(err)
		}
		if got := read(r); string(got) != "hello" {
			t.Fatalf("unexpected mesh response: %q", got)
		}
	}
	echo()
	apply := func() {
		t.Helper()
		wantCLI(t, entry, ctl.ExitOK, makeImport(f.Service.NetPublic, publish()), "roster", "import")
		waitStatus(t, entry, func(s *ctl.Status) bool {
			return s.DataReady && s.Accepted.Version == revision.Version && !slices.ContainsFunc(s.Issues, func(i ctl.Issue) bool {
				return i.Component == "mobile" || i.Component == "module"
			})
		})
	}
	// Switching phone's exit closes its active internet streams through the old
	// exit while keeping its authorized mesh stream open.
	f.Source.MobileClients[1].Exit = self
	apply()
	expectClosed(internet, outside)
	expectClosed(internet6, outside6)
	echo()
	if addr := query("ordinary.example.", false); addr != netip.MustParseAddr("45.1.2.19") {
		t.Fatalf("the same password did not use the new exit: %s", addr)
	}
	internet, outside = checkExit(1, public, "198.51.100.1")
	internet6, outside6 = checkExit(4, public6, "2606:4700:100::1")

	// Disabling --mesh on phone closes its active mesh stream while keeping its
	// active internet streams open.
	f.Source.MobileClients[1].Mesh = false
	apply()
	expectClosed(c, r)
	if addr := query("app.example.test.", false); addr != netip.MustParseAddr("45.1.2.19") {
		t.Fatalf("phone without --mesh still resolved mesh alias internally: %s", addr)
	}
	c, r = open(1, 1, internal.AsSlice(), 8443, valid)
	expectClosed(c, r)

	// Disabling exit when Mesh is already false pauses the profile, closing its
	// remaining internet streams and rejecting new connections.
	f.Source.MobileClients[1].Exit = roster.NodeRef{}
	apply()
	expectClosed(internet, outside)
	expectClosed(internet6, outside6)
	c, r = open(1, 1, public.AsSlice(), 8443, valid)
	expectClosed(c, r)

	// Re-enabling --mesh restores mesh-only access with the same secret; revoking
	// the entry's underlying TCP rule closes it immediately.
	f.Source.MobileClients[1].Mesh = true
	apply()
	c, r = open(1, 1, internal.AsSlice(), 8443, valid)
	echo()
	ports := f.Source.Rules[0].Rights.TCP
	f.Source.Rules[0].Rights.TCP = nil
	apply()
	expectClosed(c, r)

	f.Source.Rules[0].Rights.TCP = ports
	apply()
	waitStatus(t, hosts[1], func(s *ctl.Status) bool {
		return s.DataReady && s.Accepted.Version == revision.Version
	})
	c, r = open(1, 1, internal.AsSlice(), 8443, valid)
	echo()
	f.Source.MobileClients = nil
	apply()
	expectClosed(c, r)
}

type rwReader struct{ io.Reader }

func (rwReader) Write(p []byte) (int, error) { return len(p), nil }
