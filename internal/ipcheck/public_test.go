package ipcheck_test

import (
	"net/netip"
	"testing"

	"tam/internal/ipcheck"
)

func TestPublicIPv4(t *testing.T) {
	mesh := netip.MustParsePrefix("45.1.2.0/24")
	for _, addr := range []string{
		"0.1.2.3", "10.0.0.1", "100.127.255.255", "127.0.0.1", "169.254.0.1",
		"172.31.255.255", "192.0.0.9", "192.0.2.1", "192.88.99.1", "192.168.1.1",
		"198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1",
		"255.255.255.255", "45.1.2.255", "::ffff:10.0.0.1", "2001:4860::1",
	} {
		if ipcheck.PublicIPv4(netip.MustParseAddr(addr), mesh) {
			t.Errorf("accepted excluded address %s", addr)
		}
	}
	for _, addr := range []string{"8.8.8.8", "45.1.3.0", "100.128.0.0", "172.32.0.0", "::ffff:8.8.8.8"} {
		if !ipcheck.PublicIPv4(netip.MustParseAddr(addr), mesh) {
			t.Errorf("rejected public address %s", addr)
		}
	}
}

func TestPublicIPv6(t *testing.T) {
	mesh := netip.MustParsePrefix("2001:4860:4860::/48")
	for _, addr := range []string{
		"::", "::1", "::ffff:8.8.8.8", "64:ff9b::8.8.8.8", "64:ff9b:1::1", "100::1",
		"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001::1", "2001:2::1", "2001:10::1", "2001:20::1", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		"2002:0808:0808::1", "2002:ffff::1",
		"3fff::1", "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
		"4000::1", "5f00::1", "fc00::1", "fd42:77::1", "fe80::1", "fe80::1%eth0", "ff02::1",
		"2001:4860:4860::8888", "2606:4700:4700::1111%eth0", "8.8.8.8",
	} {
		if ipcheck.PublicIPv6(netip.MustParseAddr(addr), mesh) {
			t.Errorf("accepted excluded address %s", addr)
		}
	}
	if ipcheck.PublicIPv6(netip.Addr{}, mesh) {
		t.Error("accepted invalid address")
	}
	for _, addr := range []string{
		"2000::", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:200::", "2001:67c:4e8::1", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db9::", "2001:4860:4861::8888",
		"2003::1", "2606:4700:4700::1111", "2a03:6f01:1:2::1:17c7", "2a11:6c7:1202:7007::2",
		"3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		if !ipcheck.PublicIPv6(netip.MustParseAddr(addr), mesh) {
			t.Errorf("rejected public address %s", addr)
		}
	}
}

func TestLANAddress(t *testing.T) {
	mesh4 := netip.MustParsePrefix("10.77.0.0/24")
	mesh6 := netip.MustParsePrefix("fd42:77::/48")
	for _, text := range []string{"10.76.255.255", "100.127.255.255", "172.31.255.255", "192.168.1.1", "fc00::1", "::ffff:192.168.1.1"} {
		if !ipcheck.LANAddress(netip.MustParseAddr(text), mesh4, mesh6) {
			t.Errorf("rejected private address %s", text)
		}
	}
	for _, text := range []string{"8.8.8.8", "100.128.0.0", "172.32.0.0", "10.77.0.255", "::ffff:10.77.0.2", "fd42:77:0:2::2",
		"fe80::1", "::1", "64:ff9b::c0a8:101"} {
		if ipcheck.LANAddress(netip.MustParseAddr(text), mesh4, mesh6) {
			t.Errorf("accepted excluded address %s", text)
		}
	}
}
