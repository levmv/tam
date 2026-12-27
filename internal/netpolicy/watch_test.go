package netpolicy

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"tam/internal/roster"
)

func TestRouteNoticesSeparateMeshAndTransport(t *testing.T) {
	mesh := netip.MustParsePrefix("100.64.1.0/24")
	outer := netip.MustParsePrefix("192.0.2.0/24")
	w := Watcher{linkIndex: 2}
	w.SetNetwork(Config{Service: roster.Service{IPv4: mesh}})
	for _, tc := range []struct {
		name   string
		prefix netip.Prefix
		index  uint32
		want   Notice
	}{
		{"mesh route", mesh, 2, MeshChanged},
		{"foreign mesh route", mesh, 3, MeshChanged | TransportChanged},
		{"outer route", outer, 3, TransportChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := make([]byte, unix.SizeofRtMsg)
			msg[0], msg[1], msg[4] = unix.AF_INET, byte(tc.prefix.Bits()), unix.RT_TABLE_MAIN
			msg = appendAttribute(msg, unix.RTA_DST, tc.prefix.Addr().AsSlice())
			msg = appendAttribute(msg, unix.RTA_OIF, binary.NativeEndian.AppendUint32(nil, tc.index))
			if got, err := w.routeNotice(unix.RTM_NEWROUTE, msg); err != nil || got != tc.want {
				t.Fatalf("route notice = %b, %v; want %b", got, err, tc.want)
			}
		})
	}
}

func TestLinkNoticesDistinguishDownTransition(t *testing.T) {
	w := Watcher{linkIndex: 2}
	for _, tc := range []struct {
		name        string
		typ         uint16
		index       int32
		flags, mask uint32
		want        Notice
	}{
		{"already down", unix.RTM_NEWLINK, 3, 0, 0, InactiveLinkChanged},
		{"just went down", unix.RTM_NEWLINK, 3, 0, unix.IFF_UP, TransportChanged},
		{"up without carrier", unix.RTM_NEWLINK, 3, unix.IFF_UP, 0, TransportChanged},
		{"deleted", unix.RTM_DELLINK, 3, 0, 0, TransportChanged},
		{"mesh", unix.RTM_NEWLINK, 2, 0, 0, MeshChanged},
	} {
		msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
		msg.Index, msg.Flags, msg.Change = tc.index, tc.flags, tc.mask
		if got, err := w.routeNotice(tc.typ, msg.Serialize()); err != nil || got != tc.want {
			t.Errorf("%s: link notice = %b, %v; want %b", tc.name, got, err, tc.want)
		}
	}
}
