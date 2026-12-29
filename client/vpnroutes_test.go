package main

import (
	"bytes"
	"net"
	"testing"

	"golang.org/x/net/icmp"
)

func TestParseDefaultRoute(t *testing.T) {
	// A multi-homed Mac with Full VPN routes from an earlier run still present.
	out := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
0/1                utun0              USc                 utun0
default            192.168.20.1       UGScg                 en9
default            192.168.30.1       UGScIg                en0
default            link#22            UCSIg               utun0
192.168.20         link#9             UCS                   en9      !
128.0/1            utun0              USc                 utun0
`
	if gw, nif := parseDefaultRoute(out); gw != "192.168.20.1" || nif != "en9" {
		t.Fatalf("got %s %s", gw, nif)
	}
	// Only a scoped default (primary interface on a tunnel): use it.
	out = `default            link#22            UCSg                utun3
default            192.168.1.1        UGScIg                en0
`
	if gw, nif := parseDefaultRoute(out); gw != "192.168.1.1" || nif != "en0" {
		t.Fatalf("got %s %s", gw, nif)
	}
	// IPv6 with a zoned link-local gateway.
	out = `default                                 fe80::1%en9                     UGcg                en9
default                                 fe80::%utun0                    UGcIg             utun0
`
	if gw, nif := parseDefaultRoute(out); gw != "fe80::1%en9" || nif != "en9" {
		t.Fatalf("got %s %s", gw, nif)
	}
	if gw, _ := parseDefaultRoute("Internet:\n"); gw != "" {
		t.Fatal("no default route should give nothing")
	}
}

func TestRejectIPv6(t *testing.T) {
	src, dst := net.ParseIP("2001:db8::20"), net.ParseIP("2001:db8:1::9")
	packet := func(proto byte, from, to net.IP, body ...byte) []byte {
		p := make([]byte, 40, 40+len(body))
		p[0], p[5], p[6], p[7] = 0x60, byte(len(body)), proto, 64
		copy(p[8:], from)
		copy(p[24:], to)
		return append(p, body...)
	}
	for _, size := range []int{20, 21, 1200, 3000} { // odd lengths, and too long to quote whole
		pkt := packet(6, src, dst, make([]byte, size)...)
		no := rejectIPv6(pkt)
		if len(no) < 48 || len(no) > 1280 || no[40] != 1 || no[41] != 0 {
			t.Fatalf("%d bytes: answer %x", size, no)
		}
		if !net.IP(no[8:24]).Equal(dst) || !net.IP(no[24:40]).Equal(src) || !bytes.HasPrefix(pkt, no[48:]) {
			t.Fatalf("%d bytes: wrong addresses or quote", size)
		}
		m, err := icmp.ParseMessage(58, no[40:])
		if err != nil {
			t.Fatal(err)
		}
		want, err := m.Marshal(icmp.IPv6PseudoHeader(dst, src))
		if err != nil || !bytes.Equal(want[2:4], no[42:44]) {
			t.Fatalf("%d bytes: checksum %x, want %x (%v)", size, no[42:44], want[2:4], err)
		}
	}
	for name, pkt := range map[string][]byte{
		"an ICMPv6 error": packet(58, src, dst, 1, 0, 0, 0),
		"multicast":       packet(17, src, net.ParseIP("ff02::1"), 0, 0, 0, 0),
		"no source":       packet(17, net.IPv6unspecified, dst, 0, 0, 0, 0),
		"IPv4":            make([]byte, 60),
		"a fragment":      {0x60},
	} {
		if no := rejectIPv6(pkt); no != nil {
			t.Errorf("%s was answered: %x", name, no)
		}
	}
	if rejectIPv6(packet(58, src, dst, 128, 0, 0, 0)) == nil {
		t.Error("a ping was not answered")
	}
}
