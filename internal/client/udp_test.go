package client

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestParseSOCKSUDPStandardFrames(t *testing.T) {
	var ipv4 = []byte{0, 0, 0, 1, 127, 0, 0, 1, 0x01, 0xbb, 'v', '4'}
	var domain = []byte{0, 0, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0, 53, 'd'}
	ipv6 := []byte{0, 0, 0, 4}
	ipv6 = append(ipv6, net.ParseIP("2001:db8::1").To16()...)
	ipv6 = append(ipv6, 0x01, 0xbb, 'v', '6')

	cases := []struct {
		name string
		pkt  []byte
		host string
		port int
		data string
	}{
		{"ipv4", ipv4, "127.0.0.1", 443, "v4"},
		{"domain", domain, "example.com", 53, "d"},
		{"ipv6", ipv6, "2001:db8::1", 443, "v6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port, payload, err := parseSOCKSUDP(tc.pkt)
			if err != nil {
				t.Fatal(err)
			}
			if host != tc.host || port != tc.port || string(payload) != tc.data {
				t.Fatalf("parsed (%q, %d, %q), want (%q, %d, %q)", host, port, payload, tc.host, tc.port, tc.data)
			}
		})
	}
}

func TestParseSOCKSUDPRejectsInvalidHeaders(t *testing.T) {
	valid := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 'x'}
	cases := map[string][]byte{
		"short":         {0, 0, 0},
		"reserved":      {1, 0, 0, 1, 127, 0, 0, 1, 0, 53},
		"fragment":      {0, 0, 1, 1, 127, 0, 0, 1, 0, 53},
		"zero-port":     {0, 0, 0, 1, 127, 0, 0, 1, 0, 0},
		"short-ipv4":    {0, 0, 0, 1, 127, 0, 0, 1, 0},
		"bad-atyp":      {0, 0, 0, 5},
		"valid-control": valid[:3],
	}
	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := parseSOCKSUDP(pkt); err == nil {
				t.Fatal("invalid packet accepted")
			}
		})
	}
}

func TestSOCKSUDPHeaderIncludesReservedAndFragmentFields(t *testing.T) {
	h := socksUDPHeader("127.0.0.1", 53)
	want := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53}
	if !bytes.Equal(h, want) {
		t.Fatalf("UDP response header %v, want %v", h, want)
	}
}

func TestSOCKSUDPAssociateReplyUsesBoundAddress(t *testing.T) {
	reply := socksUDPAssociateReply(&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1234})
	want := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0x04, 0xd2}
	if !bytes.Equal(reply, want) {
		t.Fatalf("associate reply %v, want %v", reply, want)
	}
	if got := binary.BigEndian.Uint16(reply[8:10]); got != 1234 {
		t.Fatalf("reply port %d, want 1234", got)
	}
}
