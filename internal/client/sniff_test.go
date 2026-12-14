package client

import (
	"bufio"
	"net"
	"testing"
	"time"

	"github.com/xywf221/ttc/internal/hello"
)

func versionHello(t *testing.T, legacy uint16, supported ...uint16) []byte {
	t.Helper()
	ch := &hello.ClientHello{
		RecordVersion: 0x0301,
		Version:       legacy,
		SessionID:     make([]byte, 32),
		CipherSuites:  []byte{0x13, 0x01},
		Compression:   []byte{0},
	}
	if err := ch.SetSNI("example.com"); err != nil {
		t.Fatal(err)
	}
	if len(supported) > 0 {
		data := []byte{byte(len(supported) * 2)}
		for _, v := range supported {
			data = append(data, byte(v>>8), byte(v))
		}
		ch.Extensions = append(ch.Extensions, hello.Extension{Type: hello.ExtSupportedVersions, Data: data})
	}
	rec, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestSniffTLSVersions(t *testing.T) {
	p := frameProxy(t)
	cases := []struct {
		name      string
		legacy    uint16
		supported []uint16
		accept    bool
		label     string
	}{
		{"1.1", hello.VersionTLS11, nil, true, "TLS 1.1"},
		{"1.2", hello.VersionTLS12, []uint16{hello.VersionTLS12}, true, "TLS 1.2"},
		{"1.3", hello.VersionTLS12, []uint16{hello.VersionTLS13, hello.VersionTLS12}, true, "TLS 1.3"},
		{"1.0", 0x0301, nil, false, "TLS 1.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := versionHello(t, tc.legacy, tc.supported...)
			a, b := net.Pipe()
			defer b.Close()
			go func() {
				_, _ = a.Write(rec)
				_ = a.Close()
			}()

			_ = b.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, ch, _, _ := p.sniff(b, bufio.NewReader(b))
			if !tc.accept {
				if ch != nil {
					t.Fatalf("accepted %s", tc.name)
				}
				return
			}
			if ch == nil {
				t.Fatalf("%s was not detected", tc.name)
			}
			if ch.VersionName() != tc.label {
				t.Fatalf("version = %q, want %q", ch.VersionName(), tc.label)
			}
		})
	}
}

func TestSniffPortPolicy(t *testing.T) {
	all, err := New(Config{Server: "127.0.0.1:443", Password: "secret", SniffPorts: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if !all.shouldSniff(1) || !all.shouldSniff(65535) {
		t.Fatal("all policy did not accept every port")
	}

	common, err := New(Config{Server: "127.0.0.1:443", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if !common.shouldSniff(443) || !common.shouldSniff(8443) {
		t.Fatal("common policy missed a TLS port")
	}
	if common.shouldSniff(22) || common.shouldSniff(3306) {
		t.Fatal("common policy accepted a non-TLS port")
	}

	list, err := New(Config{Server: "127.0.0.1:443", Password: "secret", SniffPorts: "443, 9443,12345"})
	if err != nil {
		t.Fatal(err)
	}
	if !list.shouldSniff(9443) || !list.shouldSniff(12345) {
		t.Fatal("custom policy missed a port")
	}
	if list.shouldSniff(8443) {
		t.Fatal("custom policy accepted an unlisted port")
	}

	if _, err := New(Config{Server: "127.0.0.1:443", Password: "secret", SniffPorts: "443,abc"}); err == nil {
		t.Fatal("bad port list accepted")
	}
	if _, err := New(Config{Server: "127.0.0.1:443", Password: "secret", SniffPorts: "70000"}); err == nil {
		t.Fatal("out-of-range port accepted")
	}
}
