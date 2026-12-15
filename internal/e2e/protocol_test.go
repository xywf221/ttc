package e2e

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xywf221/ttc/internal/client"
)

func TestFullCONNECTRejectsSetupFailures(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	unavailable, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unavailableAddr := unavailable.Addr().String()
	_ = unavailable.Close()

	for _, tc := range []struct {
		name     string
		password string
		target   string
	}{
		{"wrong-psk", "wrong", origin.Listener.Addr().String()},
		{"unreachable-target", "secret", unavailableAddr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startClientWith(t, client.Config{
				Server: srv, Password: tc.password, Mode: "full",
				ServerName: "www.mask.test", Insecure: true,
				Timeout: 2 * time.Second,
			})
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tc.target, tc.target); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("CONNECT status = %d, want 502", resp.StatusCode)
			}
		})
	}
}

func TestFullPreservesServerFirstPayload(t *testing.T) {
	srv := startServer(t)
	origin, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	const banner = "220 ready\r\n"
	go func() {
		c, err := origin.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, banner)
	}()
	addr := startClient(t, srv, "full", "sni")
	c := dialSOCKS(t, addr, origin.Addr().String())
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != banner {
		t.Fatalf("first payload = %q, want %q", got, banner)
	}
}

func TestCamouflageRejectsWrongPSK(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	for _, mode := range []string{"sni", "obfs"} {
		t.Run(mode, func(t *testing.T) {
			addr := startClientWith(t, client.Config{
				Server: srv, Password: "wrong", Mode: mode, TLSMode: mode,
				ServerName: "www.mask.test", Insecure: true,
				Timeout: 2 * time.Second,
			})
			c := dialSOCKS(t, addr, origin.Listener.Addr().String())
			defer c.Close()
			tc := tls.Client(c, &tls.Config{ServerName: "example.com", InsecureSkipVerify: true})
			defer tc.Close()
			_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
			if err := tc.Handshake(); err == nil {
				t.Fatal("origin handshake succeeded with wrong PSK")
			}
		})
	}
}
