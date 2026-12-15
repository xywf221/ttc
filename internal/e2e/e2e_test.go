package e2e

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xywf221/ttc/internal/client"
	"github.com/xywf221/ttc/internal/server"
)

func startServer(t *testing.T) string {
	t.Helper()
	return startServerWith(t, server.Config{Password: "secret"})
}

func startServerWith(t *testing.T, cfg server.Config) string {
	t.Helper()
	if cfg.ServerName == "" {
		cfg.ServerName = "www.mask.test"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(cfg)
	if err != nil {
		_ = l.Close()
		t.Fatal(err)
	}
	go func() { _ = s.Serve(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

func startClient(t *testing.T, srv, mode, tlsMode string) string {
	t.Helper()
	return startClientWith(t, client.Config{
		Server:       srv,
		Password:     "secret",
		Mode:         mode,
		TLSMode:      tlsMode,
		ServerName:   "www.mask.test",
		Insecure:     true,
		Timeout:      5 * time.Second,
		SniffPorts:   "all",
		SniffTimeout: 2 * time.Second,
	})
}

func startClientWith(t *testing.T, cfg client.Config) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p, err := client.New(cfg)
	if err != nil {
		_ = l.Close()
		t.Fatal(err)
	}
	go func() { _ = p.Serve(l) }()
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

func dialSOCKS(t *testing.T, proxy, target string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 2)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[0] != 5 || rep[1] != 0 {
		t.Fatalf("socks method reply %v", rep)
	}

	host, ps, err := net.SplitHostPort(target)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		t.Fatal(err)
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 1)
			req = append(req, v4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if resp[1] != 0 {
		t.Fatalf("socks connect reply %d", resp[1])
	}
	return c
}

func handshakeTLS(t *testing.T, raw net.Conn, name string, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	tc := tls.Client(raw, &tls.Config{
		ServerName: name,
		RootCAs:    roots,
		NextProtos: []string{"http/1.1"},
	})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	_ = tc.SetDeadline(time.Time{})
	return tc
}

func getOK(t *testing.T, conn net.Conn, host string) {
	t.Helper()
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
}

func TestTLSStreams(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	cases := []struct{ name, mode, tlsMode string }{
		{"sni", "sni", "sni"},
		{"obfs", "obfs", "obfs"},
		{"full", "full", "sni"},
		{"auto-sni", "auto", "sni"},
		{"auto-obfs", "auto", "obfs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := startClient(t, srv, tc.mode, tc.tlsMode)
			raw := dialSOCKS(t, addr, origin.Listener.Addr().String())
			defer raw.Close()
			conn := handshakeTLS(t, raw, "example.com", roots)
			defer conn.Close()
			getOK(t, conn, "example.com")
		})
	}
}

func TestSOCKSUDP(t *testing.T) {
	srv := startServer(t)
	addr := startClient(t, srv, "auto", "sni")

	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 1024)
		for {
			n, remote, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], remote)
		}
	}()

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(c, greeting[:]); err != nil {
		t.Fatal(err)
	}
	// UDP ASSOCIATE, hint 0.0.0.0:0
	req := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("udp associate reply %v", reply)
	}
	bndPort := int(binary.BigEndian.Uint16(reply[8:10]))

	u, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: bndPort})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	pkt := []byte{0, 0, 0, 1, 127, 0, 0, 1}
	pkt = binary.BigEndian.AppendUint16(pkt, uint16(echoPort))
	pkt = append(pkt, []byte("ping")...)
	if _, err := u.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	// Response carries the same SOCKS UDP header.
	if n < 10+4 {
		t.Fatalf("short udp response: %d", n)
	}
	wantHeader := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
	if !bytes.Equal(buf[:10], wantHeader) {
		t.Fatalf("udp response header %v, want %v", buf[:10], wantHeader)
	}
	if string(buf[n-4:n]) != "ping" {
		t.Fatalf("udp echo = %q", buf[n-4:n])
	}
}

func TestUnauthenticatedFullHTTPProbe(t *testing.T) {
	srv := startServer(t)
	raw, err := net.Dial("tcp", srv)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tc := tls.Client(raw, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "www.mask.test",
		NextProtos:         []string{"http/1.1"},
	})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	for _, path := range []string{"/", "/favicon.ico"} {
		if _, err := fmt.Fprintf(tc, "GET %s HTTP/1.1\r\nHost: www.mask.test\r\nConnection: keep-alive\r\n\r\n", path); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "nginx") {
			t.Fatalf("probe response status=%d body=%q", resp.StatusCode, body)
		}
	}
}

func TestTLSVersions(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	addr := startClient(t, srv, "sni", "sni")
	for _, tc := range []struct {
		name string
		min  uint16
		max  uint16
	}{
		{"tls1.2", tls.VersionTLS12, tls.VersionTLS12},
		{"tls1.3", tls.VersionTLS13, tls.VersionTLS13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := dialSOCKS(t, addr, origin.Listener.Addr().String())
			defer raw.Close()
			conn := tls.Client(raw, &tls.Config{
				ServerName: "example.com",
				RootCAs:    roots,
				MinVersion: tc.min,
				MaxVersion: tc.max,
				NextProtos: []string{"http/1.1"},
			})
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Time{})
			defer conn.Close()
			getOK(t, conn, "example.com")
		})
	}
}

func TestNonTLSThroughFullTunnel(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	addr := startClient(t, srv, "auto", "sni")

	t.Run("socks", func(t *testing.T) {
		c := dialSOCKS(t, addr, origin.Listener.Addr().String())
		defer c.Close()
		getOK(t, c, origin.Listener.Addr().String())
	})

	t.Run("http-absolute", func(t *testing.T) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := fmt.Fprintf(c, "GET %s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", origin.URL, origin.Listener.Addr().String()); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || string(body) != "ok" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
	})
}

func TestHTTPConnectTLS(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	var logs lockedBuffer
	addr := startClientWith(t, client.Config{
		Server:       srv,
		Password:     "secret",
		Mode:         "auto",
		TLSMode:      "sni",
		ServerName:   "www.mask.test",
		Insecure:     true,
		Timeout:      5 * time.Second,
		SniffPorts:   "443", // the origin uses an ephemeral port
		SniffTimeout: 2 * time.Second,
		Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	target := origin.Listener.Addr().String()
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, "200") {
		t.Fatalf("connect reply %q", line)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}

	conn := handshakeTLS(t, &readerConn{Conn: c, r: br}, "example.com", roots)
	defer conn.Close()
	getOK(t, conn, "example.com")

	// CONNECT is a tunnel hint, so the client sniffed and used sni even
	// though the destination port is not in the whitelist.
	if !strings.Contains(logs.String(), "transport=sni") {
		t.Fatalf("expected sni, logs:\n%s", logs.String())
	}
}

func connectViaHTTP(t *testing.T, proxyAddr, target string, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	if !strings.Contains(line, "200") {
		_ = c.Close()
		t.Fatalf("connect reply %q", line)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	return handshakeTLS(t, &readerConn{Conn: c, r: br}, "example.com", roots)
}

func TestSniffCacheBypassesPortWhitelist(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	var logs lockedBuffer
	addr := startClientWith(t, client.Config{
		Server:         srv,
		Password:       "secret",
		Mode:           "auto",
		TLSMode:        "sni",
		ServerName:     "www.mask.test",
		Insecure:       true,
		Timeout:        5 * time.Second,
		SniffPorts:     "443", // the origin is on an ephemeral port
		SniffTimeout:   200 * time.Millisecond,
		SniffCacheSize: 16,
		SniffCacheTTL:  time.Minute,
		Logger:         slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	target := origin.Listener.Addr().String()

	// CONNECT carries the tunnel hint, so the first connection is sniffed
	// and remembered as TLS.
	c1 := connectViaHTTP(t, addr, target, roots)
	getOK(t, c1, "example.com")
	_ = c1.Close()

	// SOCKS has no hint and the port is not whitelisted. Without the cache
	// this would go through the full tunnel; the cache makes it use sni.
	raw := dialSOCKS(t, addr, target)
	defer raw.Close()
	c2 := handshakeTLS(t, raw, "example.com", roots)
	defer c2.Close()
	getOK(t, c2, "example.com")

	if strings.Contains(logs.String(), "transport=full") {
		t.Fatalf("expected no full tunnel, logs:\n%s", logs.String())
	}
	if strings.Count(logs.String(), "transport=sni") < 2 {
		t.Fatalf("expected two sni tunnels, logs:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "sniff cache hit") {
		t.Fatalf("expected a cache hit, logs:\n%s", logs.String())
	}
}

func TestSOCKSUsesPortWhitelist(t *testing.T) {
	srv := startServer(t)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	var logs lockedBuffer
	addr := startClientWith(t, client.Config{
		Server:       srv,
		Password:     "secret",
		Mode:         "auto",
		TLSMode:      "sni",
		ServerName:   "www.mask.test",
		Insecure:     true,
		Timeout:      5 * time.Second,
		SniffPorts:   "443", // the origin uses an ephemeral port
		SniffTimeout: 2 * time.Second,
		Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	raw := dialSOCKS(t, addr, origin.Listener.Addr().String())
	defer raw.Close()
	conn := handshakeTLS(t, raw, "example.com", roots)
	defer conn.Close()
	getOK(t, conn, "example.com")

	// SOCKS has no protocol hint, so the whitelist applies and the stream
	// goes through the full tunnel.
	if !strings.Contains(logs.String(), "transport=full") {
		t.Fatalf("expected full, logs:\n%s", logs.String())
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func TestSniffTimeoutDoesNotPoisonTunnel(t *testing.T) {
	srv := startServer(t)

	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "echo:"+line)
	}()

	_, port, _ := net.SplitHostPort(target.Addr().String())
	addr := startClientWith(t, client.Config{
		Server:       srv,
		Password:     "secret",
		Mode:         "auto",
		TLSMode:      "sni",
		ServerName:   "www.mask.test",
		Insecure:     true,
		Timeout:      5 * time.Second,
		SniffPorts:   port, // sniff this destination, but it speaks second
		SniffTimeout: 100 * time.Millisecond,
	})

	c := dialSOCKS(t, addr, target.Addr().String())
	defer c.Close()
	// Do not send anything yet: let the proxy hit its sniff timeout.
	time.Sleep(300 * time.Millisecond)
	if _, err := io.WriteString(c, "hello\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if line != "echo:hello\n" {
		t.Fatalf("got %q", line)
	}
	<-done
}

func TestPasswordList(t *testing.T) {
	srv := startServerWith(t, server.Config{Passwords: []string{"wrong", "secret"}})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	addr := startClient(t, srv, "sni", "sni")
	raw := dialSOCKS(t, addr, origin.Listener.Addr().String())
	defer raw.Close()
	conn := handshakeTLS(t, raw, "example.com", roots)
	defer conn.Close()
	getOK(t, conn, "example.com")
}

func TestMasks(t *testing.T) {
	srv := startServerWith(t, server.Config{
		Password:   "secret",
		ServerName: "www.mask.test",
		Masks:      []string{"alt.mask.test"},
	})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	addr := startClientWith(t, client.Config{
		Server:       srv,
		Password:     "secret",
		Mode:         "sni",
		TLSMode:      "sni",
		ServerName:   "www.mask.test",
		SNIMask:      "alt.mask.test",
		Insecure:     true,
		Timeout:      5 * time.Second,
		SniffPorts:   "all",
		SniffTimeout: 2 * time.Second,
	})
	raw := dialSOCKS(t, addr, origin.Listener.Addr().String())
	defer raw.Close()
	conn := handshakeTLS(t, raw, "example.com", roots)
	defer conn.Close()
	getOK(t, conn, "example.com")
}

func TestAlternateMaskFull(t *testing.T) {
	srv := startServerWith(t, server.Config{
		Password:   "secret",
		ServerName: "www.mask.test",
		Masks:      []string{"alt.mask.test"},
	})
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())

	addr := startClientWith(t, client.Config{
		Server:       srv,
		Password:     "secret",
		Mode:         "full",
		ServerName:   "www.mask.test",
		SNIMask:      "alt.mask.test",
		Insecure:     true,
		Timeout:      5 * time.Second,
		SniffPorts:   "all",
		SniffTimeout: 2 * time.Second,
	})
	raw := dialSOCKS(t, addr, origin.Listener.Addr().String())
	defer raw.Close()
	conn := handshakeTLS(t, raw, "example.com", roots)
	defer conn.Close()
	getOK(t, conn, "example.com")
}

type readerConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }
