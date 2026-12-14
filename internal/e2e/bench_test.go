package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/xywf221/ttc/internal/client"
	"github.com/xywf221/ttc/internal/server"
)

const benchPayloadSize = 1 << 20

func benchServer(b *testing.B) string {
	b.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	s, err := server.New(server.Config{
		Password:   "secret",
		ServerName: "localhost",
		MaskDomain: "www.mask.test",
		Timeout:    10 * time.Second,
	})
	if err != nil {
		_ = l.Close()
		b.Fatal(err)
	}
	go func() { _ = s.Serve(l) }()
	b.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

func benchClient(b *testing.B, cfg client.Config) string {
	b.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	p, err := client.New(cfg)
	if err != nil {
		_ = l.Close()
		b.Fatal(err)
	}
	go func() { _ = p.Serve(l) }()
	b.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

func benchOrigin(b *testing.B, payload []byte) (*httptest.Server, *x509.CertPool) {
	b.Helper()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	}))
	b.Cleanup(ts.Close)
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	return ts, roots
}

func directDialer(target string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	}
}

func socksDialer(proxyAddr, target string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, err
		}
		deadline := time.Now().Add(5 * time.Second)
		if dl, ok := ctx.Deadline(); ok {
			deadline = dl
		}
		_ = c.SetDeadline(deadline)
		fail := func(err error) (net.Conn, error) {
			_ = c.Close()
			return nil, err
		}

		if _, err := c.Write([]byte{5, 1, 0}); err != nil {
			return fail(err)
		}
		var rep [2]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			return fail(err)
		}
		if rep[0] != 5 || rep[1] != 0 {
			return fail(fmt.Errorf("socks method reply %v", rep))
		}

		host, ps, err := net.SplitHostPort(target)
		if err != nil {
			return fail(err)
		}
		port, err := strconv.Atoi(ps)
		if err != nil {
			return fail(err)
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
		req = binary.BigEndian.AppendUint16(req, uint16(port))
		if _, err := c.Write(req); err != nil {
			return fail(err)
		}
		var resp [10]byte
		if _, err := io.ReadFull(c, resp[:]); err != nil {
			return fail(err)
		}
		if resp[1] != 0 {
			return fail(fmt.Errorf("socks connect reply %d", resp[1]))
		}
		_ = c.SetDeadline(time.Time{})
		return c, nil
	}
}

func benchHTTPClient(dial func(context.Context, string, string) (net.Conn, error), roots *x509.CertPool, keepAlive bool) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		DialContext:         dial,
		TLSClientConfig:     &tls.Config{ServerName: "example.com", RootCAs: roots, NextProtos: []string{"http/1.1"}},
		MaxConnsPerHost:     1,
		MaxIdleConns:        1,
		MaxIdleConnsPerHost: 1,
		DisableKeepAlives:   !keepAlive,
	}
	return &http.Client{Transport: tr}, tr
}

func benchGet(hc *http.Client, url string) error {
	resp, err := hc.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

func benchThroughput(b *testing.B, mode string) {
	b.Helper()
	payload := bytes.Repeat([]byte{0x5a}, benchPayloadSize)
	var srv string
	if mode != "direct" {
		srv = benchServer(b)
	}
	origin, roots := benchOrigin(b, payload)
	target := origin.Listener.Addr().String()

	var dial func(context.Context, string, string) (net.Conn, error)
	if mode == "direct" {
		dial = directDialer(target)
	} else {
		addr := benchClient(b, client.Config{
			Server:         srv,
			Password:       "secret",
			Mode:           mode,
			TLSMode:        "sni",
			MaskDomain:     "www.mask.test",
			ServerName:     "localhost",
			Insecure:       true,
			Timeout:        10 * time.Second,
			SniffCacheSize: 1024,
			SniffCacheTTL:  10 * time.Minute,
		})
		dial = socksDialer(addr, target)
	}

	hc, tr := benchHTTPClient(dial, roots, true)
	defer tr.CloseIdleConnections()
	url := "https://example.com/payload"

	// Warm up the keep-alive connection so the timed loop measures payload.
	if err := benchGet(hc, url); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(benchPayloadSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := benchGet(hc, url); err != nil {
			b.Fatal(err)
		}
	}
}

func benchHandshake(b *testing.B, mode string) {
	b.Helper()
	payload := bytes.Repeat([]byte{0x5a}, 1024)
	var srv string
	if mode != "direct" {
		srv = benchServer(b)
	}
	origin, roots := benchOrigin(b, payload)
	target := origin.Listener.Addr().String()

	var dial func(context.Context, string, string) (net.Conn, error)
	if mode == "direct" {
		dial = directDialer(target)
	} else {
		addr := benchClient(b, client.Config{
			Server:         srv,
			Password:       "secret",
			Mode:           mode,
			TLSMode:        "sni",
			MaskDomain:     "www.mask.test",
			ServerName:     "localhost",
			Insecure:       true,
			Timeout:        10 * time.Second,
			SniffCacheSize: 1024,
			SniffCacheTTL:  10 * time.Minute,
		})
		dial = socksDialer(addr, target)
	}

	hc, tr := benchHTTPClient(dial, roots, false)
	defer tr.CloseIdleConnections()
	url := "https://example.com/payload"

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := benchGet(hc, url); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkAutoThroughput(b *testing.B, useCache bool) {
	b.Helper()
	payload := bytes.Repeat([]byte{0x5a}, benchPayloadSize)
	srv := benchServer(b)
	origin, roots := benchOrigin(b, payload)
	target := origin.Listener.Addr().String()

	cfg := client.Config{
		Server:         srv,
		Password:       "secret",
		Mode:           "auto",
		TLSMode:        "sni",
		MaskDomain:     "www.mask.test",
		ServerName:     "localhost",
		Insecure:       true,
		Timeout:        10 * time.Second,
		SniffPorts:     "443", // the origin is on an ephemeral port
		SniffTimeout:   200 * time.Millisecond,
		SniffCacheSize: 0,
		SniffCacheTTL:  time.Minute,
	}
	if useCache {
		cfg.SniffCacheSize = 1024
	}
	proxyAddr := benchClient(b, cfg)

	if useCache {
		// Warm the cache through the HTTP proxy: CONNECT carries the
		// tunnel hint, so this destination is classified as TLS and
		// remembered for the SOCKS connections below.
		u, err := url.Parse("http://" + proxyAddr)
		if err != nil {
			b.Fatal(err)
		}
		tr := &http.Transport{
			Proxy:               http.ProxyURL(u),
			TLSClientConfig:     &tls.Config{ServerName: "example.com", RootCAs: roots, NextProtos: []string{"http/1.1"}},
			MaxConnsPerHost:     1,
			MaxIdleConns:        1,
			MaxIdleConnsPerHost: 1,
		}
		hc := &http.Client{Transport: tr}
		if err := benchGet(hc, "https://"+target+"/warm"); err != nil {
			b.Fatal(err)
		}
		tr.CloseIdleConnections()
	}

	hc, tr := benchHTTPClient(socksDialer(proxyAddr, target), roots, true)
	defer tr.CloseIdleConnections()
	if err := benchGet(hc, "https://example.com/payload"); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(benchPayloadSize)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := benchGet(hc, "https://example.com/payload"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTLSDirect(b *testing.B)      { benchThroughput(b, "direct") }
func BenchmarkTLSThroughSNI(b *testing.B)  { benchThroughput(b, "sni") }
func BenchmarkTLSThroughFull(b *testing.B) { benchThroughput(b, "full") }

func BenchmarkAutoNoCache(b *testing.B) { benchmarkAutoThroughput(b, false) }
func BenchmarkAutoCache(b *testing.B)   { benchmarkAutoThroughput(b, true) }

func BenchmarkHandshakeDirect(b *testing.B) { benchHandshake(b, "direct") }
func BenchmarkHandshakeSNI(b *testing.B)    { benchHandshake(b, "sni") }
func BenchmarkHandshakeFull(b *testing.B)   { benchHandshake(b, "full") }
