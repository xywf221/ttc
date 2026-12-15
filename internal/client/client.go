// Package client implements the local side of TTC: one listener that
// accepts both SOCKS5 and HTTP proxy connections, classifies the client
// stream and picks a transport.
package client

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/xywf221/ttc/internal/cover"
	"github.com/xywf221/ttc/internal/hello"
	"github.com/xywf221/ttc/internal/psk"
	"github.com/xywf221/ttc/internal/relay"
	"github.com/xywf221/ttc/internal/wire"
)

// Config controls a client Proxy.
type Config struct {
	Server   string // remote TTC server, host:port
	Password string

	// Mode is auto, full, sni or obfs. auto sends TLS streams through the
	// camouflage transport and everything else through the full TLS tunnel.
	Mode string
	// TLSMode chooses the camouflage used for TLS streams: sni or obfs.
	TLSMode string
	// ServerName is the TTC server's outer TLS SNI and certificate name for
	// the full tunnel. It should match the server's certificate.
	ServerName string
	// SNIMask is the suffix used by the sni camouflage transport. When empty,
	// ServerName is used. It must match one of the server's configured masks.
	SNIMask   string
	PinSHA256 string // optional certificate pin (hex SHA-256)
	Insecure  bool   // skip certificate verification for the full tunnel

	Timeout time.Duration
	// SniffPorts decides which destination ports are inspected for TLS.
	// "all" sniffs every port, "common" uses a built-in HTTPS/TLS port set,
	// and any comma-separated list is used verbatim.
	SniffPorts   string
	SniffTimeout time.Duration
	// SniffCacheSize is the maximum number of remembered destinations.
	// 0 disables the cache.
	SniffCacheSize int
	SniffCacheTTL  time.Duration
	Logger         *slog.Logger
}

// Proxy is a running TTC client.
type Proxy struct {
	cfg      Config
	keySNI   *psk.Key
	keyObfs  *psk.Key
	keyFull  *psk.Key
	tls      *tls.Config
	sniffAll bool
	sniffSet map[int]struct{}
	cache    *sniffCache
	log      *slog.Logger
}

// New validates cfg and builds a client.
func New(cfg Config) (*Proxy, error) {
	if cfg.Server == "" {
		return nil, errors.New("ttc-client: server is required")
	}
	if cfg.Password == "" {
		return nil, errors.New("ttc-client: password is required")
	}
	if cfg.Mode == "" {
		cfg.Mode = "auto"
	}
	switch cfg.Mode {
	case "auto", "full", "sni", "obfs":
	default:
		return nil, fmt.Errorf("ttc-client: unknown mode %q", cfg.Mode)
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = "sni"
	}
	if cfg.TLSMode != "sni" && cfg.TLSMode != "obfs" {
		return nil, fmt.Errorf("ttc-client: unknown tls mode %q", cfg.TLSMode)
	}
	if cfg.ServerName == "" {
		// Derive the name from a hostname in Server; an IP stays empty and
		// disables sni (there is no mask suffix), falling back to obfs.
		if h, _, err := net.SplitHostPort(cfg.Server); err == nil && net.ParseIP(h) == nil {
			cfg.ServerName = h
		}
	}
	if cfg.TLSMode == "sni" && cfg.ServerName == "" && cfg.SNIMask == "" {
		// Nothing to hide the token under: use handshake obfuscation.
		cfg.TLSMode = "obfs"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.SniffTimeout <= 0 {
		cfg.SniffTimeout = 500 * time.Millisecond
	}
	if cfg.SniffCacheSize < 0 {
		return nil, errors.New("ttc-client: sniff_cache_size must not be negative")
	}
	if cfg.SniffCacheTTL <= 0 {
		cfg.SniffCacheTTL = 10 * time.Minute
	}
	sniffAll, sniffSet, err := parseSniffPorts(cfg.SniffPorts)
	if err != nil {
		return nil, err
	}

	keySNI, err := psk.DeriveSub(cfg.Password, psk.InfoSNI)
	if err != nil {
		return nil, err
	}
	keyObfs, err := psk.DeriveSub(cfg.Password, psk.InfoObfs)
	if err != nil {
		return nil, err
	}
	keyFull, err := psk.DeriveSub(cfg.Password, psk.InfoFull)
	if err != nil {
		return nil, err
	}
	tcfg, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	p := &Proxy{
		cfg:      cfg,
		keySNI:   keySNI,
		keyObfs:  keyObfs,
		keyFull:  keyFull,
		tls:      tcfg,
		sniffAll: sniffAll,
		sniffSet: sniffSet,
		cache:    newSniffCache(cfg.SniffCacheSize, cfg.SniffCacheTTL),
		log:      lg,
	}
	return p, nil
}

// commonTLSPorts is the default sniff whitelist: HTTPS and the usual
// alternate TLS ports. Ports not listed here skip the sniff wait and go
// straight to the full tunnel.
var commonTLSPorts = []int{
	443, 465, 636, 853, 993, 995, 2053, 2083, 2087, 2096,
	4443, 5061, 7443, 8443, 8883, 9443, 10443,
}

func parseSniffPorts(s string) (bool, map[int]struct{}, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		s = "common"
	}
	if s == "all" || s == "*" {
		return true, nil, nil
	}
	set := make(map[int]struct{})
	if s == "common" {
		for _, p := range commonTLSPorts {
			set[p] = struct{}{}
		}
		return false, set, nil
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	}) {
		n, err := strconv.Atoi(tok)
		if err != nil || n <= 0 || n > 65535 {
			return false, nil, fmt.Errorf("ttc-client: bad sniff port %q", tok)
		}
		set[n] = struct{}{}
	}
	if len(set) == 0 {
		return false, nil, errors.New("ttc-client: empty sniff port list")
	}
	return false, set, nil
}

func (p *Proxy) shouldSniff(port int) bool {
	if p.sniffAll {
		return true
	}
	_, ok := p.sniffSet[port]
	return ok
}

// preflight reports whether the route is known to be full without reading
// payload bytes. Anything else needs the ClientHello, which a SOCKS or CONNECT
// client only sends after the local success reply.
func (p *Proxy) preflight(host string, port int, h hint) bool {
	if p.cfg.Mode == "full" {
		return true
	}
	if p.cfg.Mode != "auto" || h == hintTunnel {
		// Camouflage always sniffs; CONNECT is a tunnel hint that needs the
		// ClientHello for the camouflage frame anyway.
		return false
	}
	key := cacheKey(host, port)
	if tls, hit := p.cache.get(key); hit {
		p.log.Debug("sniff cache hit", "target", net.JoinHostPort(host, strconv.Itoa(port)), "tls", tls)
		return !tls
	}
	return !p.shouldSniff(port)
}

func buildTLSConfig(cfg Config) (*tls.Config, error) {
	name := cfg.ServerName
	if name == "" {
		if h, _, err := net.SplitHostPort(cfg.Server); err == nil {
			name = h
		} else {
			name = cfg.Server
		}
	}
	tc := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{wire.FullALPN},
		ServerName: name,
	}
	if cfg.Insecure || cfg.PinSHA256 != "" {
		tc.InsecureSkipVerify = true
	}
	if cfg.PinSHA256 != "" {
		s := strings.NewReplacer(":", "", " ", "", "-", "").Replace(cfg.PinSHA256)
		want, err := hex.DecodeString(s)
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("ttc-client: bad certificate pin")
		}
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("ttc-client: no server certificate")
			}
			sum := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("ttc-client: certificate pin mismatch")
			}
			return nil
		}
	}
	return tc, nil
}

// Serve accepts both SOCKS5 and HTTP proxy connections on the same listener.
func (p *Proxy) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go p.handleConn(c)
	}
}

func (p *Proxy) handleConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 64*1024)
	start := time.Now()

	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Timeout))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		p.log.Debug("connection peek failed", "client", c.RemoteAddr(), "err", err)
		return
	}
	switch {
	case first[0] == 5:
		p.handleSOCKS(c, br, start)
	case first[0] >= 'A' && first[0] <= 'Z':
		p.handleHTTP(c, br, start)
	default:
		p.log.Debug("unrecognized protocol", "client", c.RemoteAddr(), "first", first[0])
	}
}

// pipe relays a client connection and logs its lifetime at debug level.
func (p *Proxy) pipe(c net.Conn, cr io.Reader, remote net.Conn, start time.Time, proto, target string) {
	p.log.Debug("connection open", "proto", proto, "target", target, "client", c.RemoteAddr())
	relay.Pipe(c, cr, remote)
	p.log.Debug("connection closed", "proto", proto, "target", target,
		"client", c.RemoteAddr(), "elapsed", time.Since(start).Round(time.Millisecond))
}

func (p *Proxy) handleSOCKS(c net.Conn, br *bufio.Reader, start time.Time) {
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Timeout))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{0}) {
		_, _ = c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 || req[2] != 0 {
		return
	}
	if req[1] == 3 { // UDP ASSOCIATE
		if _, _, err := readSocksAddr(br, req[3]); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		p.log.Debug("udp associate", "client", c.RemoteAddr())
		p.handleSOCKSUDP(c)
		return
	}
	if req[1] != 1 { // CONNECT only besides UDP ASSOCIATE
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, port, err := readSocksAddr(br, req[3])
	if err != nil || port == 0 {
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if p.preflight(host, port, hintNone) {
		_ = c.SetReadDeadline(time.Time{})
		remote, clientReader, err := p.startFullLogged(host, port, br)
		if err != nil {
			_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			p.log.Debug("socks connect failed", "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
			return
		}
		if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			_ = remote.Close()
			return
		}
		defer remote.Close()
		p.pipe(c, clientReader, remote, start, "socks", net.JoinHostPort(host, strconv.Itoa(port)))
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	p.serve(c, br, host, port, start, "socks")
}

func readSocksAddr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", 0, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		if len(b) == 0 {
			return "", 0, errors.New("ttc-client: empty SOCKS host")
		}
		host = string(b)
	default:
		return "", 0, errors.New("ttc-client: bad SOCKS address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb)), nil
}

func (p *Proxy) handleHTTP(c net.Conn, br *bufio.Reader, start time.Time) {
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Timeout))
	req, err := http.ReadRequest(br)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		host, port := splitHostPort(req.Host, 443)
		if p.preflight(host, port, hintTunnel) {
			remote, clientReader, err := p.startFullLogged(host, port, br)
			if err != nil {
				_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
				p.log.Debug("http connect failed", "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
				return
			}
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = remote.Close()
				return
			}
			defer remote.Close()
			p.pipe(c, clientReader, remote, start, "connect", net.JoinHostPort(host, strconv.Itoa(port)))
			return
		}
		// SNI/obfs selection needs the ClientHello, which a CONNECT client
		// sends only after the success response. In that case the response
		// necessarily precedes remote authentication/target establishment.
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		p.serve(c, br, host, port, start, "connect")
		return
	}

	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	host, port := splitHostPort(target, 80)

	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	// HTTP absolute-form requests are plaintext by protocol definition.
	remote, clientReader, err := p.startFullLogged(host, port, br)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		p.log.Debug("http request failed", "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
		return
	}
	defer remote.Close()

	req.RequestURI = ""
	if err := req.Write(remote); err != nil {
		return
	}
	p.pipe(c, clientReader, remote, start, "http", net.JoinHostPort(host, strconv.Itoa(port)))
}

func splitHostPort(s string, defPort int) (string, int) {
	if h, p, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			return h, n
		}
	}
	return strings.Trim(s, "[]"), defPort
}

// hint is what the local proxy already knows about the stream.
type hint int

const (
	hintNone   hint = iota // SOCKS, or an HTTP request with a known method
	hintTunnel             // HTTP CONNECT: a tunnel, almost always HTTPS
)

func (p *Proxy) serve(c net.Conn, br *bufio.Reader, host string, port int, start time.Time, proto string) {
	remote, clientReader, err := p.open(c, br, host, port)
	if err != nil {
		p.log.Debug("tunnel failed", "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
		return
	}
	defer remote.Close()
	p.pipe(c, clientReader, remote, start, proto, net.JoinHostPort(host, strconv.Itoa(port)))
}

// open establishes the tunnel and returns the remote side plus the reader
// that must be used for the client-to-remote direction. Sniffing consumes
// bytes, so the caller cannot keep using br blindly.
func (p *Proxy) open(c net.Conn, br *bufio.Reader, host string, port int) (net.Conn, io.Reader, error) {
	mode := p.cfg.Mode
	target := net.JoinHostPort(host, strconv.Itoa(port))

	rec, ch, sniffFailed := p.sniff(c, br)
	if mode == "auto" {
		key := cacheKey(host, port)
		switch {
		case ch != nil:
			p.cache.put(key, true)
		case sniffFailed:
			// A destination cached as TLS timed out or broke mid-record.
			if tls, hit := p.cache.get(key); hit && tls {
				p.cache.del(key)
			}
		default:
			p.cache.put(key, false)
		}
	}
	fullReader := clientReader(c, br, rec, sniffFailed)

	if (mode == "sni" || mode == "obfs") && ch == nil {
		p.log.Debug("no supported ClientHello, using full tunnel", "target", target, "mode", mode)
		return p.startFullLogged(host, port, fullReader)
	}

	if mode == "auto" {
		if ch == nil {
			mode = "full"
		} else {
			mode = p.cfg.TLSMode
		}
	}
	if ch != nil {
		p.log.Debug("tls detected", "target", target, "version", ch.VersionName())
	}

	if mode == "full" {
		return p.startFullLogged(host, port, fullReader)
	}

	remote, err := p.startCamouflage(rec, ch, host, port, mode)
	if err != nil {
		p.log.Debug("camouflage failed, using full tunnel", "target", target, "mode", mode, "err", err)
		return p.startFullLogged(host, port, fullReader)
	}
	p.log.Debug("tunnel established", "target", target, "transport", mode)
	return remote, br, nil
}

func (p *Proxy) startFullLogged(host string, port int, clientReader io.Reader) (net.Conn, io.Reader, error) {
	remote, err := p.startFull(host, port)
	if err != nil {
		return nil, nil, err
	}
	p.log.Debug("tunnel established",
		"target", net.JoinHostPort(host, strconv.Itoa(port)),
		"transport", "full")
	return remote, clientReader, nil
}

// clientReader rebuilds the client-side stream after sniffing. When sniffing
// failed mid-way the bufio.Reader may hold a sticky timeout error; its
// buffered bytes are moved into memory and the raw connection is used after
// them.
func clientReader(c net.Conn, br *bufio.Reader, prefix []byte, failed bool) io.Reader {
	if !failed {
		if len(prefix) == 0 {
			return br
		}
		return io.MultiReader(bytes.NewReader(prefix), br)
	}
	extra := make([]byte, br.Buffered())
	if len(extra) > 0 {
		_, _ = io.ReadFull(br, extra)
	}
	return io.MultiReader(bytes.NewReader(prefix), bytes.NewReader(extra), c)
}

// sniff consumes the first TLS record. rec is everything read from the client
// (including a partial record); failed means the reader is not safe to reuse.
func (p *Proxy) sniff(c net.Conn, br *bufio.Reader) (rec []byte, ch *hello.ClientHello, failed bool) {
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.SniffTimeout))
	defer c.SetReadDeadline(time.Time{})

	hdr := make([]byte, 5)
	n, err := io.ReadFull(br, hdr)
	if err != nil {
		return hdr[:n], nil, true
	}
	if !hello.LooksTLS(hdr) {
		return hdr, nil, false
	}
	l := int(hdr[3])<<8 | int(hdr[4])
	if l < 4 || l > hello.MaxRecord {
		return hdr, nil, false
	}
	rec = make([]byte, 5+l)
	copy(rec, hdr)
	m, err := io.ReadFull(br, rec[5:])
	if err != nil {
		return rec[:5+m], nil, true
	}
	ch, err = hello.ParseRecord(rec)
	if err != nil {
		return rec, nil, false
	}
	// Camouflage is defined for TLS 1.1, 1.2 and 1.3. Older streams (and
	// anything unusual) still work, but go through the full tunnel.
	if !ch.SupportsCamouflage() {
		p.log.Debug("unsupported tls version, using full tunnel", "version", ch.VersionName())
		return rec, nil, false
	}
	return rec, ch, false
}

func (p *Proxy) dialTCP() (net.Conn, error) {
	d := net.Dialer{Timeout: p.cfg.Timeout}
	return d.Dial("tcp", p.cfg.Server)
}

// startFull wraps the stream in real TLS to the server (trojan-style).
func (p *Proxy) startFull(host string, port int) (net.Conn, error) {
	return p.startTunnel(wire.ModeFull, host, port)
}

// startTunnel opens a TLS tunnel and writes a setup block of the given mode.
func (p *Proxy) startTunnel(mode byte, host string, port int) (net.Conn, error) {
	raw, err := p.dialTCP()
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, p.tls)
	_ = tc.SetDeadline(time.Now().Add(p.cfg.Timeout))
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	coverHost := p.tls.ServerName
	if coverHost == "" {
		coverHost = "localhost"
	}
	if err := cover.Request(tc, coverHost); err != nil {
		_ = tc.Close()
		return nil, err
	}
	if err := cover.ReadResponse(tc); err != nil {
		_ = tc.Close()
		return nil, err
	}

	setup := &wire.Setup{
		Mode: mode,
		Host: host,
		Port: port,
		TS:   time.Now().Unix(),
	}
	if err := wire.WriteSetup(tc, p.keyFull, setup); err != nil {
		_ = tc.Close()
		return nil, err
	}
	if err := wire.ReadReady(tc); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("ttc-client: full setup rejected: %w", err)
	}
	_ = tc.SetDeadline(time.Time{})
	return tc, nil
}

// startCamouflage builds the first frame and sends it.
func (p *Proxy) startCamouflage(rec []byte, ch *hello.ClientHello, host string, port int, mode string) (net.Conn, error) {
	order := []string{mode}
	if mode == "sni" {
		order = append(order, "obfs")
	}

	var lastErr error
	for _, m := range order {
		var frame []byte
		var err error
		if m == "sni" {
			frame, err = p.buildSNI(rec, ch, host, port)
		} else {
			frame, err = p.buildObfs(rec, host, port)
		}
		if err != nil {
			lastErr = err
			continue
		}
		remote, err := p.dialTCP()
		if err != nil {
			return nil, err
		}
		if _, err := remote.Write(frame); err != nil {
			_ = remote.Close()
			return nil, err
		}
		return remote, nil
	}
	return nil, lastErr
}

// buildSNI replaces only the SNI: the routing information and the original
// SNI travel in a short encrypted token inside the visible name. No extra
// extension is added, so the record keeps its original shape.
func (p *Proxy) buildSNI(rec []byte, ch *hello.ClientHello, host string, port int) ([]byte, error) {
	mask := p.cfg.SNIMask
	if mask == "" {
		mask = p.cfg.ServerName
	}
	if mask == "" {
		return nil, errors.New("ttc-client: sni mode without sni_mask or server_name")
	}
	tok := &wire.SNIToken{
		Host:       host,
		Port:       port,
		TS:         time.Now().Unix(),
		SNI:        ch.SNI,
		NoExtBlock: !ch.HasExtensionBlock(),
	}
	name, err := wire.BuildSNIName(p.keySNI, tok, mask)
	if err != nil {
		return nil, err
	}
	cp := ch.Clone()
	if err := cp.SetSNI(name); err != nil {
		return nil, err
	}
	out, err := cp.Marshal()
	if err != nil {
		return nil, err
	}

	// Self-check: the server must be able to rebuild the exact original
	// record, otherwise the end-to-end TLS transcript would not match.
	mod, err := hello.ParseRecord(out)
	if err != nil {
		return nil, err
	}
	back, err := mod.RestoreSNI(tok.SNI, tok.NoExtBlock)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(back, rec) {
		return nil, errors.New("ttc-client: ClientHello cannot be restored exactly")
	}
	return out, nil
}

// buildObfs seals the whole ClientHello into a bogus handshake record.
func (p *Proxy) buildObfs(rec []byte, host string, port int) ([]byte, error) {
	setup := &wire.Setup{
		Mode:  wire.ModeObfs,
		Host:  host,
		Port:  port,
		TS:    time.Now().Unix(),
		Hello: append([]byte(nil), rec...),
	}
	blob, err := wire.Seal(p.keyObfs, setup)
	if err != nil {
		return nil, err
	}
	// 0x00 marker, then the sealed ClientHello.
	body := append([]byte{0}, blob...)
	if len(body) > hello.MaxRecord {
		return nil, errors.New("ttc-client: hello too large for obfs")
	}
	frame := make([]byte, 5+len(body))
	frame[0] = hello.RecordHandshake
	frame[1] = rec[1]
	frame[2] = rec[2]
	binary.BigEndian.PutUint16(frame[3:5], uint16(len(body)))
	copy(frame[5:], body)
	return frame, nil
}
