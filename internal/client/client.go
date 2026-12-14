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
	// ServerName is the TTC server's domain. It is the outer TLS SNI and
	// certificate name for the full tunnel, and the visible SNI suffix for
	// sni: <token>.<ServerName>. It should match the server's server_name.
	ServerName string
	PinSHA256  string // optional certificate pin (hex SHA-256)
	Insecure   bool   // skip certificate verification for the full tunnel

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
	key      *psk.Key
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
	if cfg.TLSMode == "sni" && cfg.ServerName == "" {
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

	key, err := psk.Derive(cfg.Password)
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
		key:      key,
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

	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Timeout))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	switch {
	case first[0] == 5:
		p.handleSOCKS(c, br)
	case first[0] >= 'A' && first[0] <= 'Z':
		p.handleHTTP(c, br)
	}
}

func (p *Proxy) handleSOCKS(c net.Conn, br *bufio.Reader) {
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Timeout))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 { // CONNECT only
		_, _ = c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	host, port, err := readSocksAddr(br, req[3])
	if err != nil {
		_, _ = c.Write([]byte{5, 8, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	p.serve(c, br, host, port, "", hintNone)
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
		if l[0] == 0 {
			return "", 0, errors.New("ttc-client: empty SOCKS host")
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	default:
		return "", 0, errors.New("ttc-client: bad SOCKS address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", 0, err
	}
	port := int(binary.BigEndian.Uint16(pb))
	if port == 0 {
		return "", 0, errors.New("ttc-client: zero port")
	}
	return host, port, nil
}

func (p *Proxy) handleHTTP(c net.Conn, br *bufio.Reader) {
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.Timeout))
	req, err := http.ReadRequest(br)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		host, port := splitHostPort(req.Host, 443)
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		// CONNECT is the client telling us this is a tunnel, in practice
		// HTTPS. Sniff it even when the port is not in the whitelist.
		p.serve(c, br, host, port, "", hintTunnel)
		return
	}

	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	host, port := splitHostPort(target, 80)

	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	remote, clientReader, err := p.open(c, br, host, port, "full", hintNone)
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
	relay.Pipe(c, clientReader, remote, nil)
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

func (p *Proxy) serve(c net.Conn, br *bufio.Reader, host string, port int, forced string, h hint) {
	remote, clientReader, err := p.open(c, br, host, port, forced, h)
	if err != nil {
		p.log.Debug("tunnel failed", "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
		return
	}
	defer remote.Close()
	relay.Pipe(c, clientReader, remote, nil)
}

// open establishes the tunnel and returns the remote side plus the reader
// that must be used for the client-to-remote direction. Sniffing consumes
// bytes, so the caller cannot keep using br blindly.
func (p *Proxy) open(c net.Conn, br *bufio.Reader, host string, port int, forced string, h hint) (net.Conn, io.Reader, error) {
	mode := forced
	if mode == "" {
		mode = p.cfg.Mode
	}
	if mode == "" {
		mode = "auto"
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))

	var rec []byte
	var ch *hello.ClientHello
	var prefix []byte
	var sniffFailed bool
	if mode == "auto" {
		// The cache remembers destinations that were already classified.
		// A positive entry bypasses the port whitelist; a negative entry
		// skips the sniff wait entirely. CONNECT always sniffs because we
		// need the ClientHello to build the camouflage frame anyway.
		key := cacheKey(host, port)
		cachedTLS, cacheHit := p.cache.get(key)
		needSniff := h == hintTunnel || p.shouldSniff(port)
		if h != hintTunnel && cacheHit {
			needSniff = cachedTLS
			p.log.Debug("sniff cache hit", "target", target, "tls", cachedTLS)
		}
		if needSniff {
			rec, ch, prefix, sniffFailed = p.sniff(c, br)
			switch {
			case ch != nil:
				p.cache.put(key, true)
			case sniffFailed && cacheHit && cachedTLS:
				// A destination cached as TLS timed out or broke mid-record.
				p.cache.del(key)
			case !sniffFailed:
				p.cache.put(key, false)
			}
		}
	} else if mode == "sni" || mode == "obfs" {
		// Explicit mode: the user asked for TLS, sniff regardless of the port.
		rec, ch, prefix, sniffFailed = p.sniff(c, br)
	}
	fullReader := clientReader(c, br, prefix, sniffFailed)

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

// sniff consumes the first TLS record. prefix is everything already read
// from the client (including a partial record); failed means the reader is
// not safe to reuse.
func (p *Proxy) sniff(c net.Conn, br *bufio.Reader) (rec []byte, ch *hello.ClientHello, prefix []byte, failed bool) {
	_ = c.SetReadDeadline(time.Now().Add(p.cfg.SniffTimeout))
	defer c.SetReadDeadline(time.Time{})

	hdr := make([]byte, 5)
	n, err := io.ReadFull(br, hdr)
	if err != nil {
		return nil, nil, hdr[:n], true
	}
	if !hello.LooksTLS(hdr) {
		return nil, nil, hdr, false
	}
	l := int(hdr[3])<<8 | int(hdr[4])
	if l < 4 || l > hello.MaxRecord {
		return nil, nil, hdr, false
	}
	body := make([]byte, l)
	m, err := io.ReadFull(br, body)
	rec = append(hdr, body[:m]...)
	if err != nil {
		return nil, nil, rec, true
	}
	ch, err = hello.ParseRecord(rec)
	if err != nil {
		return nil, nil, rec, false
	}
	// Camouflage is defined for TLS 1.1, 1.2 and 1.3. Older streams (and
	// anything unusual) still work, but go through the full tunnel.
	if !ch.SupportsCamouflage() {
		p.log.Debug("unsupported tls version, using full tunnel", "version", ch.VersionName())
		return nil, nil, rec, false
	}
	return rec, ch, rec, false
}

func (p *Proxy) dialTCP() (net.Conn, error) {
	d := net.Dialer{Timeout: p.cfg.Timeout}
	return d.Dial("tcp", p.cfg.Server)
}

// startFull wraps the stream in real TLS to the server (trojan-style).
func (p *Proxy) startFull(host string, port int) (net.Conn, error) {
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
	_ = tc.SetDeadline(time.Time{})

	setup := &wire.Setup{
		Mode: wire.ModeFull,
		Host: host,
		Port: port,
		TS:   time.Now().Unix(),
	}
	if err := wire.WriteSetup(tc, p.key, setup); err != nil {
		_ = tc.Close()
		return nil, err
	}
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
	if p.cfg.ServerName == "" {
		return nil, errors.New("ttc-client: sni mode without server_name")
	}
	tok := &wire.SNIToken{
		Host:       host,
		Port:       port,
		TS:         time.Now().Unix(),
		SNI:        ch.SNI,
		NoExtBlock: !ch.HasExtensionBlock(),
	}
	name, err := wire.BuildSNIName(p.key, tok, p.cfg.ServerName)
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
	blob, err := wire.Seal(p.key, setup)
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
