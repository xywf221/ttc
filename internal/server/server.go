// Package server implements the remote side of TTC: a TLS-terminating
// relay for the full transport and an authenticated stream relay for the
// SNI-rewrite and handshake-obfuscation transports.
package server

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/xywf221/ttc/internal/hello"
	"github.com/xywf221/ttc/internal/psk"
	"github.com/xywf221/ttc/internal/relay"
	"github.com/xywf221/ttc/internal/wire"
)

// Config controls a Server.
type Config struct {
	Listen string

	// Password is the single shared secret (trojan-style).
	Password string

	CertFile string
	KeyFile  string
	// ServerName is the TTC server's domain: the expected mask suffix for
	// sni (<token>.<ServerName>) and the name used for the generated
	// self-signed certificate. It must match the client's server_name.
	ServerName string

	// Fallback is an optional host:port for unauthenticated ClientHellos.
	// Point it at a real TLS server so active probes see a valid site.
	Fallback string

	Timeout time.Duration
	Logger  *slog.Logger
}

// Server is a TTC server.
type Server struct {
	cfg Config
	key *psk.Key
	tls *tls.Config
	fp  string
	log *slog.Logger
}

// New loads the certificate, derives the key and prepares the server.
func New(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	if cfg.ServerName == "" {
		cfg.ServerName = "localhost"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Password == "" {
		return nil, errors.New("ttc-server: password is required")
	}
	key, err := psk.Derive(cfg.Password)
	if err != nil {
		return nil, err
	}
	cert, fp, err := loadCert(cfg.CertFile, cfg.KeyFile, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	lg := cfg.Logger
	if lg == nil {
		lg = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	tc := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{wire.FullALPN},
	}
	return &Server{
		cfg: cfg,
		key: key,
		tls: tc,
		fp:  fp,
		log: lg,
	}, nil
}

// Fingerprint is the SHA-256 of the server certificate (hex).
func (s *Server) Fingerprint() string { return s.fp }

// ListenAndServe listens on cfg.Listen.
func (s *Server) ListenAndServe() error {
	l, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Serve accepts connections on l until it is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 64*1024)
	_ = c.SetReadDeadline(time.Now().Add(s.cfg.Timeout))

	hdr, err := br.Peek(5)
	if err != nil || !hello.LooksTLS(hdr) {
		return
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n < 4 || n > hello.MaxRecord {
		return
	}
	rec, err := br.Peek(5 + n)
	if err != nil {
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	ch, perr := hello.ParseRecord(rec)
	if perr == nil {
		// sni mode: "<token>.<mask>". Put the original SNI back and
		// forward the byte-identical hello.
		if s.cfg.ServerName != "" && ch.SNI != "" {
			if tok, err := wire.OpenSNIName(s.key, ch.SNI, s.cfg.ServerName); err == nil {
				if restored, err := ch.RestoreSNI(tok.SNI, tok.NoExtBlock); err == nil {
					_, _ = br.Discard(5 + n)
					s.relayTo(c, br, "sni", tok.Host, tok.Port, restored)
					return
				}
			}
		}
		// Full mode uses an ordinary http/1.1 ALPN, so a valid ClientHello
		// is recognised by SNI == server_name instead of a custom ALPN.
		if ch.SNI == "" || strings.EqualFold(strings.TrimSuffix(ch.SNI, "."), s.cfg.ServerName) {
			s.handleFull(c, br)
			return
		}
		s.fallback(c, br)
		return
	}

	// A record that is not a valid ClientHello may be an obfuscated one:
	// 0x00 marker followed by the sealed setup.
	if len(rec) > 6 && rec[5] == 0 {
		if setup, err := wire.Open(s.key, rec[6:]); err == nil && setup.Mode == wire.ModeObfs {
			_, _ = br.Discard(5 + n)
			s.relayTo(c, br, "obfs", setup.Host, setup.Port, setup.Hello)
			return
		}
	}
}

func (s *Server) handleFull(c net.Conn, br *bufio.Reader) {
	tc := tls.Server(&bufferedConn{Conn: c, r: br}, s.tls)
	_ = tc.SetDeadline(time.Now().Add(s.cfg.Timeout))
	if err := tc.Handshake(); err != nil {
		s.log.Debug("full handshake failed", "remote", c.RemoteAddr(), "err", err)
		return
	}

	setup, err := wire.ReadSetup(tc, s.key)
	if err != nil {
		s.log.Debug("bad full setup", "remote", c.RemoteAddr(), "err", err)
		return
	}
	_ = tc.SetDeadline(time.Time{})
	if setup.Mode != wire.ModeFull {
		return
	}
	s.relayTo(tc, nil, "full", setup.Host, setup.Port, nil)
}

func (s *Server) relayTo(c net.Conn, br *bufio.Reader, transport, host string, port int, first []byte) {
	target, err := s.connect(host, port)
	if err != nil {
		s.log.Warn("dial target failed", "transport", transport, "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
		return
	}
	defer target.Close()

	if len(first) > 0 {
		if _, err := target.Write(first); err != nil {
			s.log.Debug("write client hello failed", "err", err)
			return
		}
	}
	s.log.Debug("tunnel", "transport", transport, "target", net.JoinHostPort(host, strconv.Itoa(port)))
	var reader io.Reader
	if br != nil {
		reader = br
	}
	relay.Pipe(c, reader, target, nil)
}

func (s *Server) fallback(c net.Conn, br *bufio.Reader) {
	if s.cfg.Fallback == "" {
		return
	}
	t, err := net.DialTimeout("tcp", s.cfg.Fallback, s.cfg.Timeout)
	if err != nil {
		s.log.Debug("fallback dial failed", "target", s.cfg.Fallback, "err", err)
		return
	}
	defer t.Close()
	s.log.Debug("fallback", "target", s.cfg.Fallback)
	relay.Pipe(c, br, t, nil)
}

func (s *Server) connect(host string, port int) (net.Conn, error) {
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("ttc-server: bad target %q:%d", host, port)
	}
	d := net.Dialer{Timeout: s.cfg.Timeout}
	return d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

var errNoCloseWrite = errors.New("ttc-server: close write unsupported")

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errNoCloseWrite
}
