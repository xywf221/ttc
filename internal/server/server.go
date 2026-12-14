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
	"slices"
	"strconv"
	"time"

	"github.com/xywf221/ttc/internal/hello"
	"github.com/xywf221/ttc/internal/psk"
	"github.com/xywf221/ttc/internal/relay"
	"github.com/xywf221/ttc/internal/wire"
)

// User is one account on the server.
type User struct {
	Name     string
	Password string
}

// Config controls a Server.
type Config struct {
	Listen string

	// Users is the account list. Password is a single-user convenience and
	// is ignored when Users is non-empty.
	Users    []User
	Password string

	CertFile   string
	KeyFile    string
	ServerName string // used for the generated self-signed certificate

	// MaskDomain is the benign parent domain that the sni token hides
	// under: the visible SNI is <user>.<token>.<MaskDomain>. It must match
	// the client's mask_domain. Empty disables sni mode.
	MaskDomain string

	// Fallback is an optional host:port for unauthenticated ClientHellos.
	// Point it at a real web server so active probes see a valid TLS site.
	Fallback string

	Timeout time.Duration
	Logger  *slog.Logger
}

// Server is a TTC server.
type Server struct {
	cfg   Config
	users map[string]*psk.Key
	tls   *tls.Config
	fp    string
	log   *slog.Logger
}

// New loads the certificate, derives the per-user keys and prepares the server.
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
	users, err := buildUsers(cfg)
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
		cfg:   cfg,
		users: users,
		tls:   tc,
		fp:    fp,
		log:   lg,
	}, nil
}

func buildUsers(cfg Config) (map[string]*psk.Key, error) {
	list := cfg.Users
	if len(list) == 0 {
		if cfg.Password == "" {
			return nil, errors.New("ttc-server: no users configured")
		}
		list = []User{{Name: "default", Password: cfg.Password}}
	}
	users := make(map[string]*psk.Key, len(list))
	for _, u := range list {
		if u.Name == "" || u.Password == "" {
			return nil, errors.New("ttc-server: user name and password are required")
		}
		if len(u.Name) > 39 {
			// The sni transport puts the name in one DNS label.
			return nil, fmt.Errorf("ttc-server: user %q is too long (max 39 bytes)", u.Name)
		}
		if _, dup := users[u.Name]; dup {
			return nil, fmt.Errorf("ttc-server: duplicate user %q", u.Name)
		}
		key, err := psk.Derive(u.Password)
		if err != nil {
			return nil, err
		}
		users[u.Name] = key
	}
	return users, nil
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

func (s *Server) key(user string) (*psk.Key, bool) {
	k, ok := s.users[user]
	return k, ok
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
		// sni mode: "<b32(user)>.<token>.<mask>". Put the original SNI
		// back and forward the byte-identical hello.
		if s.cfg.MaskDomain != "" && ch.SNI != "" {
			user, tokenName, err := wire.SplitSNIName(ch.SNI, s.cfg.MaskDomain)
			if err == nil {
				key, ok := s.key(user)
				if !ok {
					s.log.Warn("unknown user", "user", user, "remote", c.RemoteAddr())
				} else if tok, err := wire.OpenSNIName(key, tokenName, s.cfg.MaskDomain); err == nil {
					if restored, err := ch.RestoreSNI(tok.SNI, tok.NoExtBlock); err == nil {
						_, _ = br.Discard(5 + n)
						s.relayTo(c, br, user, "sni", tok.Host, tok.Port, restored)
						return
					}
				}
			}
		}
		if slices.Contains(ch.ALPN, wire.FullALPN) {
			s.handleFull(c, br)
			return
		}
		s.fallback(c, br)
		return
	}

	// A record that is not a valid ClientHello may be an obfuscated one:
	// 0x00 marker, user name, sealed setup.
	if len(rec) > 7 && rec[5] == 0 {
		user, blob, err := wire.CutUserPrefix(rec[6:])
		if err == nil {
			key, ok := s.key(user)
			if !ok {
				s.log.Warn("unknown user", "user", user, "remote", c.RemoteAddr())
				return
			}
			setup, err := wire.Open(key, blob)
			if err == nil && setup.Mode == wire.ModeObfs {
				_, _ = br.Discard(5 + n)
				s.relayTo(c, br, user, "obfs", setup.Host, setup.Port, setup.Hello)
				return
			}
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

	user, blob, err := wire.ReadSetup(tc)
	if err != nil {
		s.log.Debug("bad full setup", "remote", c.RemoteAddr(), "err", err)
		return
	}
	_ = tc.SetDeadline(time.Time{})
	key, ok := s.key(user)
	if !ok {
		s.log.Warn("unknown user", "user", user, "remote", c.RemoteAddr())
		return
	}
	setup, err := wire.Open(key, blob)
	if err != nil || setup.Mode != wire.ModeFull {
		s.log.Debug("full setup rejected", "user", user, "err", err)
		return
	}
	s.relayTo(tc, nil, user, "full", setup.Host, setup.Port, nil)
}

func (s *Server) relayTo(c net.Conn, br *bufio.Reader, user, transport, host string, port int, first []byte) {
	target, err := s.connect(host, port)
	if err != nil {
		s.log.Warn("dial target failed", "user", user, "transport", transport, "target", net.JoinHostPort(host, strconv.Itoa(port)), "err", err)
		return
	}
	defer target.Close()

	if len(first) > 0 {
		if _, err := target.Write(first); err != nil {
			s.log.Debug("write client hello failed", "user", user, "err", err)
			return
		}
	}
	s.log.Debug("tunnel", "user", user, "transport", transport, "target", net.JoinHostPort(host, strconv.Itoa(port)))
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
