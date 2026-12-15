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

	"github.com/xywf221/ttc/internal/cover"
	"github.com/xywf221/ttc/internal/hello"
	"github.com/xywf221/ttc/internal/psk"
	"github.com/xywf221/ttc/internal/relay"
	"github.com/xywf221/ttc/internal/udp"
	"github.com/xywf221/ttc/internal/wire"
)

// Config controls a Server.
type Config struct {
	Listen string

	// Password is the single shared secret (trojan-style). Passwords is an
	// optional list of secrets for rotation; when set, Password is ignored.
	Password  string
	Passwords []string

	CertFile string
	KeyFile  string
	// ServerName is the full-tunnel TLS identity: the SNI the server accepts
	// and the name on the generated certificate. It must match the client's
	// server_name.
	ServerName string
	// Masks is an optional list of accepted sni suffixes for rotation.
	// When empty, ServerName is used.
	Masks []string

	// Fallback is an optional host:port for unauthenticated ClientHellos.
	// Point it at a real TLS server so active probes see a valid site.
	Fallback string

	// ReplayCacheSize caps the number of still-valid authentication tokens.
	// Zero uses the default; at capacity new setups are rejected.
	ReplayCacheSize int
	Timeout         time.Duration
	Logger          *slog.Logger
}

// keySet holds the purpose-specific keys for one password.
type keySet struct {
	sni  *psk.Key
	obfs *psk.Key
	full *psk.Key
}

// Server is a TTC server.
type Server struct {
	cfg    Config
	keys   []keySet
	masks  []string
	replay *replayCache
	tls    *tls.Config
	fp     string
	log    *slog.Logger
}

// New loads the certificate, derives the keys and prepares the server.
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
	if cfg.ReplayCacheSize < 0 {
		return nil, errors.New("ttc-server: replay_cache_size must not be negative")
	}
	passwords := cfg.Passwords
	if len(passwords) == 0 {
		if cfg.Password == "" {
			return nil, errors.New("ttc-server: password is required")
		}
		passwords = []string{cfg.Password}
	}
	keys := make([]keySet, 0, len(passwords))
	for _, password := range passwords {
		sniKey, err := psk.DeriveSub(password, psk.InfoSNI)
		if err != nil {
			return nil, err
		}
		obfsKey, err := psk.DeriveSub(password, psk.InfoObfs)
		if err != nil {
			return nil, err
		}
		fullKey, err := psk.DeriveSub(password, psk.InfoFull)
		if err != nil {
			return nil, err
		}
		keys = append(keys, keySet{sni: sniKey, obfs: obfsKey, full: fullKey})
	}
	masks := append([]string(nil), cfg.Masks...)
	if len(masks) == 0 {
		masks = []string{cfg.ServerName}
	}
	for i := range masks {
		masks[i] = strings.ToLower(strings.Trim(strings.TrimSpace(masks[i]), "."))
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
		cfg:    cfg,
		keys:   keys,
		masks:  masks,
		replay: newReplayCache(cfg.ReplayCacheSize),
		tls:    tc,
		fp:     fp,
		log:    lg,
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
		if ch.SNI != "" {
			for _, mask := range s.masks {
				if mask == "" {
					continue
				}
				for _, ks := range s.keys {
					tok, err := wire.OpenSNIName(ks.sni, ch.SNI, mask)
					if err != nil {
						continue
					}
					if !s.remember(tok.ReplayID[:], tok.TS, "sni", c.RemoteAddr()) {
						return
					}
					if restored, err := ch.RestoreSNI(tok.SNI, tok.NoExtBlock); err == nil {
						_, _ = br.Discard(5 + n)
						s.relayTo(c, br, "sni", tok.Host, tok.Port, restored)
						return
					}
					break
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
		for _, ks := range s.keys {
			setup, err := wire.Open(ks.obfs, rec[6:])
			if err != nil || setup.Mode != wire.ModeObfs {
				continue
			}
			if !s.remember(rec[6:], setup.TS, "obfs", c.RemoteAddr()) {
				return
			}
			_, _ = br.Discard(5 + n)
			s.relayTo(c, br, "obfs", setup.Host, setup.Port, setup.Hello)
			return
		}
	}
}

func (s *Server) remember(blob []byte, ts int64, transport string, remote net.Addr) bool {
	// Timestamp validation uses whole seconds and includes the boundary second.
	validUntil := time.Unix(ts, 0).Add(wire.MaxSkew + time.Second)
	switch s.replay.seen(blob, validUntil) {
	case replayFresh:
		return true
	case replayDuplicate:
		s.log.Debug("replayed setup rejected", "transport", transport, "remote", remote)
	case replayCapacity:
		s.log.Warn("replay cache full; rejecting setup", "transport", transport, "remote", remote)
	case replayExpired:
		s.log.Debug("expired setup rejected", "transport", transport, "remote", remote)
	}
	return false
}

func (s *Server) handleFull(c net.Conn, br *bufio.Reader) {
	tc := tls.Server(&bufferedConn{Conn: c, r: br}, s.tls)
	_ = tc.SetDeadline(time.Now().Add(s.cfg.Timeout))
	if err := tc.Handshake(); err != nil {
		s.log.Debug("full handshake failed", "remote", c.RemoteAddr(), "err", err)
		return
	}

	app := bufio.NewReader(tc)
	for {
		req, err := cover.ReadRequest(app)
		if err != nil {
			s.log.Debug("bad cover request", "remote", c.RemoteAddr(), "err", err)
			return
		}
		if err := cover.Response(tc, req); err != nil {
			return
		}
		if req.Close {
			return
		}
		next, err := app.Peek(len(wire.Magic))
		if err != nil {
			return
		}
		if string(next) == wire.Magic {
			break
		}
	}

	blob, err := wire.ReadSetupBlob(app)
	if err != nil {
		s.log.Debug("bad full setup", "remote", c.RemoteAddr(), "err", err)
		return
	}
	var setup *wire.Setup
	for _, ks := range s.keys {
		if got, err := wire.Open(ks.full, blob); err == nil && (got.Mode == wire.ModeFull || got.Mode == wire.ModeUDP) {
			setup = got
			break
		}
	}
	if setup == nil || !s.remember(blob, setup.TS, "full", c.RemoteAddr()) {
		return
	}

	if setup.Mode == wire.ModeUDP {
		s.handleUDP(tc, app, setup.Host, setup.Port)
		return
	}
	target, err := s.connect(setup.Host, setup.Port)
	if err != nil {
		s.log.Warn("dial target failed", "transport", "full", "target", net.JoinHostPort(setup.Host, strconv.Itoa(setup.Port)), "err", err)
		return
	}
	defer target.Close()
	if err := wire.WriteReady(tc); err != nil {
		return
	}
	_ = tc.SetDeadline(time.Time{})
	s.log.Debug("tunnel", "transport", "full", "target", net.JoinHostPort(setup.Host, strconv.Itoa(setup.Port)))
	relay.Pipe(tc, app, target)
}

func (s *Server) handleUDP(c net.Conn, r io.Reader, host string, port int) {
	addr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return
	}
	target, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return
	}
	defer target.Close()
	if err := wire.WriteReady(c); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	s.log.Debug("udp tunnel", "target", addr.String())

	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			n, err := target.Read(buf)
			if err != nil {
				return
			}
			if err := udp.Write(c, buf[:n]); err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			b, err := udp.Read(r)
			if err != nil {
				return
			}
			if _, err := target.Write(b); err != nil {
				return
			}
		}
	}()
	<-done
	// Unblock and join the other direction before returning.
	_ = target.Close()
	_ = c.Close()
	<-done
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
	relay.Pipe(c, br, target)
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
	relay.Pipe(c, br, t)
}

func (s *Server) connect(host string, port int) (net.Conn, error) {
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("ttc-server: bad target %q:%d", host, port)
	}
	d := net.Dialer{Timeout: s.cfg.Timeout}
	return d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
}

// bufferedConn feeds buffered bytes peeked by the classifier into tls.Server.
// It deliberately does not expose CloseWrite: relay sees the *tls.Conn and
// sends close_notify itself.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }
