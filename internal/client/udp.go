package client

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xywf221/ttc/internal/udp"
	"github.com/xywf221/ttc/internal/wire"
)

const (
	maxUDPTunnels      = 128
	udpTunnelIdleLimit = 2 * time.Minute
	udpTunnelSweep     = 30 * time.Second
)

type udpTunnel struct {
	conn         net.Conn
	writeTimeout time.Duration
	to           atomic.Pointer[net.UDPAddr]
	host         string
	port         int
	lastUsed     atomic.Int64
	done         chan struct{}
}

func (t *udpTunnel) touch() {
	t.lastUsed.Store(time.Now().UnixNano())
}

func (t *udpTunnel) idle(now time.Time) bool {
	last := t.lastUsed.Load()
	return last == 0 || now.Sub(time.Unix(0, last)) >= udpTunnelIdleLimit
}

func (t *udpTunnel) isDone() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

func (t *udpTunnel) send(b []byte) error {
	if t.writeTimeout > 0 {
		_ = t.conn.SetWriteDeadline(time.Now().Add(t.writeTimeout))
	}
	if err := udp.Write(t.conn, b); err != nil {
		return err
	}
	t.touch()
	return nil
}

func (p *Proxy) openUDPTunnel(host string, port int) (*udpTunnel, error) {
	conn, err := p.startTunnel(wire.ModeUDP, host, port)
	if err != nil {
		return nil, err
	}
	t := &udpTunnel{conn: conn, writeTimeout: p.cfg.Timeout, host: host, port: port, done: make(chan struct{})}
	t.touch()
	return t, nil
}

// parseSOCKSUDP parses an RFC 1928 UDP request: RSV(2), FRAG, ATYP, address,
// port, payload. Fragmentation is not supported and is rejected.
func parseSOCKSUDP(b []byte) (string, int, []byte, error) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 {
		return "", 0, nil, errors.New("bad udp reserved field")
	}
	if b[2] != 0 {
		return "", 0, nil, errors.New("fragmented udp request unsupported")
	}

	var host string
	var n int
	switch b[3] {
	case 1:
		if len(b) < 10 {
			return "", 0, nil, errors.New("short ipv4 udp request")
		}
		host = net.IP(b[4:8]).String()
		n = 8
	case 3:
		if len(b) < 5 {
			return "", 0, nil, errors.New("short domain udp request")
		}
		l := int(b[4])
		if l == 0 || len(b) < 5+l+2 {
			return "", 0, nil, errors.New("bad domain udp request length")
		}
		host = string(b[5 : 5+l])
		n = 5 + l
	case 4:
		if len(b) < 22 {
			return "", 0, nil, errors.New("short ipv6 udp request")
		}
		host = net.IP(b[4:20]).String()
		n = 20
	default:
		return "", 0, nil, errors.New("bad udp atyp")
	}
	port := int(binary.BigEndian.Uint16(b[n : n+2]))
	if port == 0 {
		return "", 0, nil, errors.New("zero udp target port")
	}
	return host, port, b[n+2:], nil
}

// socksUDPHeader encodes the RFC 1928 UDP response prefix plus its source
// address. This differs from the TCP UDP-ASSOCIATE reply.
func socksUDPHeader(host string, port int) []byte {
	b := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append(b, 1)
			b = append(b, v4...)
		} else {
			b = append(b, 4)
			b = append(b, ip.To16()...)
		}
	} else {
		h := []byte(host)
		b = append(b, 3, byte(len(h)))
		b = append(b, h...)
	}
	return append(b, byte(port>>8), byte(port))
}

func socksUDPAssociateReply(addr *net.UDPAddr) []byte {
	b := []byte{5, 0, 0}
	if addr == nil || addr.IP == nil {
		b = append(b, 1, 0, 0, 0, 0)
	} else if v4 := addr.IP.To4(); v4 != nil {
		b = append(b, 1)
		b = append(b, v4...)
	} else {
		b = append(b, 4)
		b = append(b, addr.IP.To16()...)
	}
	port := 0
	if addr != nil {
		port = addr.Port
	}
	return append(b, byte(port>>8), byte(port))
}

// handleSOCKSUDP implements SOCKS5 UDP ASSOCIATE over TTC full tunnels. The
// association is tied to the TCP peer, capped at maxUDPTunnels destinations,
// and remains alive until the TCP control connection closes.
func (p *Proxy) handleSOCKSUDP(c net.Conn) {
	p.log.Debug("udp associate start", "remote", c.RemoteAddr())

	localIP := net.IP(nil)
	if local, ok := c.LocalAddr().(*net.TCPAddr); ok && !local.IP.IsUnspecified() {
		localIP = local.IP
	}
	ul, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP})
	if err != nil {
		p.log.Debug("udp listen failed", "err", err)
		return
	}
	defer ul.Close()
	if _, err := c.Write(socksUDPAssociateReply(ul.LocalAddr().(*net.UDPAddr))); err != nil {
		return
	}

	peerIP := net.IP(nil)
	if peer, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		peerIP = peer.IP
	}

	var mu sync.Mutex
	closed := false
	tunnels := make(map[string]*udpTunnel)
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = ul.Close()
			mu.Lock()
			closed = true
			for key, t := range tunnels {
				delete(tunnels, key)
				_ = t.conn.Close()
			}
			mu.Unlock()
		})
	}

	stopSweep := make(chan struct{})
	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		ticker := time.NewTicker(udpTunnelSweep)
		defer ticker.Stop()
		for {
			select {
			case now := <-ticker.C:
				mu.Lock()
				for key, t := range tunnels {
					if t.idle(now) || t.isDone() {
						delete(tunnels, key)
						_ = t.conn.Close()
					}
				}
				mu.Unlock()
			case <-stopSweep:
				return
			}
		}
	}()
	defer func() {
		close(stopSweep)
		cleanup()
		<-sweepDone
	}()

	go func() {
		buf := make([]byte, 65535)
		var udpPeer *net.UDPAddr
		for {
			n, remote, err := ul.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if peerIP != nil && !remote.IP.Equal(peerIP) {
				continue
			}
			host, dport, data, err := parseSOCKSUDP(buf[:n])
			if err != nil {
				continue
			}
			if udpPeer == nil {
				udpPeer = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone}
			} else if remote.Port != udpPeer.Port || !remote.IP.Equal(udpPeer.IP) {
				continue
			}
			key := net.JoinHostPort(host, strconv.Itoa(dport))
			p.log.Debug("udp request", "target", key, "len", len(data))

			mu.Lock()
			if closed {
				mu.Unlock()
				return
			}
			t := tunnels[key]
			if t != nil && t.isDone() {
				delete(tunnels, key)
				_ = t.conn.Close()
				t = nil
			}
			var openErr error
			if t == nil {
				if len(tunnels) >= maxUDPTunnels {
					mu.Unlock()
					continue
				}
				t, openErr = p.openUDPTunnel(host, dport)
				if openErr == nil {
					tunnels[key] = t
					go p.readUDPReplies(t, ul)
				}
			}
			if t != nil {
				t.to.Store(&net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port, Zone: remote.Zone})
			}
			mu.Unlock()
			if openErr != nil || t == nil {
				continue
			}
			if err := t.send(data); err != nil {
				mu.Lock()
				if tunnels[key] == t {
					delete(tunnels, key)
					_ = t.conn.Close()
				}
				mu.Unlock()
			}
		}
	}()

	_, _ = io.Copy(io.Discard, c)
}

func (p *Proxy) readUDPReplies(t *udpTunnel, ul *net.UDPConn) {
	defer close(t.done)
	defer t.conn.Close()
	for {
		b, err := udp.Read(t.conn)
		if err != nil {
			return
		}
		t.touch()
		p.log.Debug("udp response", "target", net.JoinHostPort(t.host, strconv.Itoa(t.port)), "len", len(b))
		pkt := append(socksUDPHeader(t.host, t.port), b...)
		to := t.to.Load()
		if to != nil {
			_, _ = ul.WriteToUDP(pkt, to)
		}
	}
}
