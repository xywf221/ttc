// Package wire defines the TTC setup block: who the client is, where the
// stream should go, and the original ClientHello used by obfs.
package wire

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/xywf221/ttc/internal/psk"
)

const (
	// Magic marks the start of a setup block.
	Magic = "TTC1"
	// FullALPN is the ALPN advertised by the full transport. It is an
	// ordinary http/1.1 so the outer handshake does not look distinctive.
	FullALPN = "http/1.1"

	// ModeObfs: the original ClientHello is sealed as the body of a bogus
	// handshake record.
	ModeObfs = 2
	// ModeFull: everything, including the payload, is wrapped in real TLS.
	ModeFull = 3

	// MaxSkew is the accepted clock difference for setup blocks.
	MaxSkew = 300 * time.Second

	maxSetup = 0xffff
)

// Setup is the authenticated header sent before the payload.
type Setup struct {
	Mode  byte
	Flags byte
	Host  string
	Port  int
	TS    int64
	Hello []byte
}

// Marshal encodes the setup block.
func (s *Setup) Marshal() ([]byte, error) {
	addr, err := encodeAddr(s.Host, s.Port)
	if err != nil {
		return nil, err
	}
	if len(s.Hello) > 0xffffff {
		return nil, errors.New("ttc/wire: hello too large")
	}
	out := make([]byte, 0, 6+len(addr)+8+3+len(s.Hello))
	out = append(out, Magic...)
	out = append(out, s.Mode, s.Flags)
	out = append(out, addr...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(s.TS))
	out = append(out, ts[:]...)
	out = append(out, byte(len(s.Hello)>>16), byte(len(s.Hello)>>8), byte(len(s.Hello)))
	out = append(out, s.Hello...)
	return out, nil
}

// Parse decodes a setup block.
func Parse(b []byte) (*Setup, error) {
	if len(b) < 6 || string(b[:4]) != Magic {
		return nil, errors.New("ttc/wire: bad magic")
	}
	s := &Setup{Mode: b[4], Flags: b[5]}
	host, port, n, err := decodeAddr(b[6:])
	if err != nil {
		return nil, err
	}
	s.Host, s.Port = host, port
	p := b[6+n:]
	if len(p) < 11 {
		return nil, errors.New("ttc/wire: short setup")
	}
	s.TS = int64(binary.BigEndian.Uint64(p[:8]))
	p = p[8:]
	hl := int(p[0])<<16 | int(p[1])<<8 | int(p[2])
	p = p[3:]
	if hl != len(p) {
		return nil, errors.New("ttc/wire: bad hello length")
	}
	s.Hello = append([]byte(nil), p...)
	return s, nil
}

// Valid checks the setup timestamp.
func (s *Setup) Valid(now time.Time) bool {
	d := now.Unix() - s.TS
	if d < 0 {
		d = -d
	}
	return d <= int64(MaxSkew/time.Second)
}

// Seal marshals and encrypts a setup block.
func Seal(k *psk.Key, s *Setup) ([]byte, error) {
	b, err := s.Marshal()
	if err != nil {
		return nil, err
	}
	return k.Seal(b), nil
}

// Open decrypts, parses and time-checks a setup block.
func Open(k *psk.Key, blob []byte) (*Setup, error) {
	plain, err := k.Open(blob)
	if err != nil {
		return nil, err
	}
	s, err := Parse(plain)
	if err != nil {
		return nil, err
	}
	if !s.Valid(time.Now()) {
		return nil, errors.New("ttc/wire: stale setup block")
	}
	return s, nil
}

// WriteSetup writes a length-prefixed setup block (used by ModeFull).
func WriteSetup(w io.Writer, k *psk.Key, s *Setup) error {
	blob, err := Seal(k, s)
	if err != nil {
		return err
	}
	if len(blob) == 0 || len(blob) > maxSetup {
		return errors.New("ttc/wire: setup block too large")
	}
	hdr := make([]byte, 6)
	copy(hdr, Magic)
	binary.BigEndian.PutUint16(hdr[4:], uint16(len(blob)))
	if _, err := w.Write(append(hdr, blob...)); err != nil {
		return err
	}
	return nil
}

// ReadSetup reads a setup block written by WriteSetup.
func ReadSetup(r io.Reader, k *psk.Key) (*Setup, error) {
	hdr := make([]byte, 6)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if string(hdr[:4]) != Magic {
		return nil, errors.New("ttc/wire: bad magic")
	}
	n := int(binary.BigEndian.Uint16(hdr[4:]))
	if n == 0 || n > maxSetup {
		return nil, errors.New("ttc/wire: bad setup length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return Open(k, buf)
}

func encodeAddr(host string, port int) ([]byte, error) {
	if host == "" || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("ttc/wire: bad address %q:%d", host, port)
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 1)
			out = append(out, v4...)
		} else {
			out = append(out, 4)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("ttc/wire: host name too long")
		}
		out = append(out, 3, byte(len(host)))
		out = append(out, host...)
	}
	out = append(out, byte(port>>8), byte(port))
	return out, nil
}

func decodeAddr(b []byte) (string, int, int, error) {
	if len(b) < 1 {
		return "", 0, 0, errors.New("ttc/wire: bad address")
	}
	var host string
	var n int
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return "", 0, 0, errors.New("ttc/wire: short IPv4")
		}
		host = net.IP(b[1:5]).String()
		n = 5
	case 4:
		if len(b) < 19 {
			return "", 0, 0, errors.New("ttc/wire: short IPv6")
		}
		host = net.IP(b[1:17]).String()
		n = 17
	case 3:
		if len(b) < 2 {
			return "", 0, 0, errors.New("ttc/wire: short host")
		}
		l := int(b[1])
		if l == 0 || len(b) < 2+l+2 {
			return "", 0, 0, errors.New("ttc/wire: bad host length")
		}
		host = string(b[2 : 2+l])
		n = 2 + l
	default:
		return "", 0, 0, errors.New("ttc/wire: unknown address type")
	}
	if len(b) < n+2 {
		return "", 0, 0, errors.New("ttc/wire: short port")
	}
	port := int(binary.BigEndian.Uint16(b[n : n+2]))
	if port == 0 {
		return "", 0, 0, errors.New("ttc/wire: zero port")
	}
	return host, port, n + 2, nil
}

const (
	sniFlagNoExtBlock = 1
	sniMaxName        = 253
)

// b32 is lower-case base32 without padding: DNS-label safe and case
// insensitive once normalised.
var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// SNIToken is the compact replacement for the old full-ClientHello
// extension. It carries just the routing information and the original SNI.
type SNIToken struct {
	Host       string
	Port       int
	TS         int64
	SNI        string // original SNI, empty when the hello had none
	NoExtBlock bool   // original hello had no extensions block at all
}

// Valid checks the token timestamp.
func (t *SNIToken) Valid(now time.Time) bool {
	d := now.Unix() - t.TS
	if d < 0 {
		d = -d
	}
	return d <= int64(MaxSkew/time.Second)
}

func (t *SNIToken) marshal() ([]byte, error) {
	addr, err := encodeAddr(t.Host, t.Port)
	if err != nil {
		return nil, err
	}
	if len(t.SNI) > 255 {
		return nil, errors.New("ttc/wire: original SNI too long")
	}
	flags := byte(0)
	if t.NoExtBlock {
		flags |= sniFlagNoExtBlock
	}
	out := make([]byte, 0, 3+len(addr)+8+1+len(t.SNI))
	out = append(out, 'T', 'c', flags)
	out = append(out, addr...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(t.TS))
	out = append(out, ts[:]...)
	out = append(out, byte(len(t.SNI)))
	out = append(out, t.SNI...)
	return out, nil
}

func parseSNIToken(b []byte) (*SNIToken, error) {
	if len(b) < 3 || b[0] != 'T' || b[1] != 'c' {
		return nil, errors.New("ttc/wire: bad sni token")
	}
	t := &SNIToken{NoExtBlock: b[2]&sniFlagNoExtBlock != 0}
	host, port, n, err := decodeAddr(b[3:])
	if err != nil {
		return nil, err
	}
	t.Host, t.Port = host, port
	p := b[3+n:]
	if len(p) < 9 {
		return nil, errors.New("ttc/wire: short sni token")
	}
	t.TS = int64(binary.BigEndian.Uint64(p[:8]))
	l := int(p[8])
	if len(p) != 9+l {
		return nil, errors.New("ttc/wire: bad sni length")
	}
	t.SNI = string(p[9:])
	return t, nil
}

// BuildSNIName encodes t and places it in front of mask, e.g.
// "<b32>.<b32>.www.example.com". The result is a valid DNS name no longer
// than 253 bytes, with every label at most 63 bytes.
func BuildSNIName(k *psk.Key, t *SNIToken, mask string) (string, error) {
	mask = normalizeMask(mask)
	if mask == "" {
		return "", errors.New("ttc/wire: empty mask domain")
	}
	plain, err := t.marshal()
	if err != nil {
		return "", err
	}
	var labels []string
	enc := b32.EncodeToString(k.Seal(plain))
	for len(enc) > 63 {
		labels = append(labels, enc[:63])
		enc = enc[63:]
	}
	if enc != "" {
		labels = append(labels, enc)
	}
	name := strings.Join(labels, ".") + "." + mask
	if len(name) > sniMaxName {
		return "", fmt.Errorf("ttc/wire: SNI token too long (%d bytes)", len(name))
	}
	return name, nil
}

// OpenSNIName validates and decodes a token name produced by BuildSNIName.
func OpenSNIName(k *psk.Key, name, mask string) (*SNIToken, error) {
	mask = normalizeMask(mask)
	if mask == "" {
		return nil, errors.New("ttc/wire: empty mask domain")
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	suffix := "." + mask
	if !strings.HasSuffix(name, suffix) || len(name) == len(suffix) {
		return nil, errors.New("ttc/wire: not a ttc sni name")
	}
	mid := name[:len(name)-len(suffix)]
	var enc strings.Builder
	for _, label := range strings.Split(mid, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("ttc/wire: bad sni token label")
		}
		enc.WriteString(label)
	}
	raw, err := b32.DecodeString(enc.String())
	if err != nil {
		return nil, err
	}
	plain, err := k.Open(raw)
	if err != nil {
		return nil, err
	}
	t, err := parseSNIToken(plain)
	if err != nil {
		return nil, err
	}
	if !t.Valid(time.Now()) {
		return nil, errors.New("ttc/wire: stale sni token")
	}
	return t, nil
}

func normalizeMask(mask string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(mask)), ".")
}
