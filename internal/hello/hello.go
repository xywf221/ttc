// Package hello parses and rebuilds TLS ClientHello records.
//
// TTC only needs two things from a ClientHello: the SNI and the ability to
// rebuild the record after replacing the SNI and appending a private
// extension. The rebuild is length-exact: all other fields are copied
// verbatim from the original bytes.
package hello

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// RecordHandshake is the TLS record type for handshake messages.
	RecordHandshake = 22
	// MaxRecord is the maximum plaintext size of one TLS record.
	MaxRecord = 16384

	handshakeClientHello = 1

	// ExtServerName is the SNI extension.
	ExtServerName uint16 = 0
	// ExtALPN is the application-layer protocol negotiation extension.
	ExtALPN uint16 = 16
	// ExtSupportedVersions carries the versions a TLS 1.3-capable client
	// is willing to negotiate.
	ExtSupportedVersions uint16 = 43

	// TLS versions accepted by the camouflage transports.
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// Extension is one raw TLS extension.
type Extension struct {
	Type uint16
	Data []byte
}

// ClientHello is a parsed TLS ClientHello.
type ClientHello struct {
	RecordVersion uint16
	Version       uint16
	Random        [32]byte
	SessionID     []byte
	CipherSuites  []byte
	Compression   []byte
	Extensions    []Extension
	SNI           string
	ALPN          []string
	// SupportedVersions is the supported_versions list (TLS 1.2 and 1.3).
	SupportedVersions []uint16

	hasExtensions bool
}

// LooksTLS reports whether b starts like a TLS handshake record.
func LooksTLS(b []byte) bool {
	return len(b) >= 5 && b[0] == RecordHandshake && b[1] == 3 && b[2] >= 1 && b[2] <= 3
}

// ParseRecord parses a complete TLS record. b may be longer than the record;
// only the first record is inspected.
func ParseRecord(b []byte) (*ClientHello, error) {
	if len(b) < 5 {
		return nil, errors.New("ttc/hello: short record")
	}
	if b[0] != RecordHandshake || b[1] != 3 {
		return nil, errors.New("ttc/hello: not a handshake record")
	}
	n := int(b[3])<<8 | int(b[4])
	if n < 4 || n > MaxRecord {
		return nil, errors.New("ttc/hello: bad record length")
	}
	if len(b) < 5+n {
		return nil, errors.New("ttc/hello: truncated record")
	}
	rec := b[:5+n]
	body := rec[5:]

	if body[0] != handshakeClientHello {
		return nil, errors.New("ttc/hello: not a ClientHello")
	}
	hl := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if hl < 34 || 4+hl > len(body) {
		return nil, errors.New("ttc/hello: bad handshake length")
	}
	p := body[4 : 4+hl]

	c := &ClientHello{
		RecordVersion: uint16(rec[1])<<8 | uint16(rec[2]),
		Version:       binary.BigEndian.Uint16(p[0:2]),
	}
	copy(c.Random[:], p[2:34])
	p = p[34:]

	if len(p) < 1 {
		return nil, errors.New("ttc/hello: missing session id")
	}
	sidLen := int(p[0])
	p = p[1:]
	if len(p) < sidLen+2 {
		return nil, errors.New("ttc/hello: bad session id")
	}
	c.SessionID = clone(p[:sidLen])
	p = p[sidLen:]

	csLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if csLen == 0 || csLen%2 != 0 || len(p) < csLen+1 {
		return nil, errors.New("ttc/hello: bad cipher suites")
	}
	c.CipherSuites = clone(p[:csLen])
	p = p[csLen:]

	compLen := int(p[0])
	p = p[1:]
	if compLen == 0 || len(p) < compLen {
		return nil, errors.New("ttc/hello: bad compression methods")
	}
	c.Compression = clone(p[:compLen])
	p = p[compLen:]

	if len(p) == 0 {
		return c, nil
	}
	if len(p) < 2 {
		return nil, errors.New("ttc/hello: bad extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if extLen != len(p) {
		return nil, errors.New("ttc/hello: bad extensions block")
	}
	c.hasExtensions = true
	for len(p) > 0 {
		if len(p) < 4 {
			return nil, errors.New("ttc/hello: truncated extension")
		}
		t := binary.BigEndian.Uint16(p[:2])
		dl := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if len(p) < dl {
			return nil, errors.New("ttc/hello: truncated extension data")
		}
		c.Extensions = append(c.Extensions, Extension{Type: t, Data: clone(p[:dl])})
		p = p[dl:]
	}

	c.parseSNI()
	c.parseALPN()
	c.parseSupportedVersions()
	return c, nil
}

func (c *ClientHello) parseSNI() {
	for _, e := range c.Extensions {
		if e.Type != ExtServerName || len(e.Data) < 2 {
			continue
		}
		n := int(binary.BigEndian.Uint16(e.Data[:2]))
		p := e.Data[2:]
		if n > len(p) {
			return
		}
		p = p[:n]
		for len(p) >= 3 {
			typ := p[0]
			l := int(binary.BigEndian.Uint16(p[1:3]))
			p = p[3:]
			if l > len(p) {
				return
			}
			if typ == 0 {
				c.SNI = string(p[:l])
				return
			}
			p = p[l:]
		}
	}
}

func (c *ClientHello) parseALPN() {
	for _, e := range c.Extensions {
		if e.Type != ExtALPN || len(e.Data) < 2 {
			continue
		}
		n := int(binary.BigEndian.Uint16(e.Data[:2]))
		p := e.Data[2:]
		if n > len(p) {
			return
		}
		p = p[:n]
		for len(p) >= 1 {
			l := int(p[0])
			p = p[1:]
			if l > len(p) {
				return
			}
			c.ALPN = append(c.ALPN, string(p[:l]))
			p = p[l:]
		}
	}
}

func (c *ClientHello) parseSupportedVersions() {
	for _, e := range c.Extensions {
		if e.Type != ExtSupportedVersions || len(e.Data) < 1 {
			continue
		}
		n := int(e.Data[0])
		p := e.Data[1:]
		if n > len(p) {
			n = len(p)
		}
		for i := 0; i+1 < n; i += 2 {
			c.SupportedVersions = append(c.SupportedVersions, uint16(p[i])<<8|uint16(p[i+1]))
		}
		return
	}
}

// NegotiatedVersion is the version the client prefers: the first recognised
// supported_versions entry, or the legacy version field for older clients.
func (c *ClientHello) NegotiatedVersion() uint16 {
	for _, v := range c.SupportedVersions {
		switch v {
		case VersionTLS11, VersionTLS12, VersionTLS13:
			return v
		}
	}
	return c.Version
}

// SupportsCamouflage reports whether the stream is TLS 1.1, 1.2 or 1.3.
func (c *ClientHello) SupportsCamouflage() bool {
	switch c.NegotiatedVersion() {
	case VersionTLS11, VersionTLS12, VersionTLS13:
		return true
	}
	return false
}

// VersionName is a human-readable version label.
func (c *ClientHello) VersionName() string {
	switch c.NegotiatedVersion() {
	case 0x0301:
		return "TLS 1.0"
	case VersionTLS11:
		return "TLS 1.1"
	case VersionTLS12:
		return "TLS 1.2"
	case VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS 0x%04x", c.NegotiatedVersion())
	}
}

// Clone returns a deep copy.
func (c *ClientHello) Clone() *ClientHello {
	n := *c
	n.SessionID = clone(c.SessionID)
	n.CipherSuites = clone(c.CipherSuites)
	n.Compression = clone(c.Compression)
	n.ALPN = append([]string(nil), c.ALPN...)
	n.SupportedVersions = append([]uint16(nil), c.SupportedVersions...)
	n.Extensions = make([]Extension, len(c.Extensions))
	for i, e := range c.Extensions {
		n.Extensions[i] = Extension{Type: e.Type, Data: clone(e.Data)}
	}
	return &n
}

// HasExtensionBlock reports whether the record carries an extensions block.
// A ClientHello without any extensions omits the block entirely, and that
// distinction must survive a rewrite for the TLS transcript to stay valid.
func (c *ClientHello) HasExtensionBlock() bool { return c.hasExtensions }

// DropExtensionBlock removes an empty extensions block.
func (c *ClientHello) DropExtensionBlock() {
	if len(c.Extensions) == 0 {
		c.hasExtensions = false
	}
}

// RestoreSNI rebuilds the record with the given server_name. noExtBlock must
// be true when the original record had no extensions block at all. The result
// is byte-identical to the record the peer generated, which keeps the TLS
// handshake transcript intact.
func (c *ClientHello) RestoreSNI(sni string, noExtBlock bool) ([]byte, error) {
	cp := c.Clone()
	if err := cp.SetSNI(sni); err != nil {
		return nil, err
	}
	if sni == "" && noExtBlock {
		cp.DropExtensionBlock()
	}
	return cp.Marshal()
}

// SetSNI replaces (or inserts) the server_name extension.
func (c *ClientHello) SetSNI(name string) error {
	idx := -1
	for i, e := range c.Extensions {
		if e.Type == ExtServerName {
			idx = i
			break
		}
	}
	if name == "" {
		if idx >= 0 {
			c.Extensions = append(c.Extensions[:idx], c.Extensions[idx+1:]...)
		}
		c.SNI = ""
		return nil
	}
	data, err := encodeSNI(name)
	if err != nil {
		return err
	}
	if idx >= 0 {
		c.Extensions[idx].Data = data
	} else {
		c.Extensions = append([]Extension{{Type: ExtServerName, Data: data}}, c.Extensions...)
	}
	c.hasExtensions = true
	c.SNI = name
	return nil
}

func encodeSNI(name string) ([]byte, error) {
	if name == "" || len(name) > 255 {
		return nil, errors.New("ttc/hello: bad SNI")
	}
	list := 3 + len(name)
	out := make([]byte, 0, 2+list)
	out = append(out, byte(list>>8), byte(list))
	out = append(out, 0)
	out = append(out, byte(len(name)>>8), byte(len(name)))
	out = append(out, name...)
	return out, nil
}

// Marshal rebuilds the TLS record.
func (c *ClientHello) Marshal() ([]byte, error) {
	if len(c.SessionID) > 255 || len(c.CipherSuites) == 0 || len(c.CipherSuites)%2 != 0 ||
		len(c.CipherSuites) > 0xffff || len(c.Compression) == 0 || len(c.Compression) > 255 {
		return nil, errors.New("ttc/hello: invalid fields")
	}

	body := make([]byte, 0, 2+32+1+len(c.SessionID)+2+len(c.CipherSuites)+1+len(c.Compression)+2+64)
	body = append(body, byte(c.Version>>8), byte(c.Version))
	body = append(body, c.Random[:]...)
	body = append(body, byte(len(c.SessionID)))
	body = append(body, c.SessionID...)
	body = append(body, byte(len(c.CipherSuites)>>8), byte(len(c.CipherSuites)))
	body = append(body, c.CipherSuites...)
	body = append(body, byte(len(c.Compression)))
	body = append(body, c.Compression...)

	if c.hasExtensions || len(c.Extensions) > 0 {
		var exts []byte
		for _, e := range c.Extensions {
			if len(e.Data) > 0xffff {
				return nil, errors.New("ttc/hello: extension too large")
			}
			exts = append(exts, byte(e.Type>>8), byte(e.Type), byte(len(e.Data)>>8), byte(len(e.Data)))
			exts = append(exts, e.Data...)
		}
		if len(exts) > 0xffff {
			return nil, errors.New("ttc/hello: extensions too large")
		}
		body = append(body, byte(len(exts)>>8), byte(len(exts)))
		body = append(body, exts...)
	}

	if len(body) > 0xffffff {
		return nil, errors.New("ttc/hello: handshake too large")
	}
	hs := make([]byte, 4+len(body))
	hs[0] = handshakeClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	if len(hs) > MaxRecord {
		return nil, fmt.Errorf("ttc/hello: record too large (%d)", len(hs))
	}

	rec := make([]byte, 5+len(hs))
	rec[0] = RecordHandshake
	rec[1] = byte(c.RecordVersion >> 8)
	rec[2] = byte(c.RecordVersion)
	rec[3] = byte(len(hs) >> 8)
	rec[4] = byte(len(hs))
	copy(rec[5:], hs)
	return rec, nil
}

func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}
