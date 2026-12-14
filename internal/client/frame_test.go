package client

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xywf221/ttc/internal/hello"
	"github.com/xywf221/ttc/internal/wire"
)

func frameProxy(t *testing.T) *Proxy {
	t.Helper()
	p, err := New(Config{
		Server:     "127.0.0.1:443",
		Password:   "secret",
		Mode:       "auto",
		TLSMode:    "sni",
		MaskDomain: "mask.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func frameHello(t *testing.T) ([]byte, *hello.ClientHello) {
	t.Helper()
	ch := &hello.ClientHello{
		RecordVersion: 0x0301,
		Version:       0x0303,
		SessionID:     bytes.Repeat([]byte{1}, 32),
		CipherSuites:  []byte{0x13, 0x01},
		Compression:   []byte{0},
	}
	if err := ch.SetSNI("real.example"); err != nil {
		t.Fatal(err)
	}
	rec, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := hello.ParseRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	return rec, parsed
}

func TestBuildSNIFrame(t *testing.T) {
	p := frameProxy(t)
	rec, ch := frameHello(t)
	extCount := len(ch.Extensions)

	out, err := p.buildSNI(rec, ch, "target.example", 8443)
	if err != nil {
		t.Fatal(err)
	}
	if ch.SNI != "real.example" {
		t.Fatal("buildSNI mutated the parsed hello")
	}

	mod, err := hello.ParseRecord(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(mod.SNI, ".mask.example") {
		t.Fatalf("visible sni = %q", mod.SNI)
	}
	if strings.Contains(mod.SNI, "real.example") {
		t.Fatal("real sni leaked into the visible name")
	}
	if len(mod.Extensions) != extCount {
		t.Fatalf("extension count changed: %d -> %d", extCount, len(mod.Extensions))
	}

	user, tokenName, err := wire.SplitSNIName(mod.SNI, "mask.example")
	if err != nil {
		t.Fatal(err)
	}
	if user != "default" {
		t.Fatalf("user = %q", user)
	}
	tok, err := wire.OpenSNIName(p.key, tokenName, "mask.example")
	if err != nil {
		t.Fatal(err)
	}
	if tok.Host != "target.example" || tok.Port != 8443 || tok.SNI != "real.example" {
		t.Fatalf("token = %+v", tok)
	}
	back, err := mod.RestoreSNI(tok.SNI, tok.NoExtBlock)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, rec) {
		t.Fatal("restored ClientHello is not byte-identical")
	}
}

func TestBuildSNIWithoutExtensions(t *testing.T) {
	p := frameProxy(t)
	ch := &hello.ClientHello{
		RecordVersion: 0x0301,
		Version:       0x0303,
		SessionID:     bytes.Repeat([]byte{3}, 32),
		CipherSuites:  []byte{0x13, 0x01},
		Compression:   []byte{0},
	}
	rec, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := hello.ParseRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.buildSNI(rec, parsed, "target.example", 443)
	if err != nil {
		t.Fatal(err)
	}
	mod, err := hello.ParseRecord(out)
	if err != nil {
		t.Fatal(err)
	}
	user, tokenName, err := wire.SplitSNIName(mod.SNI, "mask.example")
	if err != nil {
		t.Fatal(err)
	}
	if user != "default" {
		t.Fatalf("user = %q", user)
	}
	tok, err := wire.OpenSNIName(p.key, tokenName, "mask.example")
	if err != nil {
		t.Fatal(err)
	}
	if tok.SNI != "" || !tok.NoExtBlock {
		t.Fatalf("token flags = %+v", tok)
	}
	back, err := mod.RestoreSNI("", true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, rec) {
		t.Fatal("restored ClientHello is not byte-identical")
	}
}

func TestBuildObfsFrame(t *testing.T) {
	p := frameProxy(t)
	rec, _ := frameHello(t)

	out, err := p.buildObfs(rec, "target.example", 8443)
	if err != nil {
		t.Fatal(err)
	}
	if out[5] != 0 {
		t.Fatalf("obfs marker = %d", out[5])
	}
	if _, err := hello.ParseRecord(out); err == nil {
		t.Fatal("obfs frame parses as a ClientHello")
	}
	user, blob, err := wire.CutUserPrefix(out[6:])
	if err != nil {
		t.Fatal(err)
	}
	if user != "default" {
		t.Fatalf("user = %q", user)
	}
	setup, err := wire.Open(p.key, blob)
	if err != nil {
		t.Fatal(err)
	}
	if setup.Mode != wire.ModeObfs || setup.Host != "target.example" || setup.Port != 8443 {
		t.Fatalf("setup = %+v", setup)
	}
	if !bytes.Equal(setup.Hello, rec) {
		t.Fatal("original ClientHello was not preserved exactly")
	}
}
