package hello

import (
	"bytes"
	"testing"
)

func alpnExt(protos ...string) Extension {
	var list []byte
	for _, p := range protos {
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	data := append([]byte{byte(len(list) >> 8), byte(len(list))}, list...)
	return Extension{Type: ExtALPN, Data: data}
}

func makeHello(t *testing.T, sni string) []byte {
	t.Helper()
	ch := &ClientHello{
		RecordVersion: 0x0301,
		Version:       0x0303,
		SessionID:     bytes.Repeat([]byte{7}, 32),
		CipherSuites:  []byte{0x13, 0x01, 0x13, 0x02},
		Compression:   []byte{0},
		Extensions:    []Extension{alpnExt("h2", "http/1.1")},
	}
	ch.Random[0] = 42
	if sni != "" {
		if err := ch.SetSNI(sni); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestParseRoundTrip(t *testing.T) {
	rec := makeHello(t, "a.example")
	ch, err := ParseRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if ch.SNI != "a.example" {
		t.Fatalf("sni = %q", ch.SNI)
	}
	if len(ch.Extensions) != 2 {
		t.Fatalf("extensions = %d", len(ch.Extensions))
	}
	out, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, rec) {
		t.Fatal("rebuild is not byte-identical")
	}
}

func TestSetSNI(t *testing.T) {
	rec := makeHello(t, "a.example")
	ch, err := ParseRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	cp := ch.Clone()
	if err := cp.SetSNI("mask.example"); err != nil {
		t.Fatal(err)
	}
	out, err := cp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseRecord(out)
	if err != nil {
		t.Fatal(err)
	}
	if got.SNI != "mask.example" {
		t.Fatalf("sni = %q", got.SNI)
	}
	if !bytes.Equal(got.Extensions[1].Data, ch.Extensions[1].Data) {
		t.Fatal("non-SNI extension was altered")
	}
	if ch.SNI != "a.example" {
		t.Fatal("clone mutated the original")
	}
}

func TestRestoreSNI(t *testing.T) {
	rec := makeHello(t, "a.example")
	ch, err := ParseRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !ch.HasExtensionBlock() {
		t.Fatal("extension block missing")
	}

	// Simulate the client: replace the SNI with a longer name.
	cp := ch.Clone()
	if err := cp.SetSNI("0123456789abcdef0123456789abcdef.mask.example"); err != nil {
		t.Fatal(err)
	}
	mod, err := cp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRecord(mod)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate the server: put the original SNI back.
	back, err := parsed.RestoreSNI("a.example", false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, rec) {
		t.Fatal("restored record is not byte-identical")
	}
}

func TestRestoreWithoutExtensionBlock(t *testing.T) {
	ch := &ClientHello{
		RecordVersion: 0x0301,
		Version:       0x0303,
		SessionID:     bytes.Repeat([]byte{2}, 32),
		CipherSuites:  []byte{0x13, 0x01},
		Compression:   []byte{0},
	}
	rec, err := ch.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	orig, err := ParseRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if orig.HasExtensionBlock() {
		t.Fatal("unexpected extension block")
	}

	cp := orig.Clone()
	if err := cp.SetSNI("token.mask.example"); err != nil {
		t.Fatal(err)
	}
	mod, err := cp.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRecord(mod)
	if err != nil {
		t.Fatal(err)
	}
	back, err := parsed.RestoreSNI("", true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, rec) {
		t.Fatal("restored record is not byte-identical")
	}
	if parsed, _ := ParseRecord(back); parsed.HasExtensionBlock() {
		t.Fatal("empty extension block was not dropped")
	}
}

func TestRejectGarbage(t *testing.T) {
	rec := makeHello(t, "a.example")
	bad := append([]byte(nil), rec...)
	bad[5] = 0 // handshake body no longer starts with ClientHello
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := ParseRecord([]byte{22, 3, 1, 0, 0}); err == nil {
		t.Fatal("empty record accepted")
	}
}
