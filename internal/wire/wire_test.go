package wire

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/xywf221/ttc/internal/psk"
)

func TestSetupRoundTrip(t *testing.T) {
	key, err := psk.Derive("secret")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.com", "127.0.0.1", "2001:db8::1"} {
		s := &Setup{
			Mode:  ModeObfs,
			Host:  host,
			Port:  8443,
			TS:    time.Now().Unix(),
			Hello: bytes.Repeat([]byte{1, 2, 3}, 100),
		}
		blob, err := Seal(key, s)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Open(key, blob)
		if err != nil {
			t.Fatal(err)
		}
		if got.Host != host || got.Port != 8443 || !bytes.Equal(got.Hello, s.Hello) {
			t.Fatalf("round trip mismatch for %s: %+v", host, got)
		}
	}
}

func TestWrongKey(t *testing.T) {
	a, _ := psk.Derive("secret")
	b, _ := psk.Derive("other")
	blob, err := Seal(a, &Setup{Mode: ModeObfs, Host: "example.com", Port: 443, TS: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(b, blob); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestStaleSetup(t *testing.T) {
	key, _ := psk.Derive("secret")
	blob, _ := Seal(key, &Setup{Mode: ModeFull, Host: "example.com", Port: 443, TS: time.Now().Add(-time.Hour).Unix()})
	if _, err := Open(key, blob); err == nil {
		t.Fatal("stale setup accepted")
	}
}

func TestReadWriteSetup(t *testing.T) {
	key, _ := psk.Derive("secret")
	var buf bytes.Buffer
	if err := WriteSetup(&buf, key, &Setup{Mode: ModeFull, Host: "example.com", Port: 443, TS: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSetup(&buf, key)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "example.com" || got.Mode != ModeFull {
		t.Fatalf("got %+v", got)
	}
}

func TestSNINameRoundTrip(t *testing.T) {
	key, _ := psk.Derive("secret")
	tok := &SNIToken{
		Host: "target.example",
		Port: 8443,
		TS:   time.Now().Unix(),
		SNI:  "real.example",
	}
	name, err := BuildSNIName(key, tok, "www.mask.test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(name, ".www.mask.test") {
		t.Fatalf("name = %q", name)
	}
	if len(name) > sniMaxName {
		t.Fatalf("name too long: %d", len(name))
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			t.Fatalf("bad label %q", label)
		}
	}
	got, err := OpenSNIName(key, name, "www.mask.test")
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != tok.Host || got.Port != tok.Port || got.SNI != tok.SNI {
		t.Fatalf("got %+v", got)
	}
}

func TestSNINameCaseInsensitive(t *testing.T) {
	key, _ := psk.Derive("secret")
	name, err := BuildSNIName(key, &SNIToken{Host: "1.2.3.4", Port: 443, TS: time.Now().Unix()}, "www.Mask.Test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSNIName(key, strings.ToUpper(name), "WWW.MASK.TEST"); err != nil {
		t.Fatal(err)
	}
}

func TestSNINameRejects(t *testing.T) {
	key, _ := psk.Derive("secret")
	name, err := BuildSNIName(key, &SNIToken{Host: "1.2.3.4", Port: 443, TS: time.Now().Unix(), SNI: "a.example"}, "www.mask.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSNIName(key, name, "other.example"); err == nil {
		t.Fatal("wrong mask accepted")
	}
	other, _ := psk.Derive("other")
	if _, err := OpenSNIName(other, name, "www.mask.test"); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := OpenSNIName(key, "plain.www.mask.test", "www.mask.test"); err == nil {
		t.Fatal("garbage token accepted")
	}

	long := &SNIToken{Host: "target.example", Port: 443, TS: time.Now().Unix(), SNI: strings.Repeat("a", 250)}
	if _, err := BuildSNIName(key, long, "www.mask.test"); err == nil {
		t.Fatal("oversized name accepted")
	}
}
