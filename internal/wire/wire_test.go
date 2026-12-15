package wire

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/xywf221/ttc/internal/psk"
)

func TestSetupRoundTrip(t *testing.T) {
	key, err := psk.DeriveSub("secret", psk.InfoFull)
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
	a, _ := psk.DeriveSub("secret", psk.InfoFull)
	b, _ := psk.DeriveSub("other", psk.InfoFull)
	blob, err := Seal(a, &Setup{Mode: ModeObfs, Host: "example.com", Port: 443, TS: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(b, blob); err == nil {
		t.Fatal("wrong key accepted")
	}
}

func TestStaleSetup(t *testing.T) {
	key, _ := psk.DeriveSub("secret", psk.InfoFull)
	blob, _ := Seal(key, &Setup{Mode: ModeFull, Host: "example.com", Port: 443, TS: time.Now().Add(-time.Hour).Unix()})
	if _, err := Open(key, blob); err == nil {
		t.Fatal("stale setup accepted")
	}
}

func TestWriteSetupBlob(t *testing.T) {
	key, _ := psk.DeriveSub("secret", psk.InfoFull)
	var buf bytes.Buffer
	if err := WriteSetup(&buf, key, &Setup{Mode: ModeFull, Host: "example.com", Port: 443, TS: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	blob, err := ReadSetupBlob(&buf)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(key, blob)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != "example.com" || got.Mode != ModeFull {
		t.Fatalf("got %+v", got)
	}
}

func TestReadyAcknowledgement(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteReady(&buf); err != nil {
		t.Fatal(err)
	}
	if err := ReadReady(&buf); err != nil {
		t.Fatal(err)
	}
	if err := ReadReady(bytes.NewReader([]byte("bad"))); err == nil {
		t.Fatal("invalid acknowledgement accepted")
	}
}

func TestSNINameRoundTrip(t *testing.T) {
	key, _ := psk.DeriveSub("secret", psk.InfoSNI)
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

func TestSNIReplayIDIsIndependentOfMask(t *testing.T) {
	key, _ := psk.DeriveSub("secret", psk.InfoSNI)
	name, err := BuildSNIName(key, &SNIToken{
		Host: "target.example",
		Port: 443,
		TS:   time.Now().Unix(),
	}, "one.example")
	if err != nil {
		t.Fatal(err)
	}
	rewrapped := strings.TrimSuffix(name, ".one.example") + ".two.example"
	first, err := OpenSNIName(key, name, "one.example")
	if err != nil {
		t.Fatal(err)
	}
	second, err := OpenSNIName(key, rewrapped, "two.example")
	if err != nil {
		t.Fatal(err)
	}
	if first.ReplayID != second.ReplayID {
		t.Fatal("re-wrapped SNI token received a different replay identity")
	}
}

func TestSNINameCaseInsensitive(t *testing.T) {
	key, _ := psk.DeriveSub("secret", psk.InfoSNI)
	name, err := BuildSNIName(key, &SNIToken{Host: "1.2.3.4", Port: 443, TS: time.Now().Unix()}, "www.Mask.Test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSNIName(key, strings.ToUpper(name), "WWW.MASK.TEST"); err != nil {
		t.Fatal(err)
	}
}

func TestSNINameRejects(t *testing.T) {
	key, _ := psk.DeriveSub("secret", psk.InfoSNI)
	name, err := BuildSNIName(key, &SNIToken{Host: "1.2.3.4", Port: 443, TS: time.Now().Unix(), SNI: "a.example"}, "www.mask.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSNIName(key, name, "other.example"); err == nil {
		t.Fatal("wrong mask accepted")
	}
	other, _ := psk.DeriveSub("other", psk.InfoSNI)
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

func TestTimestampBoundaries(t *testing.T) {
	now := time.Unix(1000, 0)
	skew := int64(MaxSkew / time.Second)
	for _, tc := range []struct {
		ts   int64
		want bool
	}{
		{now.Unix(), true},
		{now.Unix() - skew, true},
		{now.Unix() + skew, true},
		{now.Unix() - skew - 1, false},
		{now.Unix() + skew + 1, false},
		{-1 << 63, false},
		{1<<63 - 1, false},
	} {
		setup := &Setup{TS: tc.ts}
		token := &SNIToken{TS: tc.ts}
		if setup.Valid(now) != tc.want || token.Valid(now) != tc.want {
			t.Fatalf("timestamp %d: setup=%v token=%v want=%v", tc.ts, setup.Valid(now), token.Valid(now), tc.want)
		}
	}
}
