package psk

import (
	"bytes"
	"testing"
)

func TestDeriveSubLabels(t *testing.T) {
	a, err := DeriveSub("secret", InfoSNI)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DeriveSub("secret", InfoSNI)
	if err != nil {
		t.Fatal(err)
	}
	c, err := DeriveSub("secret", InfoObfs)
	if err != nil {
		t.Fatal(err)
	}
	d, err := DeriveSub("other", InfoSNI)
	if err != nil {
		t.Fatal(err)
	}
	blob := a.Seal([]byte("hello"))

	plain, err := b.Open(blob)
	if err != nil || !bytes.Equal(plain, []byte("hello")) {
		t.Fatalf("same label failed: %v %q", err, plain)
	}
	if _, err := c.Open(blob); err == nil {
		t.Fatal("different label accepted")
	}
	if _, err := d.Open(blob); err == nil {
		t.Fatal("different password accepted")
	}
}

func TestDeriveEmpty(t *testing.T) {
	if _, err := DeriveSub("", InfoSNI); err == nil {
		t.Fatal("empty password accepted")
	}
}
