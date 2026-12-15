package udp

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := []byte("hello udp")
	if err := Write(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := Read(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestTooLarge(t *testing.T) {
	if err := Write(&bytes.Buffer{}, make([]byte, maxDatagram+1)); err == nil {
		t.Fatal("oversized datagram accepted")
	}
}
