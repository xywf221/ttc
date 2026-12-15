// Package udp provides length-prefixed datagram framing for the full tunnel.
package udp

import (
	"encoding/binary"
	"errors"
	"io"
)

const maxDatagram = 65535

// Read reads one length-prefixed datagram.
func Read(r io.Reader) ([]byte, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

// Write writes one length-prefixed datagram.
func Write(w io.Writer, b []byte) error {
	if len(b) > maxDatagram {
		return errors.New("ttc/udp: datagram too large")
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(b)))
	if _, err := w.Write(lb[:]); err != nil {
		return err
	}
	return writeAll(w, b)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
