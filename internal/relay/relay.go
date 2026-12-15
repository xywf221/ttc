// Package relay copies bytes in both directions and propagates half-closes.
package relay

import (
	"io"
	"net"
	"sync"
)

// Pipe copies a<->b until both directions are finished.
//
// ar, when non-nil, is used instead of a for reading (it usually wraps a
// bufio.Reader holding bytes peeked before the tunnel was established).
func Pipe(a net.Conn, ar io.Reader, b net.Conn) {
	if ar == nil {
		ar = a
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, ar)
		closeWrite(b)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()

	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}
