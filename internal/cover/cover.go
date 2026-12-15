// Package cover implements the HTTP/1.1 cover exchange used by the full
// transport. Ordinary requests receive a normal persistent HTTP response;
// authenticated TTC clients send their setup frame next on the same TLS stream.
package cover

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Request writes the HTTP prelude for host.
func Request(w io.Writer, host string) error {
	_, err := fmt.Fprintf(w, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n", host)
	return err
}

// ReadResponse consumes an HTTP response and requires a successful cover page.
func ReadResponse(r io.Reader) error {
	resp, err := http.ReadResponse(bufio.NewReader(r), &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ttc/cover: unexpected HTTP status %s", resp.Status)
	}
	return nil
}

// ReadRequest consumes an HTTP request and returns it after discarding its body.
func ReadRequest(r *bufio.Reader) (*http.Request, error) {
	req, err := http.ReadRequest(r)
	if err != nil {
		return nil, err
	}
	defer req.Body.Close()
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		return nil, err
	}
	return req, nil
}

// Response writes a static HTTP page, respecting close and HEAD semantics.
// This is a generic cover page, not an emulation of a specific web server.
func Response(w io.Writer, req *http.Request) error {
	body := []byte("<!doctype html><html><head><title>Welcome</title></head><body>nginx</body></html>")
	status := http.StatusOK
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		status = http.StatusMethodNotAllowed
		body = []byte("Method Not Allowed\n")
	}
	bodyLen := len(body)
	if req.Method == http.MethodHead {
		body = nil
	}
	connection := "keep-alive"
	if req.Close {
		connection = "close"
	}
	if _, err := fmt.Fprintf(w,
		"HTTP/1.1 %d %s\r\nDate: %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n",
		status, http.StatusText(status), time.Now().UTC().Format(http.TimeFormat), bodyLen, connection); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}
