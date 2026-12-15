package cover

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCoverRequestRoundTrip(t *testing.T) {
	var request bytes.Buffer
	if err := Request(&request, "proxy.example"); err != nil {
		t.Fatal(err)
	}
	req, err := ReadRequest(bufio.NewReader(&request))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodGet || req.Host != "proxy.example" || req.Close {
		t.Fatalf("unexpected request: %+v", req)
	}
	var response bytes.Buffer
	if err := Response(&response, req); err != nil {
		t.Fatal(err)
	}
	if err := ReadResponse(&response); err != nil {
		t.Fatal(err)
	}
}

func TestCoverResponseMethodsAndClose(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			req, err := http.NewRequest(method, "https://proxy.example/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Close = true
			var out bytes.Buffer
			if err := Response(&out, req); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(&out), req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if !resp.Close {
				t.Fatal("close request produced persistent response")
			}
			if method == http.MethodHead && len(body) != 0 {
				t.Fatalf("HEAD body = %q", body)
			}
			if method == http.MethodPost && resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("POST status = %d", resp.StatusCode)
			}
		})
	}
}

func TestCoverRejectsNonSuccessResponse(t *testing.T) {
	r := strings.NewReader("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	if err := ReadResponse(r); err == nil {
		t.Fatal("unsuccessful cover response accepted")
	}
}
