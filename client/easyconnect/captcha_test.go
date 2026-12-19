package easyconnect

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestCaptchaImageRefreshesWithCurrentSession(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/por/rand_code.csp" || r.URL.Query().Get("apiversion") != "1" {
			t.Errorf("captcha request path = %s", r.URL.String())
		}
		if got := r.Header.Get("Cookie"); got != "TWFID=session-token" {
			t.Errorf("session cookie = %q", got)
		}
		if got := r.Header.Get("Cache-Control"); got != "no-cache" {
			t.Errorf("Cache-Control = %q", got)
		}
		_, _ = fmt.Fprintf(w, "captcha-%d", requests)
	}))
	defer server.Close()
	c := NewClient(Options{Server: server.Listener.Addr().String(), SessionID: "session-token"})
	c.httpClient = server.Client()
	t.Cleanup(c.Close)
	first, err := c.requestCaptchaImage()
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.requestCaptchaImage()
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != "captcha-1" || string(second) != "captcha-2" || requests != 2 {
		t.Fatalf("images = %q, %q after %d requests", first, second, requests)
	}
}
