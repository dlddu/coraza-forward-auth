package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestServer(t *testing.T, mode string) *server {
	t.Helper()
	s, err := newServer(config{mode: mode, maxBodyBytes: 1 << 20}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	return s
}

// forwardAuthRequest 는 Traefik forwardAuth 가 보내는 모양의 요청을 만든다.
func forwardAuthRequest(method, uri, body string) *http.Request {
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(http.MethodGet, "/auth", nil)
	} else {
		r = httptest.NewRequest(http.MethodGet, "/auth", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.Header.Set("X-Forwarded-Method", method)
	r.Header.Set("X-Forwarded-Uri", uri)
	r.Header.Set("X-Forwarded-Host", "app.example.com")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64)")
	r.Header.Set("Accept", "text/html")
	return r
}

func TestVerdicts(t *testing.T) {
	cases := []struct {
		name, method, uri, body string
		wantOn                  int
	}{
		{"harmless", "GET", "/?q=hello", "", http.StatusOK},
		{"sqli in query", "GET", "/item?id=1%27%20OR%20%271%27=%271", "", http.StatusForbidden},
		{"xss in query", "GET", "/?x=%3Cscript%3Ealert(1)%3C/script%3E", "", http.StatusForbidden},
		{"path traversal", "GET", "/?f=../../../../etc/passwd", "", http.StatusForbidden},
		{"sqli in body", "POST", "/login", "user=admin%27%20OR%201%3D1--&pw=x", http.StatusForbidden},
	}
	on := newTestServer(t, "On")
	detect := newTestServer(t, "DetectionOnly")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			on.handleAuth(rec, forwardAuthRequest(tc.method, tc.uri, tc.body))
			if rec.Code != tc.wantOn {
				t.Errorf("On: got %d, want %d", rec.Code, tc.wantOn)
			}
			rec = httptest.NewRecorder()
			detect.handleAuth(rec, forwardAuthRequest(tc.method, tc.uri, tc.body))
			if rec.Code != http.StatusOK {
				t.Errorf("DetectionOnly: got %d, want 200", rec.Code)
			}
		})
	}
}

func TestDetectionOnlyCountsAnomalies(t *testing.T) {
	s := newTestServer(t, "DetectionOnly")
	s.handleAuth(httptest.NewRecorder(), forwardAuthRequest("GET", "/?q=hello", ""))
	s.handleAuth(httptest.NewRecorder(), forwardAuthRequest("GET", "/?id=1%27%20OR%20%271%27=%271", ""))

	rec := httptest.NewRecorder()
	s.metrics.serve(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()
	for _, want := range []string{
		`waf_requests_total{host="app.example.com"} 2`,
		`waf_anomalous_requests_total{host="app.example.com"} 1`,
		`waf_blocked_requests_total{host="app.example.com"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q\n%s", want, out)
		}
	}
}

func TestConcurrentRequestsShareOneWAF(t *testing.T) {
	s := newTestServer(t, "On")
	done := make(chan int, 64)
	for i := 0; i < 64; i++ {
		go func(i int) {
			uri := "/?q=hello"
			if i%2 == 1 {
				uri = "/?id=1%27%20OR%20%271%27=%271"
			}
			rec := httptest.NewRecorder()
			s.handleAuth(rec, forwardAuthRequest("GET", uri, ""))
			done <- rec.Code
		}(i)
	}
	var ok, blocked int
	for i := 0; i < 64; i++ {
		switch <-done {
		case http.StatusOK:
			ok++
		case http.StatusForbidden:
			blocked++
		}
	}
	if ok != 32 || blocked != 32 {
		t.Fatalf("ok=%d blocked=%d, want 32/32", ok, blocked)
	}
}
