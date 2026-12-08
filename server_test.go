package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func testServer() (*server, http.Handler, string) {
	s := newServer(7720, fstest.MapFS{"index.html": {Data: []byte("ok")}}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return s, s.handler(), "127.0.0.1:" + strconv.Itoa(s.port)
}

func do(h http.Handler, method, host, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = host
	if token != "" {
		req.Header.Set("X-Token", token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestHostCheckBlocksRebinding(t *testing.T) {
	_, h, host := testServer()
	if w := do(h, "GET", "evil.example:7720", "/", "", ""); w.Code != http.StatusForbidden {
		t.Errorf("foreign host: got %d", w.Code)
	}
	if w := do(h, "GET", host, "/", "", ""); w.Code != http.StatusOK {
		t.Errorf("own host: got %d", w.Code)
	}
}

func TestAPIRequiresToken(t *testing.T) {
	s, h, host := testServer()
	if w := do(h, "GET", host, "/api/info", "", "wrong"); w.Code != http.StatusUnauthorized {
		t.Errorf("bad token: got %d", w.Code)
	}
	if w := do(h, "GET", host, "/api/info", "", s.token); w.Code != http.StatusOK {
		t.Errorf("good token: got %d", w.Code)
	}
}

func TestBootCodeWorksOnce(t *testing.T) {
	s, h, host := testServer()
	body := `{"code":"` + s.bootCode + `"}`
	w := do(h, "POST", host, "/api/boot", body, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), s.token) {
		t.Fatalf("first use: %d %s", w.Code, w.Body)
	}
	if w := do(h, "POST", host, "/api/boot", body, ""); w.Code != http.StatusUnauthorized {
		t.Errorf("second use: got %d", w.Code)
	}
}

func TestScanRejectsBadInput(t *testing.T) {
	s, h, host := testServer()
	for _, body := range []string{`{"kind":"nope"}`, `{"kind":"ssh","target":"host:99999"}`, `not json`} {
		if w := do(h, "POST", host, "/api/scan", body, s.token); w.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d", body, w.Code)
		}
	}
}

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:7720": true, "[::1]:80": true, "localhost:1": true,
		"0.0.0.0:7720": false, "127.0.0.2:7720": false, "192.168.1.5:7720": false, "nonsense": false,
	} {
		if isLoopback(addr) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
}

func TestQuitNeedsTokenAndStops(t *testing.T) {
	s, h, host := testServer()
	quit := make(chan struct{})
	s.onQuit = func() { close(quit) }
	if w := do(h, "POST", host, "/api/quit", "", "wrong"); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: got %d", w.Code)
	}
	if w := do(h, "POST", host, "/api/quit", "", s.token); w.Code != http.StatusOK {
		t.Fatalf("good token: got %d", w.Code)
	}
	select {
	case <-quit:
	case <-time.After(time.Second):
		t.Fatal("onQuit was not called")
	}
}

func TestReportEndpoint(t *testing.T) {
	s, h, host := testServer()
	body := `{"runs":[[{"type":"start","kind":"tls","target":"a.example","checks":[]},` +
		`{"type":"finding","sev":"fix","title":"Weak key","where":"a.example","fix":"Reissue."},` +
		`{"type":"done","summary":{"fix":1,"review":0,"plan":0,"pass":0,"elapsed":"1s"}}]]}`
	w := do(h, "POST", host, "/api/report?format=markdown", body, s.token)
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), ".md") || !strings.Contains(w.Body.String(), "#### Weak key") {
		t.Fatalf("markdown: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	for format, ctype := range map[string]string{"pdf": "application/pdf", "csv": "text/csv; charset=utf-8", "json": "application/json"} {
		w := do(h, "POST", host, "/api/report?format="+format, body, s.token)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != ctype || !strings.Contains(w.Header().Get("Content-Disposition"), "."+format) {
			t.Errorf("%s: %d %v", format, w.Code, w.Header())
		}
	}
	if w := do(h, "POST", host, "/api/report?format=docx", body, s.token); w.Code != http.StatusBadRequest {
		t.Errorf("bad format: got %d", w.Code)
	}
	if w := do(h, "POST", host, "/api/report?format=json", `{"runs":[]}`, s.token); w.Code != http.StatusBadRequest {
		t.Errorf("empty: got %d", w.Code)
	}
}

func TestIdleFor(t *testing.T) {
	s, h, host := testServer()
	now := time.Now()
	if s.idleFor(now.Add(time.Hour)) != 0 {
		t.Error("idle before any page connected")
	}
	do(h, "POST", host, "/api/ping", "", s.token)
	if d := s.idleFor(time.Now().Add(10 * time.Minute)); d < 9*time.Minute {
		t.Errorf("idle %v after a ping 10 minutes ago", d)
	}
	s.active.Add(1)
	if s.idleFor(time.Now().Add(time.Hour)) != 0 {
		t.Error("idle while a scan runs")
	}
}
