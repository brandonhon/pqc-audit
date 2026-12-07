package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brandonhon/pqc-audit/internal/audit"
	"github.com/brandonhon/pqc-audit/internal/report"
)

// server serves the UI and the audit API on loopback. The API needs a
// token; the browser gets it by trading a one-time boot code, so the token
// never appears in a launcher's command line.
type server struct {
	port     int
	token    string
	static   fs.FS
	log      *slog.Logger
	mu       sync.Mutex
	bootCode string // emptied once used
	onQuit   func() // stops the program; set by main

	lastSeen atomic.Int64 // unix nanos of the last API request from a page; 0 until one arrives
	active   atomic.Int32 // scans in progress
}

// idleFor reports how long no page has been in touch, or 0 if no page has
// connected yet or a scan is still running.
func (s *server) idleFor(now time.Time) time.Duration {
	last := s.lastSeen.Load()
	if last == 0 || s.active.Load() > 0 {
		return 0
	}
	return now.Sub(time.Unix(0, last))
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// newServer makes a server with a fresh token and one-time boot code.
func newServer(port int, static fs.FS, log *slog.Logger) *server {
	return &server{port: port, token: randHex(32), bootCode: randHex(16), static: static, log: log}
}

// handler routes requests. Static files are public (they hold nothing
// private); every /api route but boot needs the token.
func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(s.static))
	mux.HandleFunc("POST /api/boot", s.boot)
	mux.Handle("GET /api/info", s.auth(http.HandlerFunc(s.info)))
	mux.Handle("POST /api/scan", s.auth(http.HandlerFunc(s.scan)))
	mux.Handle("POST /api/quit", s.auth(http.HandlerFunc(s.quit)))
	mux.Handle("POST /api/ping", s.auth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
	mux.Handle("POST /api/report", s.auth(http.HandlerFunc(s.report)))
	return s.hostCheck(securityHeaders(mux))
}

// hostCheck refuses any Host but our own loopback address, which blocks
// DNS-rebinding pages from reaching the API.
func (s *server) hostCheck(next http.Handler) http.Handler {
	ok := map[string]bool{}
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		ok[h+":"+strconv.Itoa(s.port)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok[r.Host] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets a strict CSP (nothing loads from outside, no inline
// scripts) and stops pages from being framed or cached.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// auth requires the X-Token header. Any authenticated request also counts
// as a sign of life for the idle quit.
func (s *server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.token)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "This page's access has expired. Open the link printed in the terminal."})
			return
		}
		s.lastSeen.Store(time.Now().UnixNano())
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// boot trades the one-time code from the launch link for the token. The
// code works once, so a link copied from the process list is useless.
func (s *server) boot(w http.ResponseWriter, r *http.Request) {
	var req struct{ Code string }
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req)
	s.mu.Lock()
	valid := s.bootCode != "" && subtle.ConstantTimeCompare([]byte(req.Code), []byte(s.bootCode)) == 1
	if valid {
		s.bootCode = ""
	}
	s.mu.Unlock()
	if !valid {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "This launch link was already used. Open the private link printed in the terminal."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": s.token})
}

// info describes this machine for the page header.
func (s *server) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"host": audit.LocalHostInfo(), "version": version})
}

// quit answers first, then stops the program, so the page can show that it quit.
func (s *server) quit(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	s.log.Info("quit from the web page")
	if s.onQuit != nil {
		go s.onQuit()
	}
}

// scan runs one audit and streams its events as newline-delimited JSON.
// Closing the request (Stop or Quit in the page) cancels the audit.
func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind    string `json:"kind"`
		Target  string `json:"target"`
		Options struct {
			GitRemotes bool `json:"gitRemotes"`
		} `json:"options"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
		return
	}
	var checks []audit.Check
	var target string
	var err error
	switch req.Kind {
	case "local":
		checks = audit.LocalChecks(audit.LocalOptions{GitRemotes: req.Options.GitRemotes, SelfPort: s.port})
		target = audit.LocalHostInfo().Hostname
	case "ssh":
		checks, target, err = audit.SSHChecks(req.Target)
	case "tls":
		checks, target, err = audit.TLSChecks(req.Target)
	default:
		err = errBadKind
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.log.Info("scan started", "kind", req.Kind, "target", target)
	s.active.Add(1)
	defer func() {
		s.active.Add(-1)
		s.lastSeen.Store(time.Now().UnixNano())
	}()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	sum := audit.Run(r.Context(), req.Kind, target, checks, func(e audit.Event) {
		_ = enc.Encode(e)
		if flusher != nil {
			flusher.Flush()
		}
	})
	s.log.Info("scan finished", "kind", req.Kind, "target", target, "fix", sum.Fix, "review", sum.Review, "plan", sum.Plan, "elapsed", sum.Elapsed)
}

// report renders the events of one or more scans the page ran as a
// downloadable report.
func (s *server) report(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	ext := map[string]string{"pdf": "pdf", "csv": "csv", "json": "json", "markdown": "md", "cbom": "cdx.json"}[format]
	if ext == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "format must be pdf, csv, json, markdown or cbom"})
		return
	}
	var req struct {
		Runs [][]audit.Event `json:"runs"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&req); err != nil || len(req.Runs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no results to export"})
		return
	}
	rep := report.New(version, audit.LocalHostInfo().Hostname)
	for _, run := range req.Runs {
		rep.AddRun(run)
	}
	var buf bytes.Buffer
	if err := report.Write(&buf, rep, format, report.TextOptions{}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	name := "pqc-audit-" + rep.Generated.Format("20060102-1504") + "." + ext
	ctype := map[string]string{"md": "text/markdown; charset=utf-8", "pdf": "application/pdf", "csv": "text/csv; charset=utf-8"}[ext]
	if ctype == "" {
		ctype = "application/json"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(buf.Bytes())
}

// errBadKind answers a scan request for anything but local, ssh or tls.
var errBadKind = errors.New("unknown scan type")

// isLoopback reports whether addr's host is a loopback address or localhost.
func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
