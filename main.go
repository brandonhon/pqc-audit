// The audit has to connect to the weak servers it reports on: certificates
// with RSA keys under 1024 bits, and TLS 1.2 servers that only sign with
// SHA-1. Go refuses both by default.
//go:debug rsa1024min=0
//go:debug tlssha1=1

// pqc-audit checks a computer, an SSH server or a website for cryptography
// that quantum computers will break, following NSA's December 2026 call to
// move to post-quantum cryptography (CNSA 2.0) now. It runs a local web UI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/brandonhon/pqc-audit/internal/audit"
	"github.com/brandonhon/pqc-audit/web"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// defaultAddr is where the UI listens unless -addr says otherwise.
const defaultAddr = "127.0.0.1:7720"

// mainHelp is printed by `pqc-audit -help`. Keep it in step with
// newMainFlags; TestHelpListsEveryFlag checks that every flag is here.
func mainHelp() string {
	return `PQC Audit ` + version + `

Finds the cryptography a quantum computer will break, on this computer,
SSH servers and websites, and says exactly what to change. It follows
NSA's CNSA 2.0 guidance.

Usage:
  pqc-audit [flags]          open the audit in your browser
  pqc-audit scan WHAT ...    run it in the terminal; see pqc-audit scan -help
  pqc-audit help [scan]      show this help, or the help for scan
  pqc-audit version          print the version

Flags:
  -no-browser      print the private link instead of opening a browser
                   (on a server over SSH: ssh -L 7720:127.0.0.1:7720 host)
  -addr ADDR       loopback address to listen on (default ` + defaultAddr + `);
                   another port is picked if it is busy
  -idle-quit DUR   quit this long after the last browser tab closes
                   (default 5m; 0: never)
  -version         print the version

Run as root/administrator to also check sshd and every user's keys.
Stop it with Quit in the page or Ctrl+C.

Examples:
  pqc-audit
  sudo pqc-audit -no-browser
  pqc-audit scan tls example.com

More: https://brandonhon.github.io/pqc-audit/
`
}

// uiOpts holds the flags for the browser UI.
type uiOpts struct {
	addr      string
	noBrowser bool
	version   bool
	idleQuit  time.Duration
}

// newMainFlags defines the browser UI's flags. Help comes from mainHelp,
// so the descriptions here are only for reading the code.
func newMainFlags(o *uiOpts) *flag.FlagSet {
	fs := flag.NewFlagSet("pqc-audit", flag.ContinueOnError)
	fs.StringVar(&o.addr, "addr", defaultAddr, "loopback address to listen on; another port is picked if this one is busy")
	fs.BoolVar(&o.noBrowser, "no-browser", false, "don't open a browser; print the link instead (for SSH sessions)")
	fs.BoolVar(&o.version, "version", false, "print the version and exit")
	fs.DurationVar(&o.idleQuit, "idle-quit", 5*time.Minute, "quit this long after the last browser tab closed (0: never)")
	return fs
}

// parseMain reads the command line for the browser UI. It handles help,
// version and usage errors itself: then ok is false and the program
// should exit with code.
func parseMain(args []string, stdout, stderr io.Writer) (o uiOpts, code int, ok bool) {
	fs := newMainFlags(&o)
	fs.SetOutput(stderr) // parse errors
	fs.Usage = func() {}
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		_, _ = fmt.Fprint(stdout, mainHelp())
		return o, exitOK, false
	case err != nil:
		_, _ = fmt.Fprintln(stderr, "Run pqc-audit -help for usage.")
		return o, exitUsage, false
	case o.version:
		_, _ = fmt.Fprintln(stdout, "pqc-audit", version)
		return o, exitOK, false
	}
	switch rest := fs.Args(); {
	case len(rest) == 0:
		return o, exitOK, true
	case rest[0] == "help" && len(rest) == 2 && rest[1] == "scan":
		_, _ = fmt.Fprint(stdout, scanHelp)
	case rest[0] == "help" && len(rest) == 1:
		_, _ = fmt.Fprint(stdout, mainHelp())
	case rest[0] == "version" && len(rest) == 1:
		_, _ = fmt.Fprintln(stdout, "pqc-audit", version)
	case rest[0] == "scan":
		// main only sends os.Args[1] == "scan" to runScan.
		_, _ = fmt.Fprintln(stderr, "pqc-audit: put scan first, and its flags after it: pqc-audit scan local -format json")
		return o, exitUsage, false
	default:
		_, _ = fmt.Fprintf(stderr, "pqc-audit: unknown command %q\nRun pqc-audit -help for usage.\n", strings.Join(rest, " "))
		return o, exitUsage, false
	}
	return o, exitOK, false
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		os.Exit(runScan(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	o, code, ok := parseMain(os.Args[1:], os.Stdout, os.Stderr)
	if !ok {
		os.Exit(code)
	}
	if err := run(o.addr, o.noBrowser, o.idleQuit); err != nil {
		fmt.Fprintln(os.Stderr, "pqc-audit:", err)
		os.Exit(1)
	}
}

// run serves the web UI on loopback until Ctrl+C, the Quit button, or (with
// idleQuit) no open tab for that long.
func run(addr string, noBrowser bool, idleQuit time.Duration) error {
	if !isLoopback(addr) {
		return errors.New("-addr must be a loopback address (127.0.0.1, ::1 or localhost)")
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ln, err := net.Listen("tcp", addr)
	if err != nil && addr == defaultAddr {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return err
	}
	tcp := ln.Addr().(*net.TCPAddr)
	port := tcp.Port
	base := "http://" + net.JoinHostPort(tcp.IP.String(), strconv.Itoa(port)) + "/"

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, quit := context.WithCancel(ctx)
	defer quit()

	srv := newServer(port, web.Static(), log)
	srv.onQuit = quit
	hs := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute, // request bodies are small; a report is at most 64 MB from this machine
		IdleTimeout:       2 * time.Minute,
		// Requests inherit ctx, so quitting also stops a scan in progress.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()

	fmt.Printf("pqc-audit %s is running at %s\n", version, base)
	fmt.Printf("Your private link (keep it to yourself):\n\n  %s#token=%s\n\n", base, srv.token)
	if !audit.IsAdmin() {
		fmt.Println("Tip: run as root/administrator to also check sshd and every user's keys.")
	}
	fmt.Println("Press Ctrl+C or use Quit in the page to stop.")
	if !noBrowser {
		if err := openBrowser(launchPage(base + "#boot=" + srv.bootCode)); err != nil {
			fmt.Println("Could not open a browser; open the link above yourself.")
		}
	}

	// Open pages ping every 30 seconds. Once the last one has been gone
	// for idleQuit, stop: closing the tab is how many people quit.
	var idle <-chan time.Time
	if idleQuit > 0 {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		idle = t.C
	}
	for {
		select {
		case err := <-errc:
			return err
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			return hs.Shutdown(shutdown)
		case now := <-idle:
			if srv.idleFor(now) > idleQuit {
				fmt.Println("No browser tab has been open for " + idleQuit.String() + ", so pqc-audit is quitting.")
				quit()
			}
		}
	}
}

// launchPage writes a page that forwards the browser to url, readable only
// by this user, and returns its path. Opening it keeps the one-time code
// out of the launcher's and the browser's command lines, which other users
// can read. It is deleted after a minute. If it can't be written, url is
// returned to open directly.
func launchPage(url string) string {
	f, err := os.CreateTemp("", "pqc-audit-*.html") // mode 0600
	if err != nil {
		return url
	}
	_, err = fmt.Fprintf(f, "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url=%s\"><title>PQC Audit</title>\n",
		html.EscapeString(url))
	if cerr := f.Close(); err != nil || cerr != nil {
		_ = os.Remove(f.Name())
		return url
	}
	time.AfterFunc(time.Minute, func() { _ = os.Remove(f.Name()) })
	return f.Name()
}

// openBrowser starts the OS's URL launcher directly, never through a shell.
func openBrowser(url string) error {
	var name string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		name = "/usr/bin/open"
	case "windows":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		name, args = root+`\System32\rundll32.exe`, []string{"url.dll,FileProtocolHandler"}
	default:
		for _, c := range []string{"xdg-open", "wslview"} {
			if p, err := exec.LookPath(c); err == nil {
				name = p
				break
			}
		}
		if name == "" {
			return errors.New("no browser launcher found")
		}
	}
	cmd := exec.Command(name, append(args, url)...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
