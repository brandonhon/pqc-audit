// pqc-audit checks a computer, an SSH server or a website for cryptography
// that quantum computers will break, following NSA's December 2026 call to
// move to post-quantum cryptography (CNSA 2.0) now. It runs a local web UI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/brandonhon/pqc-audit/internal/audit"
	"github.com/brandonhon/pqc-audit/web"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// defaultAddr is where the UI listens unless -addr says otherwise.
const defaultAddr = "127.0.0.1:7720"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		os.Exit(runScan(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	addr := flag.String("addr", defaultAddr, "loopback address to listen on; another port is picked if this one is busy")
	noBrowser := flag.Bool("no-browser", false, "don't open a browser; print the link instead (for SSH sessions)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	idleQuit := flag.Duration("idle-quit", 5*time.Minute, "quit this long after the last browser tab closed (0: never)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: pqc-audit [flags]\n       pqc-audit scan [flags] local | ssh HOST... | tls HOST...\n\n"+
			"Starts the post-quantum audit and opens it in your browser, or with scan,\n"+
			"runs it in the terminal and prints a report (pqc-audit scan -help).\n"+
			"Run as root/administrator to also check sshd and every user's keys.\n\nFlags:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("pqc-audit", version)
		return
	}
	if err := run(*addr, *noBrowser, *idleQuit); err != nil {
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
	port := ln.Addr().(*net.TCPAddr).Port
	base := "http://127.0.0.1:" + strconv.Itoa(port) + "/"
	if tcp := ln.Addr().(*net.TCPAddr); tcp.IP.To4() == nil {
		base = "http://[::1]:" + strconv.Itoa(port) + "/"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, quit := context.WithCancel(ctx)
	defer quit()

	srv := newServer(port, web.Static(), log)
	srv.onQuit = quit
	hs := &http.Server{
		Handler:           srv.handler(),
		ReadHeaderTimeout: 10 * time.Second,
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
		if err := openBrowser(base + "#boot=" + srv.bootCode); err != nil {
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
