package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/brandonhon/pqc-audit/internal/audit"
	"github.com/brandonhon/pqc-audit/internal/report"
)

// Exit codes for `pqc-audit scan`.
const (
	exitOK          = 0
	exitMustFix     = 1
	exitUsage       = 2
	exitUnreachable = 3
	exitInterrupted = 130 // stopped with Ctrl+C, as shells report it
)

// scanUsage is printed by `pqc-audit scan -help`, before the flag list.
const scanUsage = `Usage: pqc-audit scan [flags] local
       pqc-audit scan [flags] ssh  [user@]host[:port] ...
       pqc-audit scan [flags] tls  host[:port] | https://... | smtp://host ...

Runs an audit without the browser and prints a report.

  local   this computer
  ssh     SSH servers (reads their offer; never logs in)
  tls     websites and other TLS services; smtp://, submission://, imap://,
          pop3://, ftp://, postgres:// and ldap:// use STARTTLS

Exit status: 0 nothing to fix, 1 something must be fixed, 2 usage error,
3 a target could not be reached (and nothing must be fixed), 130 stopped
with Ctrl+C (the report is partial).

Flags:
`

// splitTargets reads targets separated by spaces, commas or new lines;
// "#" starts a comment.
func splitTargets(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		for _, t := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '\r' }) {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// scanOpts holds the `scan` subcommand's flags.
type scanOpts struct {
	format, out, file string
	verbose, noColor  bool
	gitRemotes        bool
	parallel          int
}

// parseScanArgs accepts flags before or after the positional arguments.
func parseScanArgs(args []string, stderr io.Writer) (scanOpts, []string, error) {
	var o scanOpts
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.format, "format", "text", "report format: "+strings.Join(report.Formats, ", "))
	fs.StringVar(&o.out, "o", "", "write the report to this file instead of standard output")
	fs.StringVar(&o.file, "f", "", "read more targets from this file (one per line; - for standard input)")
	fs.BoolVar(&o.verbose, "verbose", false, "text format: also list passed checks and notes")
	fs.BoolVar(&o.noColor, "no-color", false, "text format: no colors")
	fs.BoolVar(&o.gitRemotes, "git-remotes", false, "local: also connect to the SSH servers git remotes point at")
	fs.IntVar(&o.parallel, "parallel", 4, "remote targets to scan at once")
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, scanUsage)
		fs.PrintDefaults()
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return o, nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if o.parallel < 1 {
		o.parallel = 1
	}
	return o, pos, nil
}

// runScan runs `pqc-audit scan`: it builds every target's checks first (so a
// typo fails before anything runs), scans remote targets a few at a time,
// prints one report in target order and returns the exit status.
func runScan(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	o, pos, err := parseScanArgs(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	if err != nil {
		return exitUsage
	}
	usage := func(msg string) int {
		_, _ = fmt.Fprintf(stderr, "pqc-audit scan: %s\nRun pqc-audit scan -help for usage.\n", msg)
		return exitUsage
	}
	if len(pos) == 0 {
		return usage("say what to scan: local, ssh or tls")
	}
	kind := map[string]string{"local": "local", "ssh": "ssh", "tls": "tls", "website": "tls", "web": "tls", "https": "tls"}[pos[0]]
	if kind == "" {
		return usage(fmt.Sprintf("unknown scan type %q: use local, ssh or tls", pos[0]))
	}
	if !contains(report.Formats, o.format) && o.format != "md" {
		return usage(fmt.Sprintf("unknown format %q: use %s", o.format, strings.Join(report.Formats, ", ")))
	}
	if f, ok := stdout.(*os.File); o.format == "pdf" && o.out == "" && ok && isTerminal(f) {
		return usage("a PDF can't be shown in the terminal: add -o report.pdf")
	}
	targets := pos[1:]
	if o.file != "" {
		var b []byte
		if o.file == "-" {
			b, err = io.ReadAll(stdin)
		} else {
			b, err = os.ReadFile(o.file)
		}
		if err != nil {
			return usage(err.Error())
		}
		targets = append(targets, splitTargets(string(b))...)
	}
	targets = splitTargets(strings.Join(targets, "\n"))

	// Build every target's checks first, so a typo fails before anything runs.
	type job struct {
		target string
		checks []audit.Check
	}
	var jobs []job
	switch kind {
	case "local":
		if len(targets) > 0 {
			return usage("local takes no targets")
		}
		jobs = []job{{audit.LocalHostInfo().Hostname, audit.LocalChecks(audit.LocalOptions{GitRemotes: o.gitRemotes})}}
	default:
		if len(targets) == 0 {
			return usage("give at least one " + kind + " target")
		}
		for _, t := range targets {
			var checks []audit.Check
			var display string
			if kind == "ssh" {
				checks, display, err = audit.SSHChecks(t)
			} else {
				checks, display, err = audit.TLSChecks(t)
			}
			if err != nil {
				return usage(err.Error())
			}
			jobs = append(jobs, job{display, checks})
		}
	}

	// Open the output file first, so a bad path fails before a long scan.
	w := stdout
	var outFile *os.File
	if o.out != "" {
		if outFile, err = os.Create(o.out); err != nil {
			return usage(err.Error())
		}
		defer func() { _ = outFile.Close() }()
		w = outFile
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	progress := func(string) {}
	if f, ok := stderr.(*os.File); ok && isTerminal(f) {
		var mu sync.Mutex
		progress = func(s string) { mu.Lock(); _, _ = fmt.Fprintln(stderr, s); mu.Unlock() }
	}

	events := make([][]audit.Event, len(jobs))
	sem := make(chan struct{}, o.parallel)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j job) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			progress("Scanning " + j.target + "…")
			audit.Run(ctx, kind, j.target, j.checks, func(e audit.Event) {
				events[i] = append(events[i], e)
				if e.Type == "check" && e.State == "running" && kind == "local" {
					for _, c := range j.checks {
						if c.ID == e.Check {
							progress("  " + c.Title)
						}
					}
				}
			})
		}(i, j)
	}
	wg.Wait()

	rep := report.New(version, audit.LocalHostInfo().Hostname)
	for _, ev := range events {
		rep.AddRun(ev)
	}
	color := o.out == "" && !o.noColor && os.Getenv("NO_COLOR") == ""
	if f, ok := stdout.(*os.File); !ok || !isTerminal(f) {
		color = false
	}
	bw := bufio.NewWriter(w)
	if err := report.Write(bw, rep, o.format, report.TextOptions{Color: color, Verbose: o.verbose}); err != nil {
		return usage(err.Error())
	}
	if err := bw.Flush(); err != nil {
		_, _ = fmt.Fprintln(stderr, "pqc-audit scan:", err)
		return exitUsage
	}
	if outFile != nil {
		if err := outFile.Close(); err != nil {
			_, _ = fmt.Fprintln(stderr, "pqc-audit scan:", err)
			return exitUsage
		}
	}
	if o.out != "" {
		_, _ = fmt.Fprintln(stderr, "Report written to "+o.out)
	}

	if ctx.Err() != nil {
		_, _ = fmt.Fprintln(stderr, "Stopped before the audit finished; the report is partial.")
		return exitInterrupted
	}
	if rep.Totals().Fix > 0 {
		return exitMustFix
	}
	for _, run := range rep.Runs {
		if run.Unreachable() {
			return exitUnreachable
		}
	}
	return exitOK
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
