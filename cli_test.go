package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSplitTargets(t *testing.T) {
	got := splitTargets("a.com, b.com\n# comment\nc.com d.com # trailing\na.com\n")
	if strings.Join(got, " ") != "a.com b.com c.com d.com" {
		t.Errorf("got %v", got)
	}
}

func TestScanUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"tls"}, {"local", "x"}, {"-format", "docx", "tls", "a.com"}, {"tls", "host:99999"}} {
		var out, errb bytes.Buffer
		if code := runScan(args, strings.NewReader(""), &out, &errb); code != exitUsage {
			t.Errorf("%v: exit %d, want %d (%s)", args, code, exitUsage, errb.String())
		}
	}
}

func TestScanTLSExitCodesAndFlagsAnywhere(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	// The test certificate's key is below the CNSA 1.0 floor, so: exit 1.
	var out, errb bytes.Buffer
	code := runScan([]string{"tls", addr, "-format", "json"}, strings.NewReader(""), &out, &errb)
	if code != exitMustFix {
		t.Fatalf("exit %d, want %d: %s", code, exitMustFix, errb.String())
	}
	var rep struct {
		Runs []struct {
			Target   string
			Findings []struct{ Title string }
		}
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || len(rep.Runs) != 1 || rep.Runs[0].Target != addr {
		t.Fatalf("json: %v %s", err, out.String())
	}

	// Nothing listens on port 1: exit 3.
	out.Reset()
	if code := runScan([]string{"-format", "text", "tls", "127.0.0.1:1"}, strings.NewReader(""), &out, &errb); code != exitUnreachable {
		t.Errorf("unreachable: exit %d, want %d", code, exitUnreachable)
	}

	// Targets from standard input.
	out.Reset()
	code = runScan([]string{"-f", "-", "-format", "markdown", "tls"}, strings.NewReader(addr+"\n# done\n"), &out, &errb)
	if code != exitMustFix || !strings.Contains(out.String(), "| "+addr+" |") {
		t.Errorf("stdin targets: exit %d\n%s", code, out.String())
	}
}

// The help texts are written by hand; every real flag must appear in them,
// and no line may be wider than a standard terminal.
func TestHelpListsEveryFlag(t *testing.T) {
	var ui uiOpts
	var so scanOpts
	for help, fs := range map[string]*flag.FlagSet{mainHelp(): newMainFlags(&ui), scanHelp: newScanFlags(&so)} {
		fs.VisitAll(func(f *flag.Flag) {
			if !strings.Contains(help, "  -"+f.Name+" ") {
				t.Errorf("help for %s doesn't list -%s", fs.Name(), f.Name)
			}
		})
		for _, line := range strings.Split(help, "\n") {
			if len(line) > 80 {
				t.Errorf("help line over 80 columns: %q", line)
			}
		}
	}
}

func TestParseMain(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		code     int
		ok       bool
		out, err string
	}{
		{args: nil, ok: true},
		{args: []string{"-no-browser"}, ok: true},
		{args: []string{"-help"}, out: "Usage:"},
		{args: []string{"--help"}, out: "Usage:"},
		{args: []string{"help"}, out: "Usage:"},
		{args: []string{"help", "scan"}, out: "What to scan:"},
		{args: []string{"version"}, out: "pqc-audit " + version},
		{args: []string{"-version"}, out: "pqc-audit " + version},
		{args: []string{"bogus"}, code: exitUsage, err: `unknown command "bogus"`},
		{args: []string{"-bogus"}, code: exitUsage, err: "Run pqc-audit -help"},
		{args: []string{"-no-browser", "scan", "local"}, code: exitUsage, err: "put scan first"},
	} {
		var out, errb bytes.Buffer
		_, code, ok := parseMain(tc.args, &out, &errb)
		if code != tc.code || ok != tc.ok || !strings.Contains(out.String(), tc.out) || !strings.Contains(errb.String(), tc.err) {
			t.Errorf("%v: code %d ok %v\nstdout: %s\nstderr: %s", tc.args, code, ok, out.String(), errb.String())
		}
		if tc.out != "" && errb.Len() > 0 {
			t.Errorf("%v: help or version wrote to stderr: %s", tc.args, errb.String())
		}
	}
}

func TestScanHelpGoesToStdout(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runScan([]string{"-help"}, strings.NewReader(""), &out, &errb); code != exitOK || !strings.Contains(out.String(), "Exit status:") || errb.Len() > 0 {
		t.Errorf("exit %d\nstdout: %s\nstderr: %s", code, out.String(), errb.String())
	}
}
