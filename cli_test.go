package main

import (
	"bytes"
	"encoding/json"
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
