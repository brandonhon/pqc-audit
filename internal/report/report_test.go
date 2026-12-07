package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"pqc-audit/internal/audit"
)

func sampleEvents(target string, done bool) []audit.Event {
	evs := []audit.Event{
		{Type: "start", Kind: "tls", Target: target, Checks: []audit.CheckInfo{{ID: "connect", Title: "Connect"}}},
		{Type: "finding", Check: "connect", Sev: audit.Plan, Title: "TLS 1.2 still accepted", Where: target, Fix: "Turn it off."},
		{Type: "finding", Check: "connect", Sev: audit.Fix, Title: "Weak key", Where: target + " a", Fix: "Reissue:\n    openssl req -new"},
		{Type: "finding", Check: "connect", Sev: audit.Fix, Title: "Weak key", Where: target + " b", Fix: "Reissue:\n    openssl req -new"},
		{Type: "pass", Check: "connect", Text: "ok"},
		{Type: "note", Check: "connect", Text: "Connected."},
		{Type: "asset", Check: "connect", Asset: &audit.Asset{Kind: "certificate", Location: target, Algorithm: "ECDSA", Curve: "P-256",
			Subject: "CN=" + target, Issuer: "CN=CA", SigAlg: "ECDSA-SHA256", Use: "tls"}},
		{Type: "asset", Check: "connect", Asset: &audit.Asset{Kind: "protocol", Protocol: "tls", Location: target,
			Versions: []string{"TLS 1.3", "TLS 1.2"}, KeyExchange: []string{"X25519MLKEM768", "X25519"}, Ciphers: []string{"TLS_AES_128_GCM_SHA256"}}},
		{Type: "asset", Check: "connect", Asset: &audit.Asset{Kind: "key", Location: "/k", Algorithm: "ML-DSA-44+Ed25519", Use: "ssh"}},
	}
	if done {
		evs = append(evs, audit.Event{Type: "done", Summary: &audit.Summary{Fix: 1, Plan: 1, Pass: 1}})
	}
	return evs
}

func TestBuildGroupsAndOrders(t *testing.T) {
	rep := New("test", "host")
	run := rep.AddRun(sampleEvents("a.example", true))
	if len(run.Findings) != 2 || run.Findings[0].Severity != audit.Fix || len(run.Findings[0].Where) != 2 {
		t.Fatalf("findings: %+v", run.Findings)
	}
	if run.Checks[0].Notes[0] != "Connected." || len(run.Assets) != 3 || !run.Complete {
		t.Errorf("run: %+v", run)
	}
	// A run stopped early has no done event: the summary is counted instead.
	run2 := rep.AddRun(sampleEvents("b.example", false))
	if run2.Complete || run2.Summary.Fix != 1 || run2.Summary.Plan != 1 || run2.Summary.Pass != 1 {
		t.Errorf("stopped run summary: %+v", run2.Summary)
	}
	if tot := rep.Totals(); tot.Fix != 2 {
		t.Errorf("totals: %+v", tot)
	}
}

func TestMarkdown(t *testing.T) {
	rep := New("test", "host")
	rep.AddRun(sampleEvents("a.example", true))
	var b bytes.Buffer
	if err := Markdown(&b, rep); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, want := range []string{"| a.example | 1 | 0 | 1 | 1 |", "### Must fix", "#### Weak key", "- `a.example a`", "```\nopenssl req -new\n```", "<summary>Passed (1)</summary>"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
}

func TestTextHasNoColorWhenOff(t *testing.T) {
	rep := New("test", "host")
	rep.AddRun(sampleEvents("a.example", true))
	var b bytes.Buffer
	_ = Text(&b, rep, TextOptions{})
	if strings.Contains(b.String(), "\x1b[") || !strings.Contains(b.String(), "    Where: a.example a") {
		t.Errorf("text:\n%s", b.String())
	}
}

func TestCBOMReferencesResolve(t *testing.T) {
	rep := New("test", "host")
	rep.AddRun(sampleEvents("a.example", true))
	var b bytes.Buffer
	if err := CBOM(&b, rep); err != nil {
		t.Fatal(err)
	}
	var bom struct {
		BOMFormat, SpecVersion string
		Components             []map[string]any
	}
	if err := json.Unmarshal(b.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Errorf("header: %+v", bom)
	}
	refs := map[string]map[string]any{}
	for _, c := range bom.Components {
		refs[c["bom-ref"].(string)] = c
	}
	// Every *Ref and cryptoRefArray entry must point at a component.
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if s, ok := val.(string); ok && strings.HasSuffix(k, "Ref") && refs[s] == nil {
					t.Errorf("dangling %s=%s", k, s)
				}
				if k == "cryptoRefArray" {
					for _, r := range val.([]any) {
						if refs[r.(string)] == nil {
							t.Errorf("dangling cryptoRefArray %s", r)
						}
					}
				}
				walk(val)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(bom.Components)

	level := func(name string) any {
		for _, c := range bom.Components {
			if c["name"] == name {
				return c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["nistQuantumSecurityLevel"]
			}
		}
		return "missing"
	}
	if level("X25519MLKEM768") != float64(3) || level("X25519") != float64(0) || level("ML-DSA-44+Ed25519") != float64(2) {
		t.Errorf("quantum levels: %v %v %v", level("X25519MLKEM768"), level("X25519"), level("ML-DSA-44+Ed25519"))
	}
}

func TestUnreachable(t *testing.T) {
	rep := New("test", "host")
	run := rep.AddRun([]audit.Event{{Type: "start", Kind: "ssh", Target: "x:22"},
		{Type: "finding", Sev: audit.Review, Title: "Could not reach the SSH server", Where: "x:22"}})
	if !run.Unreachable() {
		t.Error("want unreachable")
	}
}

func TestTextStripsControlCharacters(t *testing.T) {
	rep := New("test", "host")
	rep.AddRun([]audit.Event{{Type: "start", Kind: "tls", Target: "evil\x1b]0;pwned\x07.example"},
		{Type: "finding", Sev: audit.Fix, Title: "T", Where: "CN=\x1b[2Jx", Fix: "f"},
		{Type: "done", Summary: &audit.Summary{Fix: 1}}})
	var b bytes.Buffer
	_ = Text(&b, rep, TextOptions{})
	if strings.ContainsAny(b.String(), "\x1b\x07") {
		t.Errorf("control characters reached the terminal: %q", b.String())
	}
}
