package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEvalCoverageText(t *testing.T) {
	code, out, errOut := runCLI("eval", "--pack", "heawood/owasp-llm-2026", "--offline")
	if code != 0 || errOut != "" {
		t.Fatalf("eval = %d %q %q", code, out, errOut)
	}
	for _, want := range []string{
		"Pack: heawood/owasp-llm-2026",
		"Runtime controls:",
		"HW-PII-01", "partial",
		"HW-SECRET-01", "tested",
		"Review and evaluation requirements:",
		"HW-DEPS-01", "offline_review", "review",
		"HW-EVIDENCE-01", "offline_evaluation",
		"runtime tested=4 partial=6 unsupported=0; review=2 evaluation=1; skipped=0; missing_evidence=9",
		"not a certification",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("eval output missing %q:\n%s", want, out)
		}
	}
}

func TestEvalCoverageJSON(t *testing.T) {
	code, out, errOut := runCLI("eval", "--pack", "heawood/owasp-llm-2026", "--offline", "--format", "json")
	if code != 0 || errOut != "" {
		t.Fatalf("eval json = %d %q %q", code, out, errOut)
	}
	var payload struct {
		Pack     string `json:"pack"`
		Revision string `json:"revision"`
		Summary  struct {
			Tested          int `json:"tested"`
			Partial         int `json:"partial"`
			Review          int `json:"review"`
			Evaluation      int `json:"evaluation"`
			Unsupported     int `json:"unsupported"`
			Skipped         int `json:"skipped"`
			MissingEvidence int `json:"missing_evidence"`
		} `json:"summary"`
		Rules []struct {
			RuleID   string `json:"rule_id"`
			Section  string `json:"section"`
			Coverage string `json:"coverage"`
			Verdict  string `json:"verdict"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out)
	}
	if payload.Pack != "heawood/owasp-llm-2026" || payload.Revision != "0.1-draft" || len(payload.Rules) != 13 {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.Summary.Tested != 4 || payload.Summary.Partial != 6 || payload.Summary.Review != 2 ||
		payload.Summary.Evaluation != 1 || payload.Summary.Unsupported != 0 ||
		payload.Summary.Skipped != 0 || payload.Summary.MissingEvidence != 9 {
		t.Fatalf("summary = %+v", payload.Summary)
	}
}

func TestEvalRequiresOfflineAndKnownPack(t *testing.T) {
	if code, _, errOut := runCLI("eval", "--pack", "heawood/owasp-llm-2026"); code != 2 || !strings.Contains(errOut, "offline") {
		t.Fatalf("missing offline = %d %q", code, errOut)
	}
	if code, _, errOut := runCLI("eval", "--pack", "other/pack", "--offline"); code != 2 || !strings.Contains(errOut, "unsupported pack") {
		t.Fatalf("bad pack = %d %q", code, errOut)
	}
}
