package eval

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/fixtures"
)

const embeddedRoot = "guard/owasp-llm-2026"

func TestCoverageReport(t *testing.T) {
	report, err := RunCoverageFS(fixtures.OWASP, embeddedRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := report.Summary()
	if s.Tested != 4 || s.Partial != 6 || s.Review != 2 || s.Evaluation != 1 ||
		s.Unsupported != 0 || s.Skipped != 0 || s.MissingEvidence != 9 {
		t.Fatalf("summary = %+v", s)
	}
	if len(report.RuleResults) != 13 {
		t.Fatalf("rule results = %d", len(report.RuleResults))
	}
	text := report.Text()
	for _, want := range []string{"runtime tested=4 partial=6 unsupported=0", "skipped=0", "not a certification", "missing_evidence=9"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
	raw, err := report.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["pack"] != "heawood/owasp-llm-2026" {
		t.Fatalf("json pack = %v", parsed["pack"])
	}
}

func TestCoverageUnsupportedAndSkipped(t *testing.T) {
	all := map[string]bool{
		"inspect": true, "block": true, "rewrite": true, "approve": true, "observe_outcome": true,
	}
	all["rewrite"] = false
	report, err := RunCoverageFS(fixtures.OWASP, embeddedRoot, all)
	if err != nil {
		t.Fatal(err)
	}
	foundUnsupported := false
	for _, rr := range report.RuleResults {
		if rr.RuleID == "HW-PII-01" {
			if rr.Coverage != "unsupported" || rr.Verdict != "unsupported" {
				t.Fatalf("HW-PII-01 = %+v", rr)
			}
			foundUnsupported = true
		}
	}
	if !foundUnsupported || report.Summary().Unsupported != 1 {
		t.Fatalf("unsupported summary = %+v", report.Summary())
	}

	skipped := &Report{
		Pack: "heawood/owasp-llm-2026", Revision: "0.1-draft", Rules: 1, Cases: 1, Skipped: 1,
		RuleResults: []RuleResult{{RuleID: "HW-PII-01", RiskID: "LLM02:2026", Stage: "before_transfer",
			Section: "runtime", Verdict: "pass", Coverage: "tested", Cases: 1, Skipped: 1, MissingEvidence: 0}},
	}
	if !strings.Contains(skipped.Text(), "skipped=1") {
		t.Fatalf("skipped not visible:\n%s", skipped.Text())
	}
	raw, err := skipped.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"skipped": 1`) {
		t.Fatalf("skipped json missing:\n%s", raw)
	}
}
