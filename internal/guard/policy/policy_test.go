package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixtureText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestEmbeddedCatalogAndFixturePolicy(t *testing.T) {
	cat, err := EmbeddedCatalog()
	if err != nil {
		t.Fatal(err)
	}
	if cat.Pack != PackID || cat.Revision != PackRevision || len(cat.Rules) != 13 {
		t.Fatalf("catalog = %+v", cat)
	}
	runtime, offline := 0, 0
	wantRisks := map[string]string{
		"HW-INTENT-01": "LLM01:2026", "HW-SECRET-01": "LLM02:2026", "HW-PII-01": "LLM02:2026",
		"HW-PII-02": "LLM02:2026", "HW-TOOL-01": "LLM03:2026", "HW-TOOL-02": "LLM03:2026",
		"HW-DEPS-01": "LLM04:2026", "HW-SOURCE-01": "LLM05:2026", "HW-BUDGET-01": "LLM06:2026",
		"HW-EVIDENCE-01": "LLM07:2026", "HW-CONTEXT-01": "LLM08:2026", "HW-RETRIEVE-01": "LLM09:2026",
		"HW-SCHEMA-01": "LLM10:2026",
	}
	for _, r := range cat.Rules {
		if r.IsRuntime() {
			runtime++
		} else {
			offline++
		}
		if wantRisks[r.ID] != r.Risk {
			t.Fatalf("rule %s risk = %q, want %q", r.ID, r.Risk, wantRisks[r.ID])
		}
		if r.When == "" || r.Limitation == "" || len(r.Requires) == 0 {
			t.Fatalf("rule %s has incomplete metadata: %+v", r.ID, r)
		}
	}
	if runtime != 10 || offline != 3 {
		t.Fatalf("runtime=%d offline=%d, want 10 and 3", runtime, offline)
	}
	snap, err := LoadFile(filepath.Join("testdata", "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Revision() != "fixture-v1" || snap.Mode() != "strict" || snap.MaxToolAttempts() != 20 || !snap.AuditEnabled() {
		t.Fatalf("snapshot = %+v", snap)
	}
	if len(snap.Rules()) != 13 {
		t.Fatalf("rules = %v", snap.Rules())
	}
	req := snap.Required()
	req[0] = "changed"
	if got := snap.Required(); got[0] != "HW-TOOL-01" {
		t.Fatalf("required slice is mutable: %v", got)
	}
	actor, ok := snap.Actor("support")
	if !ok || !actor.Tools["read_record"] || actor.Tools["delete_record"] {
		t.Fatalf("actor = %+v, %v", actor, ok)
	}
	actor.Tools["delete_record"] = true
	actor2, _ := snap.Actor("support")
	if actor2.Tools["delete_record"] {
		t.Fatal("actor map is mutable")
	}
	// Starter must compile too.
	p, err := Load(Starter())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Compile(); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyValidationErrors(t *testing.T) {
	base := fixtureText(t)
	tests := []struct {
		name string
		raw  string
		code string
		path string
		leak string
	}{
		{"duplicate key", base + "\nversion: 1\n", "parse_error", "policy", ""},
		{"unknown field", base + "\nextra: true\n", "parse_error", "policy", ""},
		{"multiple docs", base + "\n---\nversion: 1\n", "multiple_documents", "policy", ""},
		{"bad yaml", "version: [", "parse_error", "policy", ""},
		{"unsupported version", strings.Replace(base, "version: 1", "version: 2", 1), "unsupported_version", "version", ""},
		{"invalid mode", strings.Replace(base, "mode: strict", "mode: loose", 1), "invalid_mode", "mode", ""},
		{"bad pack revision", strings.Replace(base, "revision: 0.1-draft", "revision: 9.9", 1), "unsupported_pack_revision", "packs[0].revision", ""},
		{"unknown required", strings.Replace(base, "required: [HW-TOOL-01,", "required: [HW-NOPE-99,", 1), "unknown_rule", "required[0]", "HW-NOPE-99"},
		{"duplicate required", strings.Replace(base, "required: [HW-TOOL-01,", "required: [HW-TOOL-01, HW-TOOL-01,", 1), "duplicate_rule", "required[1]", ""},
		{"unknown tool", strings.Replace(base, "[read_record, update_record]", "[read_record, secret-supplied-tool]", 1), "unknown_tool", "actors[0].tools[1]", "secret-supplied-tool"},
		{"invalid effect", strings.Replace(base, "update_record: {effect: destructive", "update_record: {effect: magic", 1), "invalid_effect", "tools[2].effect", "magic"},
		{"unknown destination", strings.Replace(base, "update_record: {effect: destructive, destination: local}", "update_record: {effect: destructive, destination: nowhere}", 1), "unknown_destination", "tools[2].destination", "nowhere"},
		{"zero limit", strings.Replace(base, "max_tool_attempts_per_run: 20", "max_tool_attempts_per_run: 0", 1), "must_be_positive", "limits.max_tool_attempts_per_run", ""},
		{"negative limit", strings.Replace(base, "max_tool_attempts_per_run: 20", "max_tool_attempts_per_run: -1", 1), "must_be_positive", "limits.max_tool_attempts_per_run", ""},
		{"raw payloads", strings.Replace(base, "raw_payloads: false", "raw_payloads: true", 1), "raw_payloads_not_supported", "audit.raw_payloads", ""},
		{"missing allow_pii", strings.Replace(base, "local: {allow_pii: true}", "local: {}", 1), "required", "destinations[1].allow_pii", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Load([]byte(tt.raw))
			if err == nil {
				err = p.Validate()
			}
			if err == nil {
				t.Fatal("expected an error")
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error type %T: %v", err, err)
			}
			if ve.Code != tt.code || ve.Path != tt.path {
				t.Fatalf("got %s/%s, want %s/%s", ve.Path, ve.Code, tt.path, tt.code)
			}
			if tt.leak != "" && strings.Contains(err.Error(), tt.leak) {
				t.Fatalf("error leaked supplied value: %v", err)
			}
		})
	}
}

func TestPolicyTooLarge(t *testing.T) {
	raw := append([]byte(fixtureText(t)), []byte(strings.Repeat(" ", maxPolicySize))...)
	if _, err := Load(raw); err == nil {
		t.Fatal("expected too_large")
	} else {
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Code != "too_large" {
			t.Fatalf("err = %v", err)
		}
	}
}

const catalogPrefix = `pack: heawood/owasp-llm-2026
revision: 0.1-draft
rules:
`

func validPIIRule() string {
	return `  - id: HW-PII-01
    risk: LLM02:2026
    stage: before_transfer
    when: pii_transfer
    decision: redact
    requires: [inspect, rewrite]
    test: fixtures/guard/owasp-llm-2026/HW-PII-01
    limitation: Covers email in free text.
`
}

func TestCatalogValidation(t *testing.T) {
	valid := catalogPrefix + validPIIRule()
	if _, err := ParseCatalog([]byte(valid)); err != nil {
		t.Fatalf("valid catalogue rejected: %v", err)
	}
	validReview := catalogPrefix + `  - id: HW-DEPS-01
    risk: LLM04:2026
    stage: offline_review
    when: unreviewed_dependency
    decision: report
    requires: [inspect]
    test: fixtures/guard/owasp-llm-2026/HW-DEPS-01
    limitation: Compares plugin inventory with a reviewed manifest.
`
	if _, err := ParseCatalog([]byte(validReview)); err != nil {
		t.Fatalf("valid review catalogue rejected: %v", err)
	}
	validNoLimitation := catalogPrefix + `  - id: HW-EVIDENCE-01
    risk: LLM07:2026
    stage: offline_evaluation
    when: reference_evidence_mismatch
    decision: report
    requires: [inspect]
    test: fixtures/guard/owasp-llm-2026/HW-EVIDENCE-01
`
	if _, err := ParseCatalog([]byte(validNoLimitation)); err != nil {
		t.Fatalf("optional limitation rejected: %v", err)
	}

	rule := validPIIRule()
	tests := []struct {
		name string
		raw  string
		path string
		code string
		leak string
	}{
		{"missing id", strings.Replace(valid, rule, strings.Replace(rule, "id: HW-PII-01", "id: \"\"", 1), 1), "catalog.rules[0].id", "required", ""},
		{"bad id", strings.Replace(valid, "HW-PII-01", "HW-BAD", 1), "catalog.rules[0].id", "invalid_rule_id", "HW-BAD"},
		{"duplicate id", catalogPrefix + rule + rule, "catalog.rules[1].id", "duplicate_rule", ""},
		{"bad risk", strings.Replace(valid, "LLM02:2026", "LLM2", 1), "catalog.rules[0].risk", "invalid_risk", "LLM2"},
		{"unknown risk", strings.Replace(valid, "LLM02:2026", "LLM99:2026", 1), "catalog.rules[0].risk", "unknown_risk", "LLM99:2026"},
		{"bad stage", strings.Replace(valid, "stage: before_transfer", "stage: live", 1), "catalog.rules[0].stage", "invalid_stage", "live"},
		{"missing predicate", strings.Replace(valid, "when: pii_transfer", "when: \"\"", 1), "catalog.rules[0].when", "required", ""},
		{"unknown predicate", strings.Replace(valid, "when: pii_transfer", "when: magic_rule", 1), "catalog.rules[0].when", "unknown_predicate", "magic_rule"},
		{"unsupported pair", strings.Replace(valid, "stage: before_transfer", "stage: before_tool", 1), "catalog.rules[0].decision", "unsupported_stage_decision", ""},
		{"bad decision", strings.Replace(valid, "decision: redact", "decision: allow", 1), "catalog.rules[0].decision", "invalid_decision", "allow"},
		{"empty requires", strings.Replace(valid, "requires: [inspect, rewrite]", "requires: []", 1), "catalog.rules[0].requires", "must_not_be_empty", ""},
		{"unknown capability", strings.Replace(valid, "requires: [inspect, rewrite]", "requires: [inspect, admin]", 1), "catalog.rules[0].requires[1]", "invalid_capability", "admin"},
		{"duplicate capability", strings.Replace(valid, "requires: [inspect, rewrite]", "requires: [inspect, inspect, rewrite]", 1), "catalog.rules[0].requires[1]", "duplicate_capability", ""},
		{"extra capability", strings.Replace(valid, "requires: [inspect, rewrite]", "requires: [inspect, rewrite, block]", 1), "catalog.rules[0].requires[2]", "invalid_capability", "block"},
		{"missing capability", strings.Replace(valid, "requires: [inspect, rewrite]", "requires: [inspect]", 1), "catalog.rules[0].requires", "missing_capability", ""},
		{"empty test", strings.Replace(valid, "test: fixtures/guard/owasp-llm-2026/HW-PII-01", "test: \"\"", 1), "catalog.rules[0].test", "required", ""},
		{"absolute test", strings.Replace(valid, "test: fixtures/guard/owasp-llm-2026/HW-PII-01", "test: /tmp/HW-PII-01", 1), "catalog.rules[0].test", "invalid_test_path", "/tmp"},
		{"traversal test", strings.Replace(valid, "test: fixtures/guard/owasp-llm-2026/HW-PII-01", "test: fixtures/guard/owasp-llm-2026/../HW-PII-01", 1), "catalog.rules[0].test", "invalid_test_path", ".."},
		{"wrong test", strings.Replace(valid, "test: fixtures/guard/owasp-llm-2026/HW-PII-01", "test: fixtures/guard/owasp-llm-2026/HW-PII-02", 1), "catalog.rules[0].test", "invalid_test_path", "HW-PII-02"},
		{"unknown field", strings.Replace(valid, "    limitation:", "    extra: true\n    limitation:", 1), "catalog", "parse_error", "extra"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseCatalog([]byte(tt.raw))
			if err == nil {
				t.Fatal("expected an error")
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error type %T: %v", err, err)
			}
			if ve.Code != tt.code || ve.Path != tt.path {
				t.Fatalf("got %s/%s, want %s/%s", ve.Path, ve.Code, tt.path, tt.code)
			}
			if tt.leak != "" && strings.Contains(err.Error(), tt.leak) {
				t.Fatalf("error leaked supplied value: %v", err)
			}
		})
	}
}

func TestToolArgumentLimits(t *testing.T) {
	base := fixtureText(t)
	withLimits := strings.Replace(base,
		"update_record: {effect: destructive, destination: local}",
		"update_record: {effect: destructive, destination: local, arguments: {amount: {type: number, min: 0, max: 100}, count: {type: integer, min: 1}}}",
		1)
	p, err := Load([]byte(withLimits))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	tool, ok := snap.Tool("update_record")
	if !ok {
		t.Fatal("update_record missing")
	}
	amount, ok := tool.Arguments["amount"]
	if !ok || amount.Type != "number" || !amount.HasMin || !amount.HasMax || amount.Min != 0 || amount.Max != 100 {
		t.Fatalf("amount = %+v, %v", amount, ok)
	}
	count, ok := tool.Arguments["count"]
	if !ok || count.Type != "integer" || !count.HasMin || count.HasMax || count.Min != 1 {
		t.Fatalf("count = %+v, %v", count, ok)
	}
	// Returned maps are copies.
	tool.Arguments["amount"] = ArgumentLimit{Type: "integer"}
	again, _ := snap.Tool("update_record")
	if again.Arguments["amount"].Type != "number" {
		t.Fatal("tool argument map is mutable")
	}

	tests := []struct {
		name string
		raw  string
		path string
		code string
	}{
		{"invalid type", strings.Replace(withLimits, "amount: {type: number", "amount: {type: decimal", 1), "tools[2].arguments[0].type", "invalid_type"},
		{"missing bound", strings.Replace(withLimits, "amount: {type: number, min: 0, max: 100}", "amount: {type: number}", 1), "tools[2].arguments[0]", "missing_limit"},
		{"min above max", strings.Replace(withLimits, "amount: {type: number, min: 0, max: 100}", "amount: {type: number, min: 100, max: 0}", 1), "tools[2].arguments[0].min", "invalid_limit"},
		{"fractional integer", strings.Replace(withLimits, "count: {type: integer, min: 1}", "count: {type: integer, min: 1.5}", 1), "tools[2].arguments[1].min", "invalid_limit"},
		{"non-finite bound", strings.Replace(withLimits, "amount: {type: number, min: 0, max: 100}", "amount: {type: number, min: .nan, max: 100}", 1), "tools[2].arguments[0].min", "invalid_limit"},
		{"invalid argument key", strings.Replace(withLimits, "amount: {type: number", "\"\": {type: number", 1), "tools[2].arguments[0]", "invalid_key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Load([]byte(tt.raw))
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			err = p.Validate()
			if err == nil {
				t.Fatal("expected error")
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("error type %T: %v", err, err)
			}
			if ve.Path != tt.path || ve.Code != tt.code {
				t.Fatalf("got %s/%s, want %s/%s", ve.Path, ve.Code, tt.path, tt.code)
			}
		})
	}
}

func TestRuleReferenceCurrent(t *testing.T) {
	generated, err := RuleReference()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", "..", "website", "content", "docs", "reference", "owasp-llm-2026.mdx")
	checked, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read generated reference: %v", err)
	}
	if string(checked) != string(generated) {
		t.Fatalf("generated rule reference is stale; run go generate ./internal/guard/policy")
	}
	text := string(generated)
	for _, want := range []string{
		"HW-INTENT-01", "HW-PII-02", "HW-SCHEMA-01", "HW-CONTEXT-01",
		"HW-DEPS-01", "HW-SOURCE-01", "HW-EVIDENCE-01",
		"Prompt Injection", "Sensitive Information Disclosure", "Excessive Agency",
		"Supply Chain", "Data and Model Poisoning", "Unbounded Consumption",
		"Misinformation", "Hidden Context Exposure", "Vector and Embedding Weaknesses",
		"Improper Output Handling", "https://genai.owasp.org/top-10-for-llm-applications-2026/",
		"not a certification or complete prevention", "Older edition mappings stay separate",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rule reference missing %q", want)
		}
	}
	if strings.Contains(text, "complete prevention.</") && !strings.Contains(text, "not a certification or complete prevention") {
		t.Fatal("certification wording")
	}
}
