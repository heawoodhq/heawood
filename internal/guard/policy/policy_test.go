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
	if cat.Pack != PackID || cat.Revision != PackRevision || len(cat.Rules) != 6 {
		t.Fatalf("catalog = %+v", cat)
	}
	snap, err := LoadFile(filepath.Join("testdata", "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Revision() != "fixture-v1" || snap.Mode() != "strict" || snap.MaxToolAttempts() != 20 || !snap.AuditEnabled() {
		t.Fatalf("snapshot = %+v", snap)
	}
	if len(snap.Rules()) != 6 {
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
