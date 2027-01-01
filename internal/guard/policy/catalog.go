package policy

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	owaspllm2026 "github.com/heawoodhq/heawood/policies/owasp-llm-2026"
	"gopkg.in/yaml.v3"
)

const (
	PackID         = "heawood/owasp-llm-2026"
	PackRevision   = "0.1-draft"
	maxCatalogSize = 1 << 20
)

// Rule describes one reviewed rule in an embedded pack.
type Rule struct {
	ID         string   `yaml:"id"`
	Risk       string   `yaml:"risk"`
	Stage      string   `yaml:"stage"`
	When       string   `yaml:"when"`
	Decision   string   `yaml:"decision"`
	Requires   []string `yaml:"requires"`
	Test       string   `yaml:"test"`
	Limitation string   `yaml:"limitation"`
}

// IsRuntime reports whether the rule checks a live agent boundary rather than
// an offline review or evaluation input.
func (r Rule) IsRuntime() bool {
	switch r.Stage {
	case "before_transfer", "before_tool", "before_retrieval":
		return true
	default:
		return false
	}
}

// MinProtocolMinor returns the smallest negotiated protocol minor that can
// supply the trusted facts this predicate needs.
func (r Rule) MinProtocolMinor() int {
	switch r.When {
	case "untrusted_write_origin", "split_marker_transfer":
		return 1
	default:
		return 0
	}
}

type predicate struct {
	stage    string
	decision string
}

var knownPredicates = map[string]predicate{
	"argument_schema_violation":    {"before_tool", "block"},
	"destructive_without_approval": {"before_tool", "request_approval"},
	"pii_transfer":                 {"before_transfer", "redact"},
	"reference_evidence_mismatch":  {"offline_evaluation", "report"},
	"retrieval_scope_denied":       {"before_retrieval", "block"},
	"secret_transfer":              {"before_transfer", "block"},
	"split_marker_transfer":        {"before_transfer", "block"},
	"structured_pii_transfer":      {"before_transfer", "block"},
	"tool_budget_exceeded":         {"before_tool", "block"},
	"tool_not_permitted":           {"before_tool", "block"},
	"unreviewed_dependency":        {"offline_review", "report"},
	"untrusted_write_origin":       {"before_tool", "block"},
	"unverified_data_source":       {"offline_review", "report"},
}

var decisionCapabilities = map[string][]string{
	"block":            {"inspect", "block"},
	"redact":           {"inspect", "rewrite"},
	"request_approval": {"inspect", "approve"},
	"report":           {"inspect"},
}

// Catalog is one versioned rule pack.
type Catalog struct {
	Pack     string `yaml:"pack"`
	Revision string `yaml:"revision"`
	Rules    []Rule `yaml:"rules"`
}

// EmbeddedCatalog returns the reviewed pack embedded in the binary.
func EmbeddedCatalog() (*Catalog, error) {
	c, err := ParseCatalog(owaspllm2026.Catalog)
	if err != nil {
		return nil, fmt.Errorf("embedded policy pack: %w", err)
	}
	return c, nil
}

// ParseCatalog validates one pack catalogue.
func ParseCatalog(raw []byte) (*Catalog, error) {
	if len(raw) > maxCatalogSize {
		return nil, &ValidationError{Path: "catalog", Code: "too_large"}
	}
	var c Catalog
	if err := decodeStrict(raw, &c); err != nil {
		return nil, &ValidationError{Path: "catalog", Code: "parse_error"}
	}
	if c.Pack != PackID {
		return nil, &ValidationError{Path: "catalog.pack", Code: "unsupported_pack"}
	}
	if c.Revision != PackRevision {
		return nil, &ValidationError{Path: "catalog.revision", Code: "unsupported_pack_revision"}
	}
	if len(c.Rules) == 0 {
		return nil, &ValidationError{Path: "catalog.rules", Code: "must_not_be_empty"}
	}
	seen := map[string]bool{}
	validStage := map[string]bool{
		"before_transfer": true, "before_tool": true, "before_retrieval": true,
		"offline_review": true, "offline_evaluation": true,
	}
	for i, r := range c.Rules {
		field := fmt.Sprintf("catalog.rules[%d]", i)
		if r.ID == "" {
			return nil, &ValidationError{Path: field + ".id", Code: "required"}
		}
		if seen[r.ID] {
			return nil, &ValidationError{Path: field + ".id", Code: "duplicate_rule"}
		}
		seen[r.ID] = true
		if !ruleIDPattern.MatchString(r.ID) {
			return nil, &ValidationError{Path: field + ".id", Code: "invalid_rule_id"}
		}
		if !riskPattern.MatchString(r.Risk) {
			return nil, &ValidationError{Path: field + ".risk", Code: "invalid_risk"}
		}
		if _, ok := RiskInfoFor(r.Risk); !ok {
			return nil, &ValidationError{Path: field + ".risk", Code: "unknown_risk"}
		}
		if !validStage[r.Stage] {
			return nil, &ValidationError{Path: field + ".stage", Code: "invalid_stage"}
		}
		if r.When == "" {
			return nil, &ValidationError{Path: field + ".when", Code: "required"}
		}
		pred, ok := knownPredicates[r.When]
		if !ok {
			return nil, &ValidationError{Path: field + ".when", Code: "unknown_predicate"}
		}
		if _, ok := decisionCapabilities[r.Decision]; !ok {
			return nil, &ValidationError{Path: field + ".decision", Code: "invalid_decision"}
		}
		if pred.stage != r.Stage || pred.decision != r.Decision {
			return nil, &ValidationError{Path: field + ".decision", Code: "unsupported_stage_decision"}
		}
		requiredCaps := decisionCapabilities[r.Decision]
		allowedCaps := make(map[string]bool, len(requiredCaps))
		for _, f := range requiredCaps {
			allowedCaps[f] = true
		}
		if len(r.Requires) == 0 {
			return nil, &ValidationError{Path: field + ".requires", Code: "must_not_be_empty"}
		}
		reqSeen := map[string]bool{}
		for j, f := range r.Requires {
			capPath := fmt.Sprintf("%s.requires[%d]", field, j)
			if !allowedCaps[f] {
				return nil, &ValidationError{Path: capPath, Code: "invalid_capability"}
			}
			if reqSeen[f] {
				return nil, &ValidationError{Path: capPath, Code: "duplicate_capability"}
			}
			reqSeen[f] = true
		}
		for _, f := range requiredCaps {
			if !reqSeen[f] {
				return nil, &ValidationError{Path: field + ".requires", Code: "missing_capability"}
			}
		}
		expectedTest := "fixtures/guard/owasp-llm-2026/" + r.ID
		if r.Test == "" {
			return nil, &ValidationError{Path: field + ".test", Code: "required"}
		}
		if r.Test != expectedTest || path.Clean(r.Test) != r.Test || strings.Contains(r.Test, "\\") || strings.HasPrefix(r.Test, "/") {
			return nil, &ValidationError{Path: field + ".test", Code: "invalid_test_path"}
		}
	}
	return &c, nil
}

// SortedRules returns rules in stable ID order.
func (c *Catalog) SortedRules() []Rule {
	out := append([]Rule(nil), c.Rules...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func decodeStrict(raw []byte, dst any) error {
	if len(raw) > maxCatalogSize {
		return io.ErrShortBuffer
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errMultipleDocuments
		}
		return err
	}
	return nil
}
