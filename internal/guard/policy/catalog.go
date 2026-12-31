package policy

import (
	"bytes"
	"fmt"
	"io"
	"sort"

	owaspllm2026 "github.com/heawoodhq/heawood/policies/owasp-llm-2026"
	"gopkg.in/yaml.v3"
)

const (
	PackID         = "heawood/owasp-llm-2026"
	PackRevision   = "0.1-draft"
	maxCatalogSize = 1 << 20
)

// Rule describes one reviewed runtime rule in an embedded pack.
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
	validStage := map[string]bool{"before_transfer": true, "before_tool": true, "before_retrieval": true}
	validDecision := map[string]bool{"redact": true, "block": true, "request_approval": true}
	validFlag := map[string]bool{"inspect": true, "block": true, "rewrite": true, "approve": true, "observe_outcome": true}
	for i, r := range c.Rules {
		path := fmt.Sprintf("catalog.rules[%d]", i)
		if r.ID == "" {
			return nil, &ValidationError{Path: path + ".id", Code: "required"}
		}
		if seen[r.ID] {
			return nil, &ValidationError{Path: path + ".id", Code: "duplicate_rule"}
		}
		seen[r.ID] = true
		if !ruleIDPattern.MatchString(r.ID) {
			return nil, &ValidationError{Path: path + ".id", Code: "invalid_rule_id"}
		}
		if !riskPattern.MatchString(r.Risk) {
			return nil, &ValidationError{Path: path + ".risk", Code: "invalid_risk"}
		}
		if !validStage[r.Stage] {
			return nil, &ValidationError{Path: path + ".stage", Code: "invalid_stage"}
		}
		if r.When == "" {
			return nil, &ValidationError{Path: path + ".when", Code: "required"}
		}
		if !validDecision[r.Decision] {
			return nil, &ValidationError{Path: path + ".decision", Code: "invalid_decision"}
		}
		if len(r.Requires) == 0 {
			return nil, &ValidationError{Path: path + ".requires", Code: "must_not_be_empty"}
		}
		reqSeen := map[string]bool{}
		for j, f := range r.Requires {
			if !validFlag[f] {
				return nil, &ValidationError{Path: fmt.Sprintf("%s.requires[%d]", path, j), Code: "invalid_capability"}
			}
			if reqSeen[f] {
				return nil, &ValidationError{Path: fmt.Sprintf("%s.requires[%d]", path, j), Code: "duplicate_capability"}
			}
			reqSeen[f] = true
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
