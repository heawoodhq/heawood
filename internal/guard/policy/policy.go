// Package policy loads, validates and compiles the declarative guard policy.
// Error messages use field paths and stable codes, never supplied values.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxPolicySize = 1 << 20
	maxEntities   = 1000
)

var (
	ruleIDPattern        = regexp.MustCompile(`^HW-[A-Z0-9]+-[0-9]{2}$`)
	riskPattern          = regexp.MustCompile(`^[A-Z]{2,4}[0-9]{2}:[0-9]{4}$`)
	errMultipleDocuments = errors.New("multiple YAML documents")
)

// ValidationError is an actionable error with a field path and stable code.
type ValidationError struct {
	Path string
	Code string
}

func (e *ValidationError) Error() string {
	if e.Path == "" {
		return e.Code
	}
	return e.Path + ": " + e.Code
}

func verr(path, code string) error { return &ValidationError{Path: path, Code: code} }

type rawPolicy struct {
	Version      int                       `yaml:"version"`
	Mode         string                    `yaml:"mode"`
	Revision     string                    `yaml:"revision"`
	Packs        []rawPack                 `yaml:"packs"`
	Required     []string                  `yaml:"required"`
	Actors       map[string]rawActor       `yaml:"actors"`
	Tools        map[string]rawTool        `yaml:"tools"`
	Destinations map[string]rawDestination `yaml:"destinations"`
	Limits       rawLimits                 `yaml:"limits"`
	Audit        rawAudit                  `yaml:"audit"`
}

type rawPack struct {
	ID       string `yaml:"id"`
	Revision string `yaml:"revision"`
}

type rawActor struct {
	Tools []string `yaml:"tools"`
}

type rawTool struct {
	Effect      string                      `yaml:"effect"`
	Destination string                      `yaml:"destination"`
	Arguments   map[string]rawArgumentLimit `yaml:"arguments"`
}

type rawArgumentLimit struct {
	Type string   `yaml:"type"`
	Min  *float64 `yaml:"min"`
	Max  *float64 `yaml:"max"`
}

type rawDestination struct {
	AllowPII *bool `yaml:"allow_pii"`
}

type rawLimits struct {
	MaxToolAttemptsPerRun int `yaml:"max_tool_attempts_per_run"`
}

type rawAudit struct {
	Enabled     bool `yaml:"enabled"`
	RawPayloads bool `yaml:"raw_payloads"`
}

// Policy is a parsed but uncompiled policy document.
type Policy struct {
	raw      rawPolicy
	rawBytes []byte
}

// Load parses one strict YAML policy document.
func Load(raw []byte) (*Policy, error) {
	if len(raw) > maxPolicySize {
		return nil, verr("policy", "too_large")
	}
	var p rawPolicy
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, verr("policy", "parse_error")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, verr("policy", "multiple_documents")
		}
		return nil, verr("policy", "parse_error")
	}
	return &Policy{raw: p, rawBytes: append([]byte(nil), raw...)}, nil
}

// Validate checks semantic references and limits.
func (p *Policy) Validate() error {
	r := &p.raw
	if r.Version != 1 {
		return verr("version", "unsupported_version")
	}
	if r.Mode != "strict" && r.Mode != "observe" {
		return verr("mode", "invalid_mode")
	}
	if len(r.Revision) > 256 {
		return verr("revision", "too_long")
	}
	cat, err := EmbeddedCatalog()
	if err != nil {
		return err
	}
	ruleIDs := map[string]bool{}
	for _, rule := range cat.Rules {
		ruleIDs[rule.ID] = true
	}
	if len(r.Packs) == 0 {
		return verr("packs", "must_not_be_empty")
	}
	if len(r.Packs) > maxEntities {
		return verr("packs", "too_many")
	}
	seenPacks := map[string]bool{}
	for i, pack := range r.Packs {
		path := fmt.Sprintf("packs[%d]", i)
		if pack.ID != PackID {
			return verr(path+".id", "unsupported_pack")
		}
		if pack.Revision != PackRevision {
			return verr(path+".revision", "unsupported_pack_revision")
		}
		if seenPacks[pack.ID] {
			return verr(path+".id", "duplicate_pack")
		}
		seenPacks[pack.ID] = true
	}
	if len(r.Required) > maxEntities {
		return verr("required", "too_many")
	}
	seenRequired := map[string]bool{}
	for i, id := range r.Required {
		if !ruleIDs[id] {
			return verr(fmt.Sprintf("required[%d]", i), "unknown_rule")
		}
		if seenRequired[id] {
			return verr(fmt.Sprintf("required[%d]", i), "duplicate_rule")
		}
		seenRequired[id] = true
	}

	if len(r.Actors) > maxEntities || len(r.Tools) > maxEntities || len(r.Destinations) > maxEntities {
		return verr("policy", "too_many_entities")
	}
	destKeys := sortedKeys(r.Destinations)
	for i, name := range destKeys {
		if err := validKey(name); err != nil {
			return verr(fmt.Sprintf("destinations[%d]", i), "invalid_key")
		}
		d := r.Destinations[name]
		if d.AllowPII == nil {
			return verr(fmt.Sprintf("destinations[%d].allow_pii", i), "required")
		}
	}
	toolKeys := sortedKeys(r.Tools)
	for i, name := range toolKeys {
		path := fmt.Sprintf("tools[%d]", i)
		if err := validKey(name); err != nil {
			return verr(path, "invalid_key")
		}
		t := r.Tools[name]
		switch t.Effect {
		case "read", "write", "destructive":
		default:
			return verr(path+".effect", "invalid_effect")
		}
		if t.Destination == "" {
			return verr(path+".destination", "required")
		}
		if _, ok := r.Destinations[t.Destination]; !ok {
			return verr(path+".destination", "unknown_destination")
		}
		if len(t.Arguments) > 256 {
			return verr(path+".arguments", "too_many")
		}
		argKeys := sortedKeys(t.Arguments)
		for j, arg := range argKeys {
			apath := fmt.Sprintf("%s.arguments[%d]", path, j)
			if err := validKey(arg); err != nil {
				return verr(apath, "invalid_key")
			}
			lim := t.Arguments[arg]
			switch lim.Type {
			case "number", "integer":
			default:
				return verr(apath+".type", "invalid_type")
			}
			if lim.Min == nil && lim.Max == nil {
				return verr(apath, "missing_limit")
			}
			for _, bound := range []struct {
				name string
				v    *float64
			}{{"min", lim.Min}, {"max", lim.Max}} {
				if bound.v == nil {
					continue
				}
				v := *bound.v
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return verr(apath+"."+bound.name, "invalid_limit")
				}
				if lim.Type == "integer" && math.Trunc(v) != v {
					return verr(apath+"."+bound.name, "invalid_limit")
				}
			}
			if lim.Min != nil && lim.Max != nil && *lim.Min > *lim.Max {
				return verr(apath+".min", "invalid_limit")
			}
		}
	}
	actorKeys := sortedKeys(r.Actors)
	for i, name := range actorKeys {
		path := fmt.Sprintf("actors[%d]", i)
		if err := validKey(name); err != nil {
			return verr(path, "invalid_key")
		}
		seenTools := map[string]bool{}
		for j, tool := range r.Actors[name].Tools {
			tpath := fmt.Sprintf("%s.tools[%d]", path, j)
			if _, ok := r.Tools[tool]; !ok {
				return verr(tpath, "unknown_tool")
			}
			if seenTools[tool] {
				return verr(tpath, "duplicate_tool")
			}
			seenTools[tool] = true
		}
	}
	if r.Limits.MaxToolAttemptsPerRun <= 0 {
		return verr("limits.max_tool_attempts_per_run", "must_be_positive")
	}
	if r.Audit.RawPayloads {
		return verr("audit.raw_payloads", "raw_payloads_not_supported")
	}
	return nil
}

func validKey(s string) error {
	if s == "" || len(s) > 256 {
		return errors.New("invalid key")
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ActorConfig is the compiled actor allowlist.
type ActorConfig struct {
	Tools map[string]bool
}

// ArgumentLimit is one compiled numeric argument constraint.
type ArgumentLimit struct {
	Type   string
	Min    float64
	Max    float64
	HasMin bool
	HasMax bool
}

// ToolConfig is the compiled tool classification.
type ToolConfig struct {
	Effect      string
	Destination string
	Arguments   map[string]ArgumentLimit
}

// DestinationConfig is the compiled destination classification.
type DestinationConfig struct {
	AllowPII bool
}

// Snapshot is an immutable compiled policy for one session or request.
type Snapshot struct {
	revision     string
	mode         string
	required     []string
	actors       map[string]ActorConfig
	tools        map[string]ToolConfig
	destinations map[string]DestinationConfig
	maxAttempts  int
	audit        bool
	rules        map[string]Rule
	ruleOrder    []string
}

// Compile validates and snapshots the policy with the embedded pack.
func (p *Policy) Compile() (*Snapshot, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	cat, err := EmbeddedCatalog()
	if err != nil {
		return nil, err
	}
	r := &p.raw
	revision := r.Revision
	if revision == "" {
		sum := sha256.Sum256(p.rawBytes)
		revision = "sha256-" + hex.EncodeToString(sum[:8])
	}
	s := &Snapshot{
		revision:     revision,
		mode:         r.Mode,
		required:     append([]string(nil), r.Required...),
		actors:       make(map[string]ActorConfig, len(r.Actors)),
		tools:        make(map[string]ToolConfig, len(r.Tools)),
		destinations: make(map[string]DestinationConfig, len(r.Destinations)),
		maxAttempts:  r.Limits.MaxToolAttemptsPerRun,
		audit:        r.Audit.Enabled,
		rules:        make(map[string]Rule, len(cat.Rules)),
		ruleOrder:    make([]string, 0, len(cat.Rules)),
	}
	for name, a := range r.Actors {
		tools := make(map[string]bool, len(a.Tools))
		for _, t := range a.Tools {
			tools[t] = true
		}
		s.actors[name] = ActorConfig{Tools: tools}
	}
	for name, t := range r.Tools {
		limits := make(map[string]ArgumentLimit, len(t.Arguments))
		for arg, lim := range t.Arguments {
			compiled := ArgumentLimit{Type: lim.Type}
			if lim.Min != nil {
				compiled.Min = *lim.Min
				compiled.HasMin = true
			}
			if lim.Max != nil {
				compiled.Max = *lim.Max
				compiled.HasMax = true
			}
			limits[arg] = compiled
		}
		s.tools[name] = ToolConfig{Effect: t.Effect, Destination: t.Destination, Arguments: limits}
	}
	for name, d := range r.Destinations {
		s.destinations[name] = DestinationConfig{AllowPII: d.AllowPII != nil && *d.AllowPII}
	}
	for _, rule := range cat.SortedRules() {
		s.rules[rule.ID] = rule
		s.ruleOrder = append(s.ruleOrder, rule.ID)
	}
	return s, nil
}

// LoadFile reads, validates and compiles a policy file.
func LoadFile(path string) (*Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, verr("policy", "read_failed")
	}
	p, err := Load(raw)
	if err != nil {
		return nil, err
	}
	return p.Compile()
}

// Starter returns the starter policy written by heawood guard init.
func Starter() []byte {
	return []byte(`version: 1
mode: strict
packs:
  - id: heawood/owasp-llm-2026
    revision: 0.1-draft
required: [HW-TOOL-01, HW-PII-01]
actors:
  support:
    tools: [read_record, update_record]
tools:
  read_record: {effect: read, destination: local}
  update_record: {effect: destructive, destination: local}
  delete_record: {effect: destructive, destination: local}
destinations:
  local: {allow_pii: true}
  external_model: {allow_pii: false}
limits:
  max_tool_attempts_per_run: 20
audit:
  enabled: true
  raw_payloads: false
`)
}

func (s *Snapshot) Revision() string     { return s.revision }
func (s *Snapshot) Mode() string         { return s.mode }
func (s *Snapshot) MaxToolAttempts() int { return s.maxAttempts }
func (s *Snapshot) AuditEnabled() bool   { return s.audit }
func (s *Snapshot) Required() []string   { return append([]string(nil), s.required...) }
func (s *Snapshot) RuleOrder() []string  { return append([]string(nil), s.ruleOrder...) }

// Rule returns metadata for a rule ID.
func (s *Snapshot) Rule(id string) (Rule, bool) {
	r, ok := s.rules[id]
	return r, ok
}

// Rules returns all pack rules in stable ID order.
func (s *Snapshot) Rules() []Rule {
	out := make([]Rule, 0, len(s.ruleOrder))
	for _, id := range s.ruleOrder {
		out = append(out, s.rules[id])
	}
	return out
}

// Actor returns an actor allowlist if declared.
func (s *Snapshot) Actor(name string) (ActorConfig, bool) {
	a, ok := s.actors[name]
	if !ok {
		return ActorConfig{}, false
	}
	tools := make(map[string]bool, len(a.Tools))
	for k, v := range a.Tools {
		tools[k] = v
	}
	return ActorConfig{Tools: tools}, true
}

// Tool returns a tool classification if declared.
func (s *Snapshot) Tool(name string) (ToolConfig, bool) {
	t, ok := s.tools[name]
	if !ok {
		return ToolConfig{}, false
	}
	if t.Arguments != nil {
		limits := make(map[string]ArgumentLimit, len(t.Arguments))
		for k, v := range t.Arguments {
			limits[k] = v
		}
		t.Arguments = limits
	}
	return t, true
}

// IsRequired reports whether a rule ID is mandatory in this policy.
func (s *Snapshot) IsRequired(id string) bool {
	for _, required := range s.required {
		if required == id {
			return true
		}
	}
	return false
}

// Destination returns a destination classification if declared.
func (s *Snapshot) Destination(name string) (DestinationConfig, bool) {
	d, ok := s.destinations[name]
	return d, ok
}
