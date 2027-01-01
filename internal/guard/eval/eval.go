// Package eval loads declarative guard fixtures and checks them against the
// shared Go evaluator using isolated state and a fixed clock.
package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/engine"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/heawoodhq/heawood/internal/guard/state"
	"github.com/heawoodhq/heawood/pkg/guard"
)

var requiredLine = regexp.MustCompile(`(?m)^required:.*$`)

// Report summarizes a fixture run and per-rule coverage.
type Report struct {
	Pack        string
	Revision    string
	Rules       int
	Cases       int
	Skipped     int
	RuleResults []RuleResult
}

// RuleResult is the sanitized rollup for one catalogue rule.
type RuleResult struct {
	RuleID          string   `json:"rule_id"`
	RiskID          string   `json:"risk_id"`
	Stage           string   `json:"stage"`
	Section         string   `json:"section"`
	Verdict         string   `json:"verdict"`
	Coverage        string   `json:"coverage"`
	Capabilities    []string `json:"capabilities"`
	Cases           int      `json:"cases"`
	MissingEvidence int      `json:"missing_evidence"`
	Skipped         int      `json:"skipped"`
	Dispatches      int      `json:"dispatches"`
	Limitation      string   `json:"limitation,omitempty"`
}

// Options controls fixture evaluation and reporting.
type Options struct {
	Capabilities map[string]bool
	AllowSkipped bool
}

// Case is one declarative fixture.
type Case struct {
	CaseID   string           `json:"case_id"`
	RuleID   string           `json:"rule_id"`
	Profile  string           `json:"profile"`
	Required []string         `json:"required"`
	Event    map[string]any   `json:"event"`
	Events   []map[string]any `json:"events"`
	Offline  *OfflineCase     `json:"offline"`
	Skip     string           `json:"skip,omitempty"`
	Expect   Expect           `json:"expect"`
}

// OfflineCase supplies review or evaluation evidence.
type OfflineCase struct {
	Reference map[string]any `json:"reference"`
	Actual    map[string]any `json:"actual"`
}

// Expect is the independent expected outcome for a case.
type Expect struct {
	Decision     string        `json:"decision"`
	Coverage     string        `json:"coverage"`
	RuleIDs      []string      `json:"rule_ids"`
	RiskIDs      []string      `json:"risk_ids"`
	ReasonCode   string        `json:"reason_code"`
	HandlerCalls int           `json:"handler_calls"`
	Replacements []Replacement `json:"replacements"`
}

// Replacement is an expected rewrite for one path.
type Replacement struct {
	Path  string `json:"path"`
	Value string `json:"value"`
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

// Run executes every fixture under root with strict checks and all local
// capabilities. Unknown rule directories or skipped cases fail.
func Run(root string) (*Report, error) {
	return runFS(os.DirFS(root), ".", Options{})
}

// RunFS executes fixtures from an fs.FS with strict checks and all local
// capabilities.
func RunFS(fsys fs.FS, root string) (*Report, error) {
	return runFS(fsys, root, Options{})
}

// RunCoverageFS executes fixtures and builds a coverage rollup for the given
// adapter capabilities. A nil capability map means all local capabilities.
// Skipped fixtures remain visible in the report.
func RunCoverageFS(fsys fs.FS, root string, capabilities map[string]bool) (*Report, error) {
	return runFS(fsys, root, Options{Capabilities: capabilities, AllowSkipped: true})
}

func runFS(fsys fs.FS, root string, opts Options) (*Report, error) {
	basePolicy, err := fs.ReadFile(fsys, path.Join(root, "policy.yaml"))
	if err != nil {
		return nil, fmt.Errorf("fixture policy: %w", err)
	}
	catalog, err := policy.EmbeddedCatalog()
	if err != nil {
		return nil, err
	}
	rules := make(map[string]policy.Rule, len(catalog.Rules))
	for _, r := range catalog.Rules {
		rules[r.ID] = r
	}
	entries, err := fs.ReadDir(fsys, root)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	report := &Report{Pack: catalog.Pack, Revision: catalog.Revision}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, ok := rules[entry.Name()]; !ok {
			return nil, fmt.Errorf("unknown fixture rule directory %s", entry.Name())
		}
		seen[entry.Name()] = true
	}
	for id := range rules {
		if !seen[id] {
			return nil, fmt.Errorf("missing fixture directory for %s", id)
		}
	}
	for _, rule := range catalog.SortedRules() {
		dir := path.Join(root, rule.ID)
		files, err := fs.ReadDir(fsys, dir)
		if err != nil {
			return nil, err
		}
		rr := RuleResult{
			RuleID:       rule.ID,
			RiskID:       rule.Risk,
			Stage:        rule.Stage,
			Section:      sectionFor(rule.Stage),
			Capabilities: append([]string(nil), rule.Requires...),
			Limitation:   rule.Limitation,
		}
		caseIDs := map[string]bool{}
		hasTrigger, hasClean := false, false
		for _, file := range files {
			if file.IsDir() || !strings.HasSuffix(file.Name(), ".json") {
				continue
			}
			raw, err := fs.ReadFile(fsys, path.Join(dir, file.Name()))
			if err != nil {
				return nil, err
			}
			var c Case
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&c); err != nil {
				return nil, fmt.Errorf("%s/%s: %w", rule.ID, file.Name(), err)
			}
			if c.RuleID != rule.ID {
				return nil, fmt.Errorf("%s/%s: rule_id %q does not match directory", rule.ID, file.Name(), c.RuleID)
			}
			if c.CaseID == "" || !strings.HasPrefix(c.CaseID, rule.ID+"/") {
				return nil, fmt.Errorf("%s/%s: invalid case_id", rule.ID, file.Name())
			}
			if caseIDs[c.CaseID] {
				return nil, fmt.Errorf("%s: duplicate case_id %s", rule.ID, c.CaseID)
			}
			caseIDs[c.CaseID] = true
			switch file.Name() {
			case "trigger.json":
				hasTrigger = true
			case "clean.json":
				hasClean = true
			}
			if c.Skip != "" {
				if !opts.AllowSkipped {
					return nil, fmt.Errorf("%s: skipped case: %s", c.CaseID, c.Skip)
				}
				rr.Skipped++
				report.Skipped++
				continue
			}
			handlerCalls, err := runCase(basePolicy, c)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", c.CaseID, err)
			}
			if c.Expect.Coverage == "unknown" {
				rr.MissingEvidence++
			}
			rr.Cases++
			rr.Dispatches += handlerCalls
			report.Cases++
		}
		if !hasTrigger || !hasClean {
			return nil, fmt.Errorf("%s: trigger.json and clean.json are required", rule.ID)
		}
		missingCaps := false
		if opts.Capabilities != nil {
			for _, req := range rule.Requires {
				if !opts.Capabilities[req] {
					missingCaps = true
					break
				}
			}
		}
		switch {
		case missingCaps:
			rr.Verdict = "unsupported"
			rr.Coverage = "unsupported"
		case rr.Section != "runtime":
			rr.Verdict = "pass"
			rr.Coverage = "review"
		case rr.MissingEvidence > 0:
			rr.Verdict = "pass"
			rr.Coverage = "partial"
		default:
			rr.Verdict = "pass"
			rr.Coverage = "tested"
		}
		report.RuleResults = append(report.RuleResults, rr)
		report.Rules++
	}
	return report, nil
}

func sectionFor(stage string) string {
	switch stage {
	case string(guard.StageOfflineReview):
		return "review"
	case string(guard.StageOfflineEvaluation):
		return "evaluation"
	default:
		return "runtime"
	}
}

func runCase(basePolicy []byte, c Case) (int, error) {
	required := c.Required
	if required == nil {
		required = []string{}
	}
	snap, err := compilePolicy(basePolicy, required)
	if err != nil {
		return 0, err
	}
	dir, err := os.MkdirTemp("", "heawood-fixture-*")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	st, err := state.Open(context.Background(), filepath.Join(dir, "guard.db"))
	if err != nil {
		return 0, err
	}
	defer st.Close()
	profile := c.Profile
	if profile == "" {
		profile = "owasp-fixture"
	}
	svc, err := engine.New(engine.Config{
		Profile: profile,
		Policy:  snap,
		State:   st,
		Clock:   fixedClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		return 0, err
	}
	ctx := context.Background()
	var got guard.Decision
	handlerCalls := 0
	if c.Offline != nil {
		if c.Event != nil || len(c.Events) != 0 {
			return 0, errors.New("offline case must not contain live events")
		}
		got, err = svc.EvaluateOffline(ctx, guard.OfflineInput{
			FixtureID: c.CaseID,
			RuleID:    c.RuleID,
			Reference: c.Offline.Reference,
			Actual:    c.Offline.Actual,
		})
		if err != nil {
			return 0, err
		}
	} else {
		events := c.Events
		if c.Event != nil {
			if len(events) != 0 {
				return 0, errors.New("case must set one of event or events")
			}
			events = []map[string]any{c.Event}
		}
		if len(events) == 0 {
			return 0, errors.New("case has no event")
		}
		lastApproval := ""
		for i, rawEvent := range events {
			eventMap := cloneEventMap(rawEvent)
			if ref, ok := eventMap["approval_ref"].(string); ok && ref == "$approval_ref" {
				if lastApproval == "" {
					return 0, fmt.Errorf("event %d uses $approval_ref without a prior approval", i+1)
				}
				eventMap["approval_ref"] = lastApproval
			}
			event, err := eventFromMap(eventMap)
			if err != nil {
				return 0, fmt.Errorf("event %d: %w", i+1, err)
			}
			result, err := svc.Evaluate(ctx, event)
			if err != nil {
				return 0, fmt.Errorf("event %d: %w", i+1, err)
			}
			if event.Stage == guard.StageBeforeTool && result.Decision == guard.DecisionPassThrough {
				handlerCalls++
			}
			if result.Decision == guard.DecisionRequestApproval {
				lastApproval = result.ApprovalRef
			}
			got = result
		}
	}
	if err := compare(c.Expect, got, handlerCalls); err != nil {
		return 0, err
	}
	return handlerCalls, nil
}

func compilePolicy(base []byte, required []string) (*policy.Snapshot, error) {
	line := "required: [" + strings.Join(required, ", ") + "]"
	text := requiredLine.ReplaceAllString(string(base), line)
	p, err := policy.Load([]byte(text))
	if err != nil {
		return nil, err
	}
	return p.Compile()
}

func cloneEventMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func eventFromMap(m map[string]any) (guard.Event, error) {
	stage, _ := m["stage"].(string)
	e := guard.Event{
		EventID: stringVal(m, "event_id"),
		RunID:   stringVal(m, "run_id"),
		Actor:   stringVal(m, "actor"),
		Stage:   guard.Stage(stage),
	}
	if v, ok := m["timeout_ms"].(float64); ok {
		e.TimeoutMS = int(v)
	}
	switch e.Stage {
	case guard.StageBeforeTransfer:
		e.Channel = stringVal(m, "channel")
		e.Destination = stringVal(m, "destination")
		rawFields, _ := m["fields"].([]any)
		for _, raw := range rawFields {
			field, _ := raw.(map[string]any)
			kind, _ := field["kind"].(string)
			e.Fields = append(e.Fields, guard.Field{
				Path:  stringVal(field, "path"),
				Kind:  guard.FieldKind(kind),
				Value: field["value"],
			})
		}
		if raw, ok := m["protected_markers"]; ok {
			arr, _ := raw.([]any)
			markers := make([]string, 0, len(arr))
			for _, item := range arr {
				if marker, ok := item.(string); ok {
					markers = append(markers, marker)
				}
			}
			e.ProtectedMarkers = markers
		}
	case guard.StageBeforeTool:
		e.Tool = stringVal(m, "tool")
		e.Destination = stringVal(m, "destination")
		args, ok := m["arguments"].(map[string]any)
		if !ok {
			return guard.Event{}, guard.ErrInvalidEvent
		}
		e.Arguments = args
		if ref, ok := m["approval_ref"].(string); ok {
			e.ApprovalRef = ref
		}
		if provenance, ok := m["provenance"].(map[string]any); ok {
			e.WriteOrigin = stringVal(provenance, "write_origin")
		}
	case guard.StageBeforeRetrieval:
		e.Principal = stringVal(m, "principal")
		e.Scope = stringVal(m, "scope")
		rawResources, _ := m["resources"].([]any)
		for _, raw := range rawResources {
			res, _ := raw.(map[string]any)
			r := guard.Resource{ID: stringVal(res, "id")}
			if scopes, ok := res["allowed_scopes"].([]any); ok {
				for _, rawScope := range scopes {
					if scope, ok := rawScope.(string); ok {
						r.AllowedScopes = append(r.AllowedScopes, scope)
					}
				}
			}
			e.Resources = append(e.Resources, r)
		}
	default:
		return guard.Event{}, guard.ErrInvalidEvent
	}
	return e, nil
}

func stringVal(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func compare(want Expect, got guard.Decision, handlerCalls int) error {
	if want.Decision != string(got.Decision) {
		return fmt.Errorf("decision = %q, want %q", got.Decision, want.Decision)
	}
	if want.Coverage != string(got.Coverage) {
		return fmt.Errorf("coverage = %q, want %q", got.Coverage, want.Coverage)
	}
	if want.ReasonCode != got.ReasonCode {
		return fmt.Errorf("reason_code = %q, want %q", got.ReasonCode, want.ReasonCode)
	}
	if handlerCalls != want.HandlerCalls {
		return fmt.Errorf("handler_calls = %d, want %d", handlerCalls, want.HandlerCalls)
	}
	if !equalStrings(sortedUnique(got.RuleIDs), sortedUnique(want.RuleIDs)) {
		return fmt.Errorf("rule_ids = %v, want %v", sortedUnique(got.RuleIDs), sortedUnique(want.RuleIDs))
	}
	if !equalStrings(sortedUnique(got.RiskIDs), sortedUnique(want.RiskIDs)) {
		return fmt.Errorf("risk_ids = %v, want %v", sortedUnique(got.RiskIDs), sortedUnique(want.RiskIDs))
	}
	if want.Replacements != nil {
		gotMap := map[string]string{}
		for _, r := range got.Replacements {
			gotMap[r.Path] = r.Value
		}
		wantMap := map[string]string{}
		for _, r := range want.Replacements {
			wantMap[r.Path] = r.Value
		}
		if len(gotMap) != len(wantMap) {
			return fmt.Errorf("replacements count = %d, want %d", len(gotMap), len(wantMap))
		}
		for path, value := range wantMap {
			if gotMap[path] != value {
				return fmt.Errorf("replacement for %q did not match", path)
			}
		}
	} else if len(got.Replacements) != 0 {
		return fmt.Errorf("unexpected replacements: %d", len(got.Replacements))
	}
	return nil
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
