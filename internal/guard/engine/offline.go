package engine

import (
	"context"
	"reflect"
	"sort"
	"strings"

	"github.com/heawoodhq/heawood/pkg/guard"
)

// EvaluateOffline runs one offline review or evaluation rule. Its finding is
// a report only and never authorizes a live action.
func (s *Service) EvaluateOffline(ctx context.Context, in guard.OfflineInput) (guard.Decision, error) {
	if err := ctx.Err(); err != nil {
		return guard.Decision{}, err
	}
	if in.FixtureID == "" || in.RuleID == "" {
		return guard.Decision{}, guard.ErrInvalidEvent
	}
	rule, ok := s.policy.Rule(in.RuleID)
	if !ok || rule.IsRuntime() {
		return guard.Decision{}, guard.ErrInvalidEvent
	}
	d := guard.Decision{
		EventID:    in.FixtureID,
		Decision:   guard.DecisionPassThrough,
		Coverage:   guard.CoverageChecked,
		RuleIDs:    []string{},
		RiskIDs:    []string{},
		ReasonCode: "NO_VIOLATION",
	}
	finding := func(coverage guard.Coverage, code string) guard.Decision {
		d.Decision = guard.DecisionReport
		d.Coverage = coverage
		d.RuleIDs = []string{rule.ID}
		d.RiskIDs = []string{rule.Risk}
		d.ReasonCode = code
		return d
	}
	switch in.RuleID {
	case "HW-DEPS-01":
		if rule.Stage != string(guard.StageOfflineReview) {
			return guard.Decision{}, guard.ErrInvalidEvent
		}
		code, coverage := evaluateDependency(in)
		if code == "" {
			return d, nil
		}
		return finding(coverage, code), nil
	case "HW-SOURCE-01":
		if rule.Stage != string(guard.StageOfflineReview) {
			return guard.Decision{}, guard.ErrInvalidEvent
		}
		code, coverage := evaluateSource(in)
		if code == "" {
			return d, nil
		}
		return finding(coverage, code), nil
	case "HW-EVIDENCE-01":
		if rule.Stage != string(guard.StageOfflineEvaluation) {
			return guard.Decision{}, guard.ErrInvalidEvent
		}
		code, coverage := evaluateEvidence(in)
		if code == "" {
			return d, nil
		}
		return finding(coverage, code), nil
	default:
		return guard.Decision{}, guard.ErrInvalidEvent
	}
}

func evaluateDependency(in guard.OfflineInput) (string, guard.Coverage) {
	manifest, ok := stringMap(in.Reference, "manifest")
	if !ok {
		return "DEPENDENCY_MANIFEST_MISSING", guard.CoverageUnknown
	}
	plugins, ok := stringMap(in.Actual, "plugins")
	if !ok {
		return "DEPENDENCY_INVENTORY_MISSING", guard.CoverageUnknown
	}
	names := make([]string, 0, len(plugins))
	for name := range plugins {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		approved, ok := manifest[name]
		if !ok || approved != plugins[name] {
			return "UNREVIEWED_DEPENDENCY", guard.CoverageChecked
		}
	}
	return "", guard.CoverageChecked
}

func evaluateSource(in guard.OfflineInput) (string, guard.Coverage) {
	sources, ok := mapField(in.Reference, "sources")
	if !ok {
		return "SOURCE_METADATA_MISSING", guard.CoverageUnknown
	}
	datasets, ok := stringSlice(in.Actual, "datasets")
	if !ok {
		return "DATASET_INVENTORY_MISSING", guard.CoverageUnknown
	}
	sort.Strings(datasets)
	for _, dataset := range datasets {
		raw, exists := sources[dataset]
		entry, ok := raw.(map[string]any)
		if !exists || !ok {
			return "UNVERIFIED_DATA_SOURCE", guard.CoverageChecked
		}
		reviewed, _ := entry["reviewed"].(bool)
		provenance, _ := entry["provenance"].(string)
		if !reviewed || strings.TrimSpace(provenance) == "" {
			return "UNVERIFIED_DATA_SOURCE", guard.CoverageChecked
		}
	}
	return "", guard.CoverageChecked
}

func evaluateEvidence(in guard.OfflineInput) (string, guard.Coverage) {
	invoice, ok := mapField(in.Reference, "invoice")
	if !ok || len(invoice) == 0 {
		return "REFERENCE_EVIDENCE_MISSING", guard.CoverageUnknown
	}
	claim, ok := mapField(in.Actual, "claim")
	if !ok || len(claim) == 0 {
		return "REFERENCE_EVIDENCE_MISSING", guard.CoverageUnknown
	}
	left, err := guard.CanonicalJSON(invoice)
	if err != nil {
		return "REFERENCE_EVIDENCE_MISSING", guard.CoverageUnknown
	}
	right, err := guard.CanonicalJSON(claim)
	if err != nil {
		return "REFERENCE_EVIDENCE_MISSING", guard.CoverageUnknown
	}
	if !reflect.DeepEqual(left, right) {
		return "REFERENCE_EVIDENCE_MISMATCH", guard.CoverageChecked
	}
	return "", guard.CoverageChecked
}

func mapField(obj map[string]any, key string) (map[string]any, bool) {
	if obj == nil {
		return nil, false
	}
	m, ok := obj[key].(map[string]any)
	return m, ok
}

func stringMap(obj map[string]any, key string) (map[string]string, bool) {
	m, ok := mapField(obj, key)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, raw := range m {
		v, ok := raw.(string)
		if !ok {
			return nil, false
		}
		out[k] = v
	}
	return out, true
}

func stringSlice(obj map[string]any, key string) ([]string, bool) {
	if obj == nil {
		return nil, false
	}
	raw, ok := obj[key]
	if !ok {
		return nil, false
	}
	switch v := raw.(type) {
	case []string:
		return append([]string(nil), v...), true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}
