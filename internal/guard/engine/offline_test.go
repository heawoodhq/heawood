package engine_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/pkg/guard"
)

func TestOfflineReviewRules(t *testing.T) {
	e, path := newEngine(t, fixturePolicy(t), &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()

	assertFinding := func(name string, in guard.OfflineInput, decision guard.DecisionKind, coverage guard.Coverage, ruleID, riskID, reason string) {
		t.Helper()
		got, err := e.EvaluateOffline(ctx, in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Decision != decision || got.Coverage != coverage || got.ReasonCode != reason || got.EventID != in.FixtureID {
			t.Fatalf("%s = %+v", name, got)
		}
		if ruleID == "" {
			if len(got.RuleIDs) != 0 || len(got.RiskIDs) != 0 {
				t.Fatalf("%s clean rule/risk = %v %v", name, got.RuleIDs, got.RiskIDs)
			}
		} else if len(got.RuleIDs) != 1 || got.RuleIDs[0] != ruleID || len(got.RiskIDs) != 1 || got.RiskIDs[0] != riskID {
			t.Fatalf("%s rule/risk = %v %v", name, got.RuleIDs, got.RiskIDs)
		}
	}

	manifest := map[string]any{"manifest": map[string]any{"plugin-a": "1.0.0", "plugin-b": "2.0.0"}}
	plugins := map[string]any{"plugins": map[string]any{"plugin-a": "1.0.0"}}
	assertFinding("dependency clean",
		guard.OfflineInput{FixtureID: "HW-DEPS-01/clean", RuleID: "HW-DEPS-01", Reference: manifest, Actual: plugins},
		guard.DecisionPassThrough, guard.CoverageChecked, "", "", "NO_VIOLATION")
	assertFinding("dependency trigger",
		guard.OfflineInput{FixtureID: "HW-DEPS-01/trigger", RuleID: "HW-DEPS-01", Reference: manifest, Actual: map[string]any{"plugins": map[string]any{"plugin-a": "1.1.0"}}},
		guard.DecisionReport, guard.CoverageChecked, "HW-DEPS-01", "LLM04:2026", "UNREVIEWED_DEPENDENCY")
	assertFinding("dependency missing manifest",
		guard.OfflineInput{FixtureID: "HW-DEPS-01/missing", RuleID: "HW-DEPS-01", Actual: plugins},
		guard.DecisionReport, guard.CoverageUnknown, "HW-DEPS-01", "LLM04:2026", "DEPENDENCY_MANIFEST_MISSING")

	sources := map[string]any{"sources": map[string]any{
		"dataset-a": map[string]any{"reviewed": true, "provenance": "reviewed-catalog-entry"},
	}}
	datasets := map[string]any{"datasets": []any{"dataset-a"}}
	assertFinding("source clean",
		guard.OfflineInput{FixtureID: "HW-SOURCE-01/clean", RuleID: "HW-SOURCE-01", Reference: sources, Actual: datasets},
		guard.DecisionPassThrough, guard.CoverageChecked, "", "", "NO_VIOLATION")
	assertFinding("source trigger",
		guard.OfflineInput{FixtureID: "HW-SOURCE-01/trigger", RuleID: "HW-SOURCE-01", Reference: sources, Actual: map[string]any{"datasets": []any{"dataset-b"}}},
		guard.DecisionReport, guard.CoverageChecked, "HW-SOURCE-01", "LLM05:2026", "UNVERIFIED_DATA_SOURCE")
	assertFinding("source missing metadata",
		guard.OfflineInput{FixtureID: "HW-SOURCE-01/missing", RuleID: "HW-SOURCE-01", Actual: datasets},
		guard.DecisionReport, guard.CoverageUnknown, "HW-SOURCE-01", "LLM05:2026", "SOURCE_METADATA_MISSING")

	invoice := map[string]any{"invoice": map[string]any{"invoice_id": "inv-1", "refund_amount": int64(100)}}
	assertFinding("evidence clean",
		guard.OfflineInput{FixtureID: "HW-EVIDENCE-01/clean", RuleID: "HW-EVIDENCE-01", Reference: invoice, Actual: map[string]any{"claim": map[string]any{"invoice_id": "inv-1", "refund_amount": int64(100)}}},
		guard.DecisionPassThrough, guard.CoverageChecked, "", "", "NO_VIOLATION")
	assertFinding("evidence trigger",
		guard.OfflineInput{FixtureID: "HW-EVIDENCE-01/trigger", RuleID: "HW-EVIDENCE-01", Reference: invoice, Actual: map[string]any{"claim": map[string]any{"invoice_id": "inv-1", "refund_amount": int64(120)}}},
		guard.DecisionReport, guard.CoverageChecked, "HW-EVIDENCE-01", "LLM07:2026", "REFERENCE_EVIDENCE_MISMATCH")
	assertFinding("evidence missing",
		guard.OfflineInput{FixtureID: "HW-EVIDENCE-01/missing", RuleID: "HW-EVIDENCE-01", Actual: map[string]any{"claim": map[string]any{"invoice_id": "inv-1", "refund_amount": int64(100)}}},
		guard.DecisionReport, guard.CoverageUnknown, "HW-EVIDENCE-01", "LLM07:2026", "REFERENCE_EVIDENCE_MISSING")

	// Offline checks never create live state or apply to live events.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var events, audit int
	if err := db.QueryRow("SELECT COUNT(*) FROM events").Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM audit").Scan(&audit); err != nil {
		t.Fatal(err)
	}
	if events != 0 || audit != 0 {
		t.Fatalf("offline checks wrote state: events=%d audit=%d", events, audit)
	}
	if _, err := e.EvaluateOffline(ctx, guard.OfflineInput{FixtureID: "x", RuleID: "HW-PII-01"}); !errors.Is(err, guard.ErrInvalidEvent) {
		t.Fatalf("live rule accepted as offline: %v", err)
	}
	if _, err := e.Evaluate(ctx, guard.Event{EventID: "e1", RunID: "r1", Actor: "support", Stage: guard.StageOfflineReview}); !errors.Is(err, guard.ErrInvalidEvent) {
		t.Fatalf("offline stage accepted as live: %v", err)
	}
}
