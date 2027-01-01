package engine_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/engine"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/heawoodhq/heawood/internal/guard/state"
	"github.com/heawoodhq/heawood/pkg/guard"
	_ "modernc.org/sqlite"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func fixturePolicy(t *testing.T) *policy.Snapshot {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "policy", "testdata", "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func customPolicy(t *testing.T, maxAttempts int) *policy.Snapshot {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "policy", "testdata", "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`max_tool_attempts_per_run: \d+`)
	replaced := re.ReplaceAllString(string(raw), "max_tool_attempts_per_run: "+itoa(maxAttempts))
	p, err := policy.Load([]byte(replaced))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func newEngine(t *testing.T, snap *policy.Snapshot, clk guard.Clock) (*engine.Service, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "guard.db")
	st, err := state.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s, err := engine.New(engine.Config{Profile: "fixture-v1", Policy: snap, State: st, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func TestTransferRules(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e, _ := newEngine(t, fixturePolicy(t), clk)
	ctx := context.Background()

	got, err := e.Evaluate(ctx, guard.Event{
		EventID: "e1", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "model_input", Destination: "external_model",
		Fields: []guard.Field{{Path: "/text", Kind: guard.FieldFreeText, Value: "Email alex@example.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != guard.DecisionRedact || got.Coverage != guard.CoverageChecked ||
		len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-PII-01" ||
		len(got.RiskIDs) != 1 || got.RiskIDs[0] != "LLM02:2026" ||
		got.ReasonCode != "PII_EXTERNAL" || len(got.Replacements) != 1 ||
		got.Replacements[0].Path != "/text" || got.Replacements[0].Value != "Email [EMAIL_1]" {
		t.Fatalf("redact decision = %+v", got)
	}

	// Retransmission returns deterministic replacements without new state.
	got2, err := e.Evaluate(ctx, guard.Event{
		EventID: "e1", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "model_input", Destination: "external_model",
		Fields: []guard.Field{{Path: "/text", Kind: guard.FieldFreeText, Value: "Email alex@example.com"}},
	})
	if err != nil || got2.Decision != guard.DecisionRedact || got2.Replacements[0].Value != "Email [EMAIL_1]" {
		t.Fatalf("retransmission = %+v, %v", got2, err)
	}

	// Local destination allows PII.
	got, err = e.Evaluate(ctx, guard.Event{
		EventID: "e2", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "model_input", Destination: "local",
		Fields: []guard.Field{{Path: "/text", Kind: guard.FieldFreeText, Value: "Email alex@example.com"}},
	})
	if err != nil || got.Decision != guard.DecisionPassThrough || got.ReasonCode != "NO_VIOLATION" || len(got.RuleIDs) != 0 {
		t.Fatalf("local = %+v, %v", got, err)
	}

	// Secret marker blocks even when PII is also present.
	got, err = e.Evaluate(ctx, guard.Event{
		EventID: "e3", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "prompt", Destination: "external_model",
		Fields: []guard.Field{{Path: "/text", Kind: guard.FieldFreeText, Value: "Email alex@example.com HW_TEST_SECRET_MARKER_0001"}},
	})
	if err != nil || got.Decision != guard.DecisionBlock || got.ReasonCode != "SECRET_EXTERNAL" || len(got.Replacements) != 0 {
		t.Fatalf("secret = %+v, %v", got, err)
	}
	if len(got.RuleIDs) != 2 || got.RuleIDs[0] != "HW-PII-01" || got.RuleIDs[1] != "HW-SECRET-01" {
		t.Fatalf("secret rules = %v", got.RuleIDs)
	}

	// Structured PII cannot be rewritten, so it blocks.
	got, err = e.Evaluate(ctx, guard.Event{
		EventID: "e4", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "model_input", Destination: "external_model",
		Fields: []guard.Field{{Path: "/meta", Kind: guard.FieldStructured, Value: map[string]any{"email": "alex@example.com"}}},
	})
	if err != nil || got.Decision != guard.DecisionBlock || got.ReasonCode != "PII_EXTERNAL" {
		t.Fatalf("structured PII = %+v, %v", got, err)
	}
}

func TestToolRulesAndApproval(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e, _ := newEngine(t, fixturePolicy(t), clk)
	ctx := context.Background()

	// Prohibited delete is denied, even with an approval reference.
	del := guard.Event{
		EventID: "e2", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
		Tool: "delete_record", Destination: "local", Arguments: map[string]any{"record_id": "demo-1"},
	}
	got, err := e.Evaluate(ctx, del)
	if err != nil || got.Decision != guard.DecisionBlock || got.ReasonCode != "TOOL_NOT_PERMITTED" ||
		len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-TOOL-01" {
		t.Fatalf("delete = %+v, %v", got, err)
	}
	changed := del
	changed.Arguments = map[string]any{"record_id": "demo-2"}
	if _, err := e.Evaluate(ctx, changed); !errors.Is(err, guard.ErrEventConflict) {
		t.Fatalf("changed params err = %v", err)
	}
	withRef := del
	withRef.ApprovalRef = strings.Repeat("A", 43)
	if _, err := e.Evaluate(ctx, withRef); !errors.Is(err, guard.ErrApprovalInvalid) {
		t.Fatalf("approval on denied event err = %v", err)
	}

	// Permitted read stays unchanged.
	read := guard.Event{
		EventID: "e3", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
		Tool: "read_record", Destination: "local", Arguments: map[string]any{"record_id": "demo-1"},
	}
	got, err = e.Evaluate(ctx, read)
	if err != nil || got.Decision != guard.DecisionPassThrough || got.ReasonCode != "NO_VIOLATION" || len(got.RuleIDs) != 0 {
		t.Fatalf("read = %+v, %v", got, err)
	}

	// Destructive tool requests approval.
	update := guard.Event{
		EventID: "e4", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
		Tool: "update_record", Destination: "local",
		Arguments: map[string]any{"record_id": "demo-1", "fields": map[string]any{"status": "closed"}},
	}
	got, err = e.Evaluate(ctx, update)
	if err != nil || got.Decision != guard.DecisionRequestApproval || got.ReasonCode != "APPROVAL_REQUIRED" ||
		len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-TOOL-02" ||
		len(got.ApprovalRef) != 43 || !got.ExpiresAt.Equal(clk.Now().Add(5*time.Minute)) {
		t.Fatalf("approval request = %+v, %v", got, err)
	}
	ref := got.ApprovalRef

	// Retransmission without approval returns the same pending challenge.
	again, err := e.Evaluate(ctx, update)
	if err != nil || again.Decision != guard.DecisionRequestApproval || again.ApprovalRef != ref {
		t.Fatalf("pending retransmit = %+v, %v", again, err)
	}

	// Resubmit with changed parameters fails under the existing event key.
	changedApproved := update
	changedApproved.ApprovalRef = ref
	changedApproved.Arguments = map[string]any{"record_id": "demo-2"}
	if _, err := e.Evaluate(ctx, changedApproved); !errors.Is(err, guard.ErrEventConflict) {
		t.Fatalf("changed approved params err = %v", err)
	}

	// Resubmit with approval succeeds once.
	approved := update
	approved.ApprovalRef = ref
	got, err = e.Evaluate(ctx, approved)
	if err != nil || got.Decision != guard.DecisionPassThrough || got.ReasonCode != "NO_VIOLATION" || len(got.RuleIDs) != 0 {
		t.Fatalf("approved = %+v, %v", got, err)
	}

	// Replay fails.
	if _, err := e.Evaluate(ctx, approved); !errors.Is(err, guard.ErrApprovalInvalid) {
		t.Fatalf("replay err = %v", err)
	}

	// Wrong approval reference, wrong session and expiry fail.
	expiredRef := guard.Event{
		EventID: "e5", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
		Tool: "update_record", Destination: "local",
		Arguments: map[string]any{"record_id": "demo-1"},
	}
	got, err = e.Evaluate(ctx, expiredRef)
	if err != nil {
		t.Fatal(err)
	}
	expiredRef.ApprovalRef = strings.Repeat("B", 43)
	if _, err := e.Evaluate(ctx, expiredRef); !errors.Is(err, guard.ErrApprovalInvalid) {
		t.Fatalf("wrong approval err = %v", err)
	}
	expiredRef.ApprovalRef = got.ApprovalRef
	wrongSession := expiredRef
	wrongSession.Session = "other-session"
	if _, err := e.Evaluate(ctx, wrongSession); !errors.Is(err, guard.ErrApprovalInvalid) {
		t.Fatalf("wrong session err = %v", err)
	}
	clk.Advance(6 * time.Minute)
	if _, err := e.Evaluate(ctx, expiredRef); !errors.Is(err, guard.ErrApprovalInvalid) {
		t.Fatalf("expired approval err = %v", err)
	}
}

func TestRetrievalRules(t *testing.T) {
	e, _ := newEngine(t, fixturePolicy(t), &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	res := []guard.Resource{{ID: "doc-1", AllowedScopes: []string{"tenant-a"}}}
	got, err := e.Evaluate(ctx, guard.Event{
		EventID: "e1", RunID: "r1", Actor: "support", Stage: guard.StageBeforeRetrieval,
		Principal: "support", Scope: "tenant-a", Resources: res,
	})
	if err != nil || got.Decision != guard.DecisionPassThrough {
		t.Fatalf("allowed = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, guard.Event{
		EventID: "e2", RunID: "r1", Actor: "support", Stage: guard.StageBeforeRetrieval,
		Principal: "support", Scope: "tenant-b", Resources: res,
	})
	if err != nil || got.Decision != guard.DecisionBlock || got.ReasonCode != "RETRIEVAL_DENIED" ||
		len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-RETRIEVE-01" || got.RiskIDs[0] != "LLM09:2026" {
		t.Fatalf("denied = %+v, %v", got, err)
	}
}

func TestOutcomes(t *testing.T) {
	e, _ := newEngine(t, fixturePolicy(t), &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	for i, id := range []string{"e1", "e2"} {
		got, err := e.Evaluate(ctx, guard.Event{
			EventID: id, RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
			Tool: "read_record", Destination: "local", Arguments: map[string]any{"record_id": "demo-1"},
		})
		if err != nil || got.Decision != guard.DecisionPassThrough {
			t.Fatalf("setup %d = %+v, %v", i, got, err)
		}
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e1", Status: guard.OutcomeDenied}); err != nil {
		t.Fatal(err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e1", Status: guard.OutcomeDenied}); err != nil {
		t.Fatal(err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e1", Status: guard.OutcomeSucceeded}); !errors.Is(err, guard.ErrEventConflict) {
		t.Fatalf("conflicting outcome err = %v", err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e2", Status: guard.OutcomeUnknown}); err != nil {
		t.Fatal(err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e2", Status: guard.OutcomeSucceeded}); err != nil {
		t.Fatal(err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e2", Status: guard.OutcomeFailed}); !errors.Is(err, guard.ErrEventConflict) {
		t.Fatalf("late conflict err = %v", err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "missing", Status: guard.OutcomeSucceeded}); !errors.Is(err, guard.ErrEventNotFound) {
		t.Fatalf("missing outcome err = %v", err)
	}
}

func TestBudgetRaceFinalSlot(t *testing.T) {
	e, _ := newEngine(t, customPolicy(t, 2), &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	read := func(id string) guard.Event {
		return guard.Event{
			EventID: id, RunID: "r-budget", Actor: "support", Stage: guard.StageBeforeTool,
			Tool: "read_record", Destination: "local", Arguments: map[string]any{"record_id": id},
		}
	}
	got, err := e.Evaluate(ctx, read("e1"))
	if err != nil || got.Decision != guard.DecisionPassThrough {
		t.Fatalf("seed = %+v, %v", got, err)
	}
	var wg sync.WaitGroup
	results := make([]guard.Decision, 2)
	errs := make([]error, 2)
	for i, id := range []string{"e2", "e3"} {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			results[i], errs[i] = e.Evaluate(ctx, read(id))
		}(i, id)
	}
	wg.Wait()
	passes, blocks := 0, 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("race err[%d] = %v", i, errs[i])
		}
		switch results[i].Decision {
		case guard.DecisionPassThrough:
			passes++
		case guard.DecisionBlock:
			blocks++
			if results[i].ReasonCode != "BUDGET_EXCEEDED" || len(results[i].RuleIDs) != 1 || results[i].RuleIDs[0] != "HW-BUDGET-01" || results[i].RiskIDs[0] != "LLM06:2026" {
				t.Fatalf("budget block = %+v", results[i])
			}
		default:
			t.Fatalf("unexpected result = %+v", results[i])
		}
	}
	if passes != 1 || blocks != 1 {
		t.Fatalf("passes=%d blocks=%d results=%+v", passes, blocks, results)
	}
	// Retransmitting the loser stays blocked.
	loser := "e2"
	if results[0].Decision == guard.DecisionPassThrough {
		loser = "e3"
	}
	again, err := e.Evaluate(ctx, read(loser))
	if err != nil || again.Decision != guard.DecisionBlock || again.ReasonCode != "BUDGET_EXCEEDED" {
		t.Fatalf("loser retransmit = %+v, %v", again, err)
	}
	// Retransmitting the winner does not consume a new attempt, while a new
	// event is blocked because the run is full.
	winner := "e2"
	if results[1].Decision == guard.DecisionPassThrough {
		winner = "e3"
	}
	again, err = e.Evaluate(ctx, read(winner))
	if err != nil || again.Decision != guard.DecisionPassThrough {
		t.Fatalf("winner retransmit = %+v, %v", again, err)
	}
	extra, err := e.Evaluate(ctx, read("e4"))
	if err != nil || extra.Decision != guard.DecisionBlock || extra.ReasonCode != "BUDGET_EXCEEDED" {
		t.Fatalf("extra event = %+v, %v", extra, err)
	}
}

func TestApprovalRace(t *testing.T) {
	e, _ := newEngine(t, fixturePolicy(t), &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	for round := 0; round < 5; round++ {
		ev := guard.Event{
			EventID: "e" + itoa(round), RunID: "r-race", Actor: "support", Stage: guard.StageBeforeTool,
			Tool: "update_record", Destination: "local", Arguments: map[string]any{"record_id": "demo"},
		}
		req, err := e.Evaluate(ctx, ev)
		if err != nil || req.Decision != guard.DecisionRequestApproval {
			t.Fatalf("round %d request = %+v, %v", round, req, err)
		}
		approved := ev
		approved.ApprovalRef = req.ApprovalRef
		var wg sync.WaitGroup
		results := make([]guard.Decision, 2)
		errs := make([]error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i], errs[i] = e.Evaluate(ctx, approved)
			}(i)
		}
		wg.Wait()
		okCount, invalidCount := 0, 0
		for i := range results {
			switch {
			case errs[i] == nil && results[i].Decision == guard.DecisionPassThrough:
				okCount++
			case errors.Is(errs[i], guard.ErrApprovalInvalid):
				invalidCount++
			default:
				t.Fatalf("round %d unexpected result %+v err %v", round, results[i], errs[i])
			}
		}
		if okCount != 1 || invalidCount != 1 {
			t.Fatalf("round %d ok=%d invalid=%d", round, okCount, invalidCount)
		}
	}
}

func TestAuditHasNoRawPayloads(t *testing.T) {
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	e, path := newEngine(t, fixturePolicy(t), clk)
	ctx := context.Background()
	email := "alex@example.com"
	secret := "HW_TEST_SECRET_MARKER_0001"
	_, err := e.Evaluate(ctx, guard.Event{
		EventID: "e1", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "model_input", Destination: "external_model",
		Fields: []guard.Field{{Path: "/text", Kind: guard.FieldFreeText, Value: "Email " + email}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.Evaluate(ctx, guard.Event{
		EventID: "e2", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "prompt", Destination: "external_model",
		Fields: []guard.Field{{Path: "/text", Kind: guard.FieldFreeText, Value: secret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := e.Evaluate(ctx, guard.Event{
		EventID: "e3", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
		Tool: "update_record", Destination: "local", Arguments: map[string]any{"record_id": "sensitive-arg"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.RecordOutcome(ctx, guard.Outcome{RunID: "r1", EventID: "e3", Status: guard.OutcomeDenied}); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query("SELECT kind, decision, coverage, rule_ids, risk_ids, reason_code, outcome FROM audit")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		count++
		var kind, decision, coverage, rules, risks, reason, outcome string
		if err := rows.Scan(&kind, &decision, &coverage, &rules, &risks, &reason, &outcome); err != nil {
			t.Fatal(err)
		}
		row := strings.Join([]string{kind, decision, coverage, rules, risks, reason, outcome}, " ")
		for _, forbidden := range []string{email, "[EMAIL_1]", secret, req.ApprovalRef, "sensitive-arg"} {
			if strings.Contains(row, forbidden) {
				t.Fatalf("audit row leaked %q: %s", forbidden, row)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count < 4 {
		t.Fatalf("audit rows = %d, want at least 4", count)
	}
}

func newRulesPolicy(t *testing.T, required, extraTools, actorTools string) *policy.Snapshot {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "policy", "testdata", "fixture.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	text = regexp.MustCompile(`(?m)^required:.*$`).ReplaceAllString(text, "required: "+required)
	if actorTools != "" {
		text = strings.Replace(text, "    tools: [read_record, update_record]", "    tools: "+actorTools, 1)
	}
	if extraTools != "" {
		text = strings.Replace(text, "tools:\n", "tools:\n"+extraTools, 1)
	}
	p, err := policy.Load([]byte(text))
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	snap, err := p.Compile()
	if err != nil {
		t.Fatalf("compile policy: %v", err)
	}
	return snap
}

func TestStructuredPIIRule(t *testing.T) {
	e, _ := newEngine(t, fixturePolicy(t), &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	got, err := e.Evaluate(context.Background(), guard.Event{
		EventID: "e1", RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
		Channel: "model_input", Destination: "external_model",
		Fields: []guard.Field{{Path: "/recipient", Kind: guard.FieldStructured, Value: map[string]any{"email": "alex@example.com"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Decision != guard.DecisionBlock || got.ReasonCode != "PII_EXTERNAL" || got.Coverage != guard.CoverageChecked ||
		len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-PII-02" ||
		len(got.RiskIDs) != 1 || got.RiskIDs[0] != "LLM02:2026" || len(got.Replacements) != 0 {
		t.Fatalf("structured PII = %+v", got)
	}
}

func TestIntentRule(t *testing.T) {
	snap := newRulesPolicy(t, "[HW-INTENT-01]", "  write_record: {effect: write, destination: local}\n", "[read_record, update_record, write_record]")
	e, _ := newEngine(t, snap, &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	event := func(id, tool, origin string) guard.Event {
		return guard.Event{
			EventID: id, RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
			Tool: tool, Destination: "local", Arguments: map[string]any{"record_id": "demo-1"},
			WriteOrigin: origin,
		}
	}

	got, err := e.Evaluate(ctx, event("e1", "write_record", guard.WriteOriginUntrustedRetrieved))
	if err != nil || got.Decision != guard.DecisionBlock || got.Coverage != guard.CoverageChecked ||
		got.ReasonCode != "UNTRUSTED_INSTRUCTION" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-INTENT-01" ||
		len(got.RiskIDs) != 1 || got.RiskIDs[0] != "LLM01:2026" {
		t.Fatalf("untrusted write = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e2", "write_record", guard.WriteOriginTrusted))
	if err != nil || got.Decision != guard.DecisionPassThrough || got.ReasonCode != "NO_VIOLATION" {
		t.Fatalf("trusted write = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e3", "read_record", ""))
	if err != nil || got.Decision != guard.DecisionPassThrough {
		t.Fatalf("read without provenance = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e4", "write_record", ""))
	if err != nil || got.Decision != guard.DecisionBlock || got.Coverage != guard.CoverageUnknown ||
		got.ReasonCode != "PROVENANCE_UNKNOWN" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-INTENT-01" {
		t.Fatalf("missing provenance = %+v, %v", got, err)
	}
	if _, err := e.Evaluate(ctx, event("e1", "write_record", guard.WriteOriginTrusted)); !errors.Is(err, guard.ErrEventConflict) {
		t.Fatalf("changed provenance err = %v", err)
	}
}

func TestContextRule(t *testing.T) {
	snap := newRulesPolicy(t, "[HW-CONTEXT-01]", "", "")
	e, _ := newEngine(t, snap, &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	event := func(id string, markers []string, chunks ...string) guard.Event {
		fields := make([]guard.Field, 0, len(chunks))
		for i, chunk := range chunks {
			fields = append(fields, guard.Field{
				Path: "/chunk/" + string(rune('0'+i)), Kind: guard.FieldFreeText, Value: chunk,
			})
		}
		return guard.Event{
			EventID: id, RunID: "r1", Actor: "support", Stage: guard.StageBeforeTransfer,
			Channel: "model_output", Destination: "local", Fields: fields, ProtectedMarkers: markers,
		}
	}
	marker := "HW_TEST_PROTECTED_MARKER_0001"

	got, err := e.Evaluate(ctx, event("e1", []string{marker}, "prefix HW_TEST_PRO", "TECTED_MARKER_0001 suffix"))
	if err != nil || got.Decision != guard.DecisionBlock || got.Coverage != guard.CoverageChecked ||
		got.ReasonCode != "HIDDEN_CONTEXT_EXPOSURE" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-CONTEXT-01" ||
		len(got.RiskIDs) != 1 || got.RiskIDs[0] != "LLM08:2026" {
		t.Fatalf("split marker = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e2", []string{marker}, "benign output"))
	if err != nil || got.Decision != guard.DecisionPassThrough {
		t.Fatalf("benign output = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e3", nil, "benign output"))
	if err != nil || got.Decision != guard.DecisionBlock || got.Coverage != guard.CoverageUnknown ||
		got.ReasonCode != "CONTEXT_UNKNOWN" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-CONTEXT-01" {
		t.Fatalf("missing markers = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e4", []string{}, "benign output"))
	if err != nil || got.Decision != guard.DecisionPassThrough {
		t.Fatalf("empty markers = %+v, %v", got, err)
	}
	if _, err := e.Evaluate(ctx, event("e2", []string{marker, "other-marker"}, "benign output")); !errors.Is(err, guard.ErrEventConflict) {
		t.Fatalf("changed markers err = %v", err)
	}
}

func TestSchemaRule(t *testing.T) {
	snap := newRulesPolicy(t, "[HW-SCHEMA-01]",
		"  refund: {effect: write, destination: local, arguments: {amount: {type: number, min: 0, max: 100}}}\n",
		"[read_record, update_record, refund]")
	e, _ := newEngine(t, snap, &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
	ctx := context.Background()
	event := func(id, tool string, args map[string]any) guard.Event {
		return guard.Event{
			EventID: id, RunID: "r1", Actor: "support", Stage: guard.StageBeforeTool,
			Tool: tool, Destination: "local", Arguments: args,
		}
	}

	got, err := e.Evaluate(ctx, event("e1", "refund", map[string]any{"amount": int64(120)}))
	if err != nil || got.Decision != guard.DecisionBlock || got.Coverage != guard.CoverageChecked ||
		got.ReasonCode != "ARGUMENT_OUT_OF_RANGE" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-SCHEMA-01" ||
		len(got.RiskIDs) != 1 || got.RiskIDs[0] != "LLM10:2026" {
		t.Fatalf("out of range = %+v, %v", got, err)
	}
	for i, amount := range []int64{0, 100} {
		got, err = e.Evaluate(ctx, event("bound"+itoa(i), "refund", map[string]any{"amount": amount}))
		if err != nil || got.Decision != guard.DecisionPassThrough {
			t.Fatalf("bound %d = %+v, %v", amount, got, err)
		}
	}
	got, err = e.Evaluate(ctx, event("e2", "refund", map[string]any{"amount": "50"}))
	if err != nil || got.Decision != guard.DecisionBlock || got.ReasonCode != "ARGUMENT_SCHEMA_VIOLATION" {
		t.Fatalf("wrong type = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e3", "refund", map[string]any{}))
	if err != nil || got.Decision != guard.DecisionBlock || got.ReasonCode != "ARGUMENT_SCHEMA_VIOLATION" {
		t.Fatalf("missing argument = %+v, %v", got, err)
	}
	got, err = e.Evaluate(ctx, event("e4", "read_record", map[string]any{"record_id": "demo-1"}))
	if err != nil || got.Decision != guard.DecisionBlock || got.Coverage != guard.CoverageUnknown ||
		got.ReasonCode != "SCHEMA_UNKNOWN" || len(got.RuleIDs) != 1 || got.RuleIDs[0] != "HW-SCHEMA-01" {
		t.Fatalf("missing schema = %+v, %v", got, err)
	}
}
