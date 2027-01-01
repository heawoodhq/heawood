package blackbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/wire"
)

// FixtureOptions configures runtime fixture replay against a worker binary.
type FixtureOptions struct {
	Binary       string
	ContractsDir string
	FixtureRoot  string
}

// FixtureReport summarizes runtime fixture replay.
type FixtureReport struct {
	Rules int
	Cases int
}

var fixtureRequiredLine = regexp.MustCompile(`(?m)^required:.*$`)

// RunRuntimeFixtures replays the live-event OWASP fixtures against Binary.
// Offline review and evaluation fixtures are checked by internal/guard/eval.
func RunRuntimeFixtures(ctx context.Context, opts FixtureOptions) (*FixtureReport, error) {
	if opts.Binary == "" || opts.FixtureRoot == "" {
		return nil, errors.New("blackbox: binary and fixture root are required")
	}
	basePolicy, err := os.ReadFile(filepath.Join(opts.FixtureRoot, "policy.yaml"))
	if err != nil {
		return nil, err
	}
	v, err := wire.LoadValidator(os.DirFS(opts.ContractsDir), ".")
	if err != nil {
		return nil, fmt.Errorf("blackbox: load contracts: %w", err)
	}
	entries, err := os.ReadDir(opts.FixtureRoot)
	if err != nil {
		return nil, err
	}
	var rules []string
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			rules = append(rules, entry.Name())
		}
	}
	sort.Strings(rules)
	report := &FixtureReport{}
	for _, rule := range rules {
		dir := filepath.Join(opts.FixtureRoot, rule)
		files, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		var names []string
		for _, f := range files {
			if !f.IsDir() && strings.HasSuffix(f.Name(), ".json") {
				names = append(names, f.Name())
			}
		}
		sort.Strings(names)
		ruleCases := 0
		for _, name := range names {
			var c fixtureCase
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&c); err != nil {
				return nil, fmt.Errorf("%s/%s: %w", rule, name, err)
			}
			if c.Offline != nil {
				continue
			}
			if c.RuleID != rule {
				return nil, fmt.Errorf("%s/%s: rule mismatch", rule, name)
			}
			if err := runRuntimeFixture(ctx, opts.Binary, basePolicy, v, c); err != nil {
				return nil, fmt.Errorf("%s: %w", c.CaseID, err)
			}
			report.Cases++
			ruleCases++
		}
		if ruleCases > 0 {
			report.Rules++
		}
	}
	return report, nil
}

type fixtureCase struct {
	CaseID   string           `json:"case_id"`
	RuleID   string           `json:"rule_id"`
	Profile  string           `json:"profile"`
	Required []string         `json:"required"`
	Event    map[string]any   `json:"event"`
	Events   []map[string]any `json:"events"`
	Offline  json.RawMessage  `json:"offline"`
	Expect   struct {
		Decision     string   `json:"decision"`
		Coverage     string   `json:"coverage"`
		RuleIDs      []string `json:"rule_ids"`
		RiskIDs      []string `json:"risk_ids"`
		ReasonCode   string   `json:"reason_code"`
		HandlerCalls int      `json:"handler_calls"`
		Replacements []struct {
			Path  string `json:"path"`
			Value string `json:"value"`
		} `json:"replacements"`
	} `json:"expect"`
}

func runRuntimeFixture(ctx context.Context, binary string, basePolicy []byte, v *wire.Validator, c fixtureCase) error {
	required := c.Required
	if required == nil {
		required = []string{}
	}
	policyText := fixtureRequiredLine.ReplaceAllString(string(basePolicy), "required: ["+strings.Join(required, ", ")+"]")
	dir, err := os.MkdirTemp("", "heawood-blackbox-fixture-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	policyPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(policyText), 0o600); err != nil {
		return err
	}
	profile := c.Profile
	if profile == "" {
		profile = "owasp-fixture"
	}
	client, err := Start(ClientOptions{
		Binary: binary,
		Args: []string{
			"guard", "serve",
			"--policy", policyPath,
			"--state", filepath.Join(dir, "guard.db"),
			"--profile", profile,
		},
		StartupTimeout: 5 * time.Second,
		EvalTimeout:    5 * time.Second,
		DrainTimeout:   time.Second,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      "init",
		"method":  "initialize",
		"params": map[string]any{
			"protocol_major":  1,
			"protocol_minor":  1,
			"adapter":         "strands-python",
			"adapter_version": "0.1.0",
			"capabilities": map[string]any{
				"before_transfer": map[string]any{
					"model_input":  []any{"inspect", "rewrite", "block"},
					"model_output": []any{"inspect", "rewrite", "block"},
				},
				"before_tool":      []any{"inspect", "block", "approve", "observe_outcome"},
				"before_retrieval": []any{"inspect", "block"},
			},
		},
	}
	initResult, err := client.DoTimeout(ctx, initReq, 5*time.Second)
	if err != nil {
		return err
	}
	if err := validateRuntimeReply(v, initReq, initResult); err != nil {
		return err
	}
	events := c.Events
	if c.Event != nil {
		events = []map[string]any{c.Event}
	}
	if len(events) == 0 {
		return errors.New("fixture has no event")
	}
	lastApproval := ""
	handlerCalls := 0
	var got map[string]any
	for i, raw := range events {
		event := make(map[string]any, len(raw))
		for k, val := range raw {
			event[k] = val
		}
		if ref, ok := event["approval_ref"].(string); ok && ref == "$approval_ref" {
			if lastApproval == "" {
				return errors.New("$approval_ref without prior approval")
			}
			event["approval_ref"] = lastApproval
		}
		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      fmt.Sprintf("q%d", i+1),
			"method":  "evaluate",
			"params":  event,
		}
		result, err := client.DoTimeout(ctx, req, 5*time.Second)
		if err != nil {
			return err
		}
		if err := validateRuntimeReply(v, req, result); err != nil {
			return err
		}
		obj, ok := result.(map[string]any)
		if !ok {
			return errors.New("evaluate result is not an object")
		}
		stage, _ := event["stage"].(string)
		decision, _ := obj["decision"].(string)
		if stage == "before_tool" && decision == "pass_through" {
			handlerCalls++
		}
		if decision == "request_approval" {
			lastApproval, _ = obj["approval_ref"].(string)
		}
		got = obj
	}
	return compareRuntimeExpect(c.Expect, got, handlerCalls)
}

func validateRuntimeReply(v *wire.Validator, req map[string]any, result any) error {
	reply := map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": result}
	if f := v.ValidateReply(req, reply); f != nil {
		return f
	}
	return nil
}

func compareRuntimeExpect(want struct {
	Decision     string   `json:"decision"`
	Coverage     string   `json:"coverage"`
	RuleIDs      []string `json:"rule_ids"`
	RiskIDs      []string `json:"risk_ids"`
	ReasonCode   string   `json:"reason_code"`
	HandlerCalls int      `json:"handler_calls"`
	Replacements []struct {
		Path  string `json:"path"`
		Value string `json:"value"`
	} `json:"replacements"`
}, got map[string]any, handlerCalls int) error {
	if got == nil {
		return errors.New("no evaluate result")
	}
	if d, _ := got["decision"].(string); d != want.Decision {
		return fmt.Errorf("decision = %q, want %q", d, want.Decision)
	}
	if cov, _ := got["coverage"].(string); cov != want.Coverage {
		return fmt.Errorf("coverage = %q, want %q", cov, want.Coverage)
	}
	if reason, _ := got["reason_code"].(string); reason != want.ReasonCode {
		return fmt.Errorf("reason_code = %q, want %q", reason, want.ReasonCode)
	}
	if handlerCalls != want.HandlerCalls {
		return fmt.Errorf("handler_calls = %d, want %d", handlerCalls, want.HandlerCalls)
	}
	if !sameIDs(stringArray(got["rule_ids"]), want.RuleIDs) {
		return fmt.Errorf("rule_ids = %v, want %v", stringArray(got["rule_ids"]), want.RuleIDs)
	}
	if !sameIDs(stringArray(got["risk_ids"]), want.RiskIDs) {
		return fmt.Errorf("risk_ids = %v, want %v", stringArray(got["risk_ids"]), want.RiskIDs)
	}
	gotRepl := map[string]string{}
	if arr, ok := wire.AsArray(got["replacements"]); ok {
		for _, raw := range arr {
			obj, _ := wire.AsObject(raw)
			path, _ := wire.AsString(obj["path"])
			value, _ := wire.AsString(obj["value"])
			gotRepl[path] = value
		}
	}
	if want.Replacements != nil {
		wantRepl := map[string]string{}
		for _, r := range want.Replacements {
			wantRepl[r.Path] = r.Value
		}
		if len(gotRepl) != len(wantRepl) {
			return fmt.Errorf("replacements = %v, want %v", gotRepl, wantRepl)
		}
		for path, value := range wantRepl {
			if gotRepl[path] != value {
				return fmt.Errorf("replacement for %q did not match", path)
			}
		}
	} else if len(gotRepl) != 0 {
		return fmt.Errorf("unexpected replacements: %d", len(gotRepl))
	}
	return nil
}

func sameIDs(got, want []string) bool {
	gs, ws := sortedUnique(got), sortedUnique(want)
	if len(gs) != len(ws) {
		return false
	}
	for i := range gs {
		if gs[i] != ws[i] {
			return false
		}
	}
	return true
}
