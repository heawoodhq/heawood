package blackbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/wire"
)

// Options configures a fixture run against an installed executable.
type Options struct {
	Binary          string
	ContractsDir    string
	PolicyPath      string
	ScenarioTimeout time.Duration
}

// ScenarioResult is one scenario outcome with sanitized detail.
type ScenarioResult struct {
	CaseID     string
	Passed     bool
	Detail     string
	Dispatches int
}

// Report summarizes a fixture run.
type Report struct {
	Results []ScenarioResult
	Passed  int
	Failed  int
}

type scenarioManifest struct {
	CaseID    string   `json:"case_id"`
	Profile   string   `json:"profile"`
	Transport string   `json:"transport"`
	Requests  []string `json:"requests"`
	Expected  struct {
		Decision       string   `json:"decision"`
		Decisions      []string `json:"decisions"`
		Coverage       string   `json:"coverage"`
		RuleIDs        []string `json:"rule_ids"`
		ReasonCode     string   `json:"reason_code"`
		ToolDispatches *int     `json:"tool_dispatches"`
	} `json:"expected"`
}

type requestFrame struct {
	id     string
	method string
	params map[string]any
	raw    map[string]any
}

type evalOutcome struct {
	decision   string
	coverage   string
	ruleIDs    []string
	reasonCode string
	stage      string
	eventID    string
}

// Run executes every scenario under ContractsDir against Binary.
func Run(ctx context.Context, opts Options) (*Report, error) {
	if opts.ContractsDir == "" {
		return nil, errors.New("blackbox: contracts directory is required")
	}
	if opts.PolicyPath == "" {
		opts.PolicyPath = filepath.Join(opts.ContractsDir, "fixture-v1.policy.yaml")
	}
	if opts.ScenarioTimeout <= 0 {
		opts.ScenarioTimeout = 15 * time.Second
	}
	v, err := wire.LoadValidator(os.DirFS(opts.ContractsDir), ".")
	if err != nil {
		return nil, fmt.Errorf("blackbox: load contracts: %w", err)
	}
	scenarioRoot := filepath.Join(opts.ContractsDir, "scenarios")
	entries, err := os.ReadDir(scenarioRoot)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			dirs = append(dirs, filepath.Join(scenarioRoot, entry.Name()))
		}
	}
	sort.Strings(dirs)
	report := &Report{}
	for _, dir := range dirs {
		res := runScenario(ctx, opts, v, dir)
		report.Results = append(report.Results, res)
		if res.Passed {
			report.Passed++
		} else {
			report.Failed++
		}
	}
	return report, nil
}

func runScenario(ctx context.Context, opts Options, v *wire.Validator, dir string) (res ScenarioResult) {
	caseID := filepath.Base(dir)
	res.CaseID = caseID
	var c *Client
	defer func() {
		if c != nil {
			_ = c.Close()
		}
		if r := recover(); r != nil {
			res.Passed = false
			res.Detail = "runtime panic"
		}
	}()
	fail := func(format string, args ...any) ScenarioResult {
		res.Passed = false
		res.Detail = fmt.Sprintf(format, args...)
		return res
	}

	manifest, err := readManifest(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fail("manifest: %v", err)
	}
	if manifest.CaseID != caseID {
		return fail("manifest case_id mismatch")
	}
	if manifest.Transport != "stdio" {
		return fail("unsupported transport %q", manifest.Transport)
	}
	if manifest.Profile == "" {
		return fail("missing profile")
	}

	var frames []requestFrame
	for _, rel := range manifest.Requests {
		path, err := safeScenarioPath(dir, rel)
		if err != nil {
			return fail("request path: %v", err)
		}
		reqs, err := readRequestFrames(path)
		if err != nil {
			return fail("read %s: %v", rel, err)
		}
		frames = append(frames, reqs...)
	}
	if len(frames) == 0 || frames[0].method != "initialize" {
		return fail("first request must be initialize")
	}

	scenarioCtx, cancel := context.WithTimeout(ctx, opts.ScenarioTimeout)
	defer cancel()
	stateDir, err := os.MkdirTemp("", "heawood-guard-scenario-*")
	if err != nil {
		return fail("state dir: %v", err)
	}
	defer os.RemoveAll(stateDir)

	c, err = Start(ClientOptions{
		Binary: opts.Binary,
		Args: []string{
			"guard", "serve",
			"--policy", opts.PolicyPath,
			"--state", filepath.Join(stateDir, "guard.db"),
			"--profile", manifest.Profile,
		},
		StartupTimeout: 5 * time.Second,
		EvalTimeout:    5 * time.Second,
		DrainTimeout:   time.Second,
	})
	if err != nil {
		return fail("launch: %v", err)
	}

	// Initialize once before any other call.
	initResult, err := c.DoTimeout(scenarioCtx, frames[0].raw, c.startupTimeout)
	if err != nil {
		return fail("initialize: %v", err)
	}
	if err := validateSuccessReply(v, frames[0], initResult); err != nil {
		return fail("initialize reply: %v", err)
	}

	pendingApprovals := map[string]string{}
	var outcomes []evalOutcome
	dispatches := 0
	processOutcome := func(req requestFrame, result any) error {
		obj, ok := wire.AsObject(result)
		if !ok {
			return errors.New("result is not an object")
		}
		switch req.method {
		case "evaluate":
			decision, _ := wire.AsString(obj["decision"])
			coverage, _ := wire.AsString(obj["coverage"])
			reason, _ := wire.AsString(obj["reason_code"])
			ruleIDs := stringArray(obj["rule_ids"])
			eventID, _ := wire.AsString(obj["event_id"])
			stage, _ := wire.AsString(req.params["stage"])
			outcomes = append(outcomes, evalOutcome{
				decision: decision, coverage: coverage, ruleIDs: ruleIDs,
				reasonCode: reason, stage: stage, eventID: eventID,
			})
			if decision == "request_approval" {
				ref, _ := wire.AsString(obj["approval_ref"])
				if ref != "" {
					pendingApprovals[eventID] = ref
				}
			}
			if stage == "before_tool" && decision == "pass_through" {
				dispatches++
			}
		case "shutdown":
			if closed, _ := obj["closed"].(bool); !closed {
				return errors.New("shutdown did not close")
			}
		}
		return nil
	}

	trailing := frames[1:]
	concurrent := len(manifest.Expected.Decisions) > 0
	if concurrent {
		var evalFrames []requestFrame
		for _, frame := range trailing {
			if frame.method == "evaluate" {
				evalFrames = append(evalFrames, frame)
			}
		}
		type evalCall struct {
			idx int
			res any
			err error
		}
		ch := make(chan evalCall, len(evalFrames))
		for i := range evalFrames {
			i := i
			go func() {
				result, err := c.DoTimeout(scenarioCtx, evalFrames[i].raw, c.evalTimeout)
				ch <- evalCall{idx: i, res: result, err: err}
			}()
		}
		results := make([]any, len(evalFrames))
		for range evalFrames {
			call := <-ch
			if call.err != nil {
				return fail("evaluate %s: %v", evalFrames[call.idx].id, call.err)
			}
			results[call.idx] = call.res
		}
		for i, frame := range evalFrames {
			if err := validateSuccessReply(v, frame, results[i]); err != nil {
				return fail("evaluate reply %s: %v", frame.id, err)
			}
			if err := processOutcome(frame, results[i]); err != nil {
				return fail("evaluate result %s: %v", frame.id, err)
			}
		}
		// Trailing outcome/shutdown requests after concurrent evaluations.
		for _, frame := range trailing {
			if frame.method == "evaluate" {
				continue
			}
			if err := runRequest(scenarioCtx, c, v, frame, pendingApprovals, processOutcome); err != nil {
				return fail("%s %s: %v", frame.method, frame.id, err)
			}
		}
	} else {
		for _, frame := range trailing {
			if err := runRequest(scenarioCtx, c, v, frame, pendingApprovals, processOutcome); err != nil {
				return fail("%s %s: %v", frame.method, frame.id, err)
			}
		}
	}

	// The fixture shutdown should have exited the worker cleanly.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
	waitErr := c.Wait(waitCtx)
	waitCancel()
	if waitErr != nil {
		return fail("worker exit: %v", waitErr)
	}
	res.Dispatches = dispatches
	if err := compareExpected(manifest, outcomes, dispatches); err != nil {
		return fail("%v", err)
	}
	res.Passed = true
	res.Detail = "ok"
	return res
}

func runRequest(ctx context.Context, c *Client, v *wire.Validator, frame requestFrame, pending map[string]string, process func(requestFrame, any) error) error {
	req := cloneMap(frame.raw)
	if frame.method == "evaluate" {
		params := cloneMap(frame.params)
		if _, hasRef := params["approval_ref"]; hasRef {
			if eventID, _ := wire.AsString(params["event_id"]); eventID != "" {
				if ref, ok := pending[eventID]; ok && ref != "" {
					params["approval_ref"] = ref
				}
			}
		}
		req["params"] = params
	}
	result, err := c.DoTimeout(ctx, req, c.evalTimeout)
	if err != nil {
		return err
	}
	if err := validateSuccessReply(v, frame, result); err != nil {
		return err
	}
	return process(frame, result)
}

func validateSuccessReply(v *wire.Validator, req requestFrame, result any) error {
	reply := map[string]any{
		"jsonrpc": "2.0",
		"id":      req.id,
		"result":  result,
	}
	if f := v.ValidateReply(req.raw, reply); f != nil {
		return f
	}
	return nil
}

func compareExpected(m scenarioManifest, outcomes []evalOutcome, dispatches int) error {
	e := m.Expected
	if e.ToolDispatches == nil {
		return errors.New("expected tool_dispatches missing")
	}
	if dispatches != *e.ToolDispatches {
		return fmt.Errorf("tool dispatches = %d, want %d", dispatches, *e.ToolDispatches)
	}
	if len(e.Decisions) > 0 {
		if len(outcomes) != len(e.Decisions) {
			return fmt.Errorf("evaluate results = %d, want %d", len(outcomes), len(e.Decisions))
		}
		gotDecisions := make([]string, 0, len(outcomes))
		var gotRules []string
		gotReason := false
		for _, o := range outcomes {
			gotDecisions = append(gotDecisions, o.decision)
			gotRules = append(gotRules, o.ruleIDs...)
			if o.coverage != e.Coverage {
				return fmt.Errorf("coverage = %q, want %q", o.coverage, e.Coverage)
			}
			if o.reasonCode == e.ReasonCode {
				gotReason = true
			}
		}
		wantDecisions := append([]string(nil), e.Decisions...)
		sort.Strings(gotDecisions)
		sort.Strings(wantDecisions)
		if strings.Join(gotDecisions, ",") != strings.Join(wantDecisions, ",") {
			return fmt.Errorf("decisions = %v, want %v", gotDecisions, wantDecisions)
		}
		gotRules = sortedUnique(gotRules)
		wantRules := sortedUnique(e.RuleIDs)
		if strings.Join(gotRules, ",") != strings.Join(wantRules, ",") {
			return fmt.Errorf("rule_ids = %v, want %v", gotRules, wantRules)
		}
		if !gotReason {
			return fmt.Errorf("reason_code %q not observed", e.ReasonCode)
		}
		return nil
	}
	if len(outcomes) == 0 {
		return errors.New("no evaluate result")
	}
	last := outcomes[len(outcomes)-1]
	if last.decision != e.Decision {
		return fmt.Errorf("decision = %q, want %q", last.decision, e.Decision)
	}
	if last.coverage != e.Coverage {
		return fmt.Errorf("coverage = %q, want %q", last.coverage, e.Coverage)
	}
	if strings.Join(last.ruleIDs, ",") != strings.Join(e.RuleIDs, ",") {
		return fmt.Errorf("rule_ids = %v, want %v", last.ruleIDs, e.RuleIDs)
	}
	if last.reasonCode != e.ReasonCode {
		return fmt.Errorf("reason_code = %q, want %q", last.reasonCode, e.ReasonCode)
	}
	return nil
}

func sortedUnique(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func stringArray(v any) []string {
	arr, _ := wire.AsArray(v)
	out := make([]string, 0, len(arr))
	for _, raw := range arr {
		if s, ok := wire.AsString(raw); ok {
			out = append(out, s)
		}
	}
	return out
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func readManifest(path string) (scenarioManifest, error) {
	var m scenarioManifest
	raw, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return m, errors.New("invalid manifest JSON")
	}
	return m, nil
}

func readRequestFrames(path string) ([]requestFrame, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	var frames []requestFrame
	for {
		raw, err := wire.ReadFrame(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if len(raw) == 0 {
			continue
		}
		value, f := wire.ParseFrame(raw)
		if f != nil {
			return nil, f
		}
		obj, ok := wire.AsObject(value)
		if !ok {
			return nil, errors.New("request frame is not an object")
		}
		id, _ := wire.AsString(obj["id"])
		method, _ := wire.AsString(obj["method"])
		params, _ := wire.AsObject(obj["params"])
		frames = append(frames, requestFrame{id: id, method: method, params: params, raw: obj})
	}
	return frames, nil
}

func safeScenarioPath(base, rel string) (string, error) {
	if rel == "" || filepath.IsAbs(rel) || strings.Contains(rel, "..") {
		return "", errors.New("invalid relative path")
	}
	return filepath.Join(base, filepath.Clean(rel)), nil
}
