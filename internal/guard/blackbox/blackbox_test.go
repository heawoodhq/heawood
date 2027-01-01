package blackbox_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/blackbox"
)

var (
	repoRoot   string
	contracts  string
	testBinary string
)

func TestMain(m *testing.M) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") == "1" {
		os.Exit(m.Run())
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	repoRoot = filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	contracts = filepath.Join(repoRoot, "contracts", "v1")
	tmp, err := os.MkdirTemp("", "heawood-blackbox-bin-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testBinary = filepath.Join(tmp, "heawood")
	cmd := exec.Command("go", "build", "-o", testBinary, "./cmd/heawood")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build binary: %v\n%s", err, out)
		os.RemoveAll(tmp)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(tmp)
	os.Exit(code)
}

func policyPath() string {
	return filepath.Join(contracts, "fixture-v1.policy.yaml")
}

func requireBinary(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat(testBinary); err != nil {
		t.Fatalf("test binary missing: %v", err)
	}
	return testBinary
}

func TestScenariosAgainstBinary(t *testing.T) {
	report, err := blackbox.Run(context.Background(), blackbox.Options{
		Binary:       requireBinary(t),
		ContractsDir: contracts,
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Passed != 5 || report.Failed != 0 {
		for _, r := range report.Results {
			t.Logf("%s pass=%v %s", r.CaseID, r.Passed, r.Detail)
		}
		t.Fatalf("report = %+v", report)
	}
}

func TestRuntimeFixturesAgainstBinary(t *testing.T) {
	report, err := blackbox.RunRuntimeFixtures(context.Background(), blackbox.FixtureOptions{
		Binary:       requireBinary(t),
		ContractsDir: contracts,
		FixtureRoot:  filepath.Join(repoRoot, "fixtures", "guard", "owasp-llm-2026"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Cases != 26 || report.Rules != 10 {
		t.Fatalf("report = %+v, want 26 cases across 10 rules", report)
	}
}

func TestPythonSmoke(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("python3 is required for the Python smoke client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python,
		filepath.Join(repoRoot, "sdk", "python", "tests", "smoke.py"),
		"--binary", requireBinary(t),
		"--policy", policyPath(),
		"--contracts", contracts,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python smoke failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "python smoke:") {
		t.Fatalf("python smoke output: %s", out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

func TestTypeScriptSmoke(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatalf("node is required for the TypeScript smoke client: %v", err)
	}
	smoke := filepath.Join(repoRoot, "sdk", "typescript", "tests", "smoke.ts")
	run := func(args []string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, node, args...)
		cmd.Dir = repoRoot
		return cmd.CombinedOutput()
	}
	base := []string{
		"--binary", requireBinary(t),
		"--policy", policyPath(),
		"--contracts", contracts,
	}
	out, err := run(append([]string{"--experimental-strip-types", smoke}, base...))
	if err != nil && (strings.Contains(string(out), "bad option") || strings.Contains(string(out), "not recognized")) {
		out, err = run(append([]string{smoke}, base...))
	}
	if err != nil {
		t.Fatalf("typescript smoke failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "typescript smoke:") {
		t.Fatalf("typescript smoke output: %s", out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

func helperArgs(mode string) []string {
	return []string{"-test.run=TestHelperProcess", "--", mode}
}

func TestGoClientLifecycle(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := func(mode string) blackbox.ClientOptions {
		return blackbox.ClientOptions{
			Binary:       exe,
			Args:         helperArgs(mode),
			EvalTimeout:  2 * time.Second,
			DrainTimeout: 300 * time.Millisecond,
		}
	}

	t.Run("launch errors", func(t *testing.T) {
		if _, err := blackbox.Start(blackbox.ClientOptions{Binary: filepath.Join(t.TempDir(), "missing")}); err == nil {
			t.Fatal("missing binary launched")
		} else {
			var missing *blackbox.MissingBinaryError
			if !errors.As(err, &missing) {
				t.Fatalf("missing binary err = %T %v", err, err)
			}
		}
		nonExec := filepath.Join(t.TempDir(), "not-executable")
		if err := os.WriteFile(nonExec, []byte("not executable"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := blackbox.Start(blackbox.ClientOptions{Binary: nonExec}); err == nil {
			t.Fatal("non-executable worker launched")
		} else {
			var launch *blackbox.LaunchError
			if !errors.As(err, &launch) {
				t.Fatalf("non-executable err = %T %v", err, err)
			}
		}
	})

	t.Run("write timeout with stalled reader", func(t *testing.T) {
		opts := base("stop-reading-after-init")
		opts.EvalTimeout = 200 * time.Millisecond
		c, err := blackbox.Start(opts)
		if err != nil {
			t.Fatal(err)
		}
		pid := c.PID()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), time.Second); err != nil {
			t.Fatal(err)
		}
		large := helperEvaluateRequest("q2", "e1", "read_record")
		params := large["params"].(map[string]any)
		params["stage"] = "before_transfer"
		params["channel"] = "model_input"
		params["destination"] = "local"
		delete(params, "tool")
		delete(params, "arguments")
		params["fields"] = []any{map[string]any{"path": "/text", "kind": "free_text", "value": strings.Repeat("x", 250000)}}
		start := time.Now()
		_, err = c.DoTimeout(context.Background(), large, 300*time.Millisecond)
		var te *blackbox.TimeoutError
		if !errors.As(err, &te) {
			t.Fatalf("stalled write err = %T %v", err, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("stalled write timeout took too long")
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if blackbox.DoesProcessExist(pid) {
			t.Fatal("stalled reader worker was not reaped")
		}
	})

	t.Run("out of order", func(t *testing.T) {
		c, err := blackbox.Start(base("out-of-order"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		initReq := helperInitRequest("q1")
		if _, err := c.DoTimeout(context.Background(), initReq, time.Second); err != nil {
			t.Fatal(err)
		}
		req1 := helperEvaluateRequest("q2", "e1", "read_record")
		req2 := helperEvaluateRequest("q3", "e2", "delete_record")
		type res struct {
			value any
			err   error
		}
		ch := make(chan res, 2)
		for _, req := range []map[string]any{req1, req2} {
			req := req
			go func() {
				value, err := c.Do(context.Background(), req)
				ch <- res{value, err}
			}()
		}
		got := map[string]map[string]any{}
		for i := 0; i < 2; i++ {
			r := <-ch
			if r.err != nil {
				t.Fatal(r.err)
			}
			obj, _ := r.value.(map[string]any)
			eventID, _ := obj["event_id"].(string)
			got[eventID] = obj
		}
		if got["e1"]["decision"] != "pass_through" || got["e2"]["decision"] != "block" {
			t.Fatalf("out-of-order results = %v", got)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		c, err := blackbox.Start(base("malformed"))
		if err != nil {
			t.Fatal(err)
		}
		pid := c.PID()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), time.Second); err != nil {
			t.Fatal(err)
		}
		_, err = c.Do(context.Background(), helperEvaluateRequest("q2", "e1", "read_record"))
		var pe *blackbox.ProtocolError
		if !errors.As(err, &pe) {
			t.Fatalf("err = %T %v, want ProtocolError", err, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if blackbox.DoesProcessExist(pid) {
			t.Fatal("malformed session left a worker alive")
		}
	})

	t.Run("dead worker", func(t *testing.T) {
		c, err := blackbox.Start(base("dead"))
		if err != nil {
			t.Fatal(err)
		}
		pid := c.PID()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), time.Second); err != nil {
			t.Fatal(err)
		}
		_, err = c.Do(context.Background(), helperEvaluateRequest("q2", "e1", "read_record"))
		var we *blackbox.WorkerError
		if !errors.As(err, &we) {
			t.Fatalf("err = %T %v, want WorkerError", err, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if blackbox.DoesProcessExist(pid) {
			t.Fatal("dead worker was not reaped")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		opts := base("silent")
		opts.EvalTimeout = 150 * time.Millisecond
		c, err := blackbox.Start(opts)
		if err != nil {
			t.Fatal(err)
		}
		pid := c.PID()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), time.Second); err != nil {
			t.Fatal(err)
		}
		_, err = c.Do(context.Background(), helperEvaluateRequest("q2", "e1", "read_record"))
		var te *blackbox.TimeoutError
		if !errors.As(err, &te) {
			t.Fatalf("err = %T %v, want TimeoutError", err, err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if blackbox.DoesProcessExist(pid) {
			t.Fatal("timed out worker was not reaped")
		}
	})

	t.Run("stubborn cleanup", func(t *testing.T) {
		opts := base("stubborn")
		opts.EvalTimeout = time.Second
		opts.DrainTimeout = 150 * time.Millisecond
		c, err := blackbox.Start(opts)
		if err != nil {
			t.Fatal(err)
		}
		pid := c.PID()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), time.Second); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Do(context.Background(), helperEvaluateRequest("q2", "e1", "read_record")); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("stubborn cleanup waited too long")
		}
		if blackbox.DoesProcessExist(pid) {
			t.Fatal("stubborn worker left an orphan")
		}
	})

	t.Run("bounded pending", func(t *testing.T) {
		opts := base("hold")
		opts.EvalTimeout = 2 * time.Second
		opts.MaxOutstanding = 2
		c, err := blackbox.Start(opts)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), time.Second); err != nil {
			t.Fatal(err)
		}
		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		done := make(chan error, 2)
		go func() {
			_, err := c.DoTimeout(ctx1, helperEvaluateRequest("q2", "e1", "read_record"), 2*time.Second)
			done <- err
		}()
		go func() {
			_, err := c.DoTimeout(ctx2, helperEvaluateRequest("q3", "e2", "read_record"), 2*time.Second)
			done <- err
		}()
		deadline := time.Now().Add(time.Second)
		for c.Pending() < 2 {
			if time.Now().After(deadline) {
				t.Fatalf("pending calls did not start: %d", c.Pending())
			}
			time.Sleep(5 * time.Millisecond)
		}
		_, err = c.DoTimeout(context.Background(), helperEvaluateRequest("q4", "e3", "read_record"), 10*time.Millisecond)
		var oe *blackbox.OverloadedError
		if !errors.As(err, &oe) {
			t.Fatalf("third call err = %v, want OverloadedError", err)
		}
		cancel1()
		cancel2()
		for i := 0; i < 2; i++ {
			if err := <-done; err == nil {
				t.Fatal("canceled call returned success")
			}
		}
	})
}

func TestGoClientSlowReaderAndLargeFrame(t *testing.T) {
	t.Run("slow reader", func(t *testing.T) {
		tmp := t.TempDir()
		cmd := exec.Command(requireBinary(t), "guard", "serve",
			"--policy", policyPath(),
			"--state", filepath.Join(tmp, "guard.db"),
			"--profile", "fixture-v1")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
				_, _ = cmd.Process.Wait()
			}
		}()
		payload := strings.Repeat("x", 320000)
		evalLine := func(i int) string {
			req := map[string]any{
				"jsonrpc": "2.0",
				"id":      fmt.Sprintf("e%d", i),
				"method":  "evaluate",
				"params": map[string]any{
					"event_id":    fmt.Sprintf("ev%d", i),
					"run_id":      "r1",
					"actor":       "support",
					"stage":       "before_transfer",
					"channel":     "model_input",
					"destination": "external_model",
					"fields": []any{
						map[string]any{"path": "/text", "kind": "free_text", "value": "Email alex@example.com " + payload},
					},
				},
			}
			raw, _ := json.Marshal(req)
			return string(raw)
		}
		writeErr := make(chan error, 1)
		go func() {
			sendLine := func(line string) error {
				_, err := io.WriteString(stdin, line+"\n")
				return err
			}
			if err := sendLine(`{"jsonrpc":"2.0","id":"q1","method":"initialize","params":{"protocol_major":1,"protocol_minor":0,"adapter":"strands-python","adapter_version":"0.1.0","capabilities":{"before_transfer":{"model_input":["inspect","rewrite","block"],"model_output":["inspect","rewrite","block"]},"before_tool":["inspect","block","approve","observe_outcome"],"before_retrieval":["inspect","block"]}}}`); err != nil {
				writeErr <- err
				return
			}
			for i := 0; i < 4; i++ {
				if err := sendLine(evalLine(i)); err != nil {
					writeErr <- err
					return
				}
			}
			if err := sendLine(`{"jsonrpc":"2.0","id":"s1","method":"shutdown","params":{}}`); err != nil {
				writeErr <- err
				return
			}
			writeErr <- nil
		}()
		// Stay away from stdout until large replies fill the pipe and the
		// worker blocks on its writer behind the stalled reader.
		time.Sleep(100 * time.Millisecond)
		reader := bufio.NewReader(stdout)
		lineCh := make(chan string, 256)
		go func() {
			for {
				line, err := reader.ReadString('\n')
				if len(line) > 0 {
					lineCh <- line
				}
				if err != nil {
					close(lineCh)
					return
				}
			}
		}()
		seen := map[string]map[string]any{}
		timeout := time.After(10 * time.Second)
		for len(seen) < 6 {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("worker closed stdout with %d replies", len(seen))
				}
				var reply map[string]any
				if err := json.Unmarshal([]byte(line), &reply); err != nil {
					t.Fatal(err)
				}
				id, _ := reply["id"].(string)
				seen[id] = reply
			case <-timeout:
				t.Fatalf("slow reader timed out with %d replies", len(seen))
			}
		}
		for i := 0; i < 4; i++ {
			reply := seen[fmt.Sprintf("e%d", i)]
			result, _ := reply["result"].(map[string]any)
			if result["decision"] != "redact" {
				t.Fatalf("reply e%d = %v", i, reply)
			}
		}
		if seen["q1"]["result"] == nil || seen["s1"]["result"] == nil {
			t.Fatalf("missing init or shutdown reply")
		}
		if err := <-writeErr; err != nil {
			t.Fatalf("write input: %v", err)
		}
		_ = stdin.Close()
		wait := make(chan error, 1)
		go func() { wait <- cmd.Wait() }()
		select {
		case err := <-wait:
			if err != nil {
				t.Fatalf("worker exit: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("worker did not exit after shutdown")
		}
		cmd.Process = nil
	})

	t.Run("large frame", func(t *testing.T) {
		tmp := t.TempDir()
		c, err := blackbox.Start(blackbox.ClientOptions{
			Binary: requireBinary(t),
			Args: []string{"guard", "serve",
				"--policy", policyPath(),
				"--state", filepath.Join(tmp, "guard.db"),
				"--profile", "fixture-v1"},
			EvalTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.DoTimeout(context.Background(), helperInitRequest("q1"), 5*time.Second); err != nil {
			t.Fatal(err)
		}
		req := map[string]any{
			"jsonrpc": "2.0",
			"id":      "q2",
			"method":  "evaluate",
			"params": map[string]any{
				"event_id":    "e1",
				"run_id":      "r1",
				"actor":       "support",
				"stage":       "before_transfer",
				"channel":     "model_input",
				"destination": "local",
				"fields": []any{
					map[string]any{"path": "/text", "kind": "free_text", "value": strings.Repeat("a", 900000)},
				},
			},
		}
		if _, err := c.DoTimeout(context.Background(), req, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		shutdown := map[string]any{"jsonrpc": "2.0", "id": "q3", "method": "shutdown", "params": map[string]any{}}
		if _, err := c.DoTimeout(context.Background(), shutdown, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	})
}

func helperInitRequest(id string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "initialize",
		"params": map[string]any{
			"protocol_major":  1,
			"protocol_minor":  0,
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
}

func helperEvaluateRequest(id, eventID, tool string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "evaluate",
		"params": map[string]any{
			"event_id":    eventID,
			"run_id":      "r1",
			"actor":       "support",
			"stage":       "before_tool",
			"tool":        tool,
			"destination": "local",
			"arguments":   map[string]any{"record_id": "demo-1"},
		},
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	mode := "pass"
	for i := 0; i < len(os.Args); i++ {
		if os.Args[i] == "--" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
		}
	}
	reader := bufio.NewReader(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)
	send := func(v any) {
		raw, _ := json.Marshal(v)
		raw = append(raw, '\n')
		_, _ = writer.Write(raw)
		_ = writer.Flush()
	}
	var held []map[string]any
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			os.Exit(0)
		}
		var req map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &req); err != nil {
			os.Exit(1)
		}
		id, _ := req["id"].(string)
		method, _ := req["method"].(string)
		params, _ := req["params"].(map[string]any)
		switch method {
		case "initialize":
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"result": map[string]any{
					"protocol_major":     1,
					"protocol_minor":     0,
					"engine_version":     "0.0.0",
					"policy_revision":    "fake-v1",
					"effective_controls": []string{},
					"gaps":               []any{},
				},
			})
			if mode == "stop-reading-after-init" {
				for {
					time.Sleep(time.Hour)
				}
			}
		case "outcome":
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"recorded": true}})
		case "shutdown":
			if mode == "stubborn" {
				for {
					time.Sleep(time.Hour)
				}
			}
			send(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"closed": true}})
			os.Exit(0)
		case "evaluate":
			switch mode {
			case "malformed":
				_, _ = writer.WriteString("this is not json\n")
				_ = writer.Flush()
			case "dead":
				os.Exit(1)
			case "silent":
				for {
					time.Sleep(time.Hour)
				}
			case "hold":
				// Keep reading; never reply to this call.
			case "stubborn":
				send(helperDecision(req, "pass_through"))
			case "out-of-order":
				held = append(held, req)
				if len(held) == 2 {
					decision := func(r map[string]any) string {
						p, _ := r["params"].(map[string]any)
						if p["tool"] == "delete_record" {
							return "block"
						}
						return "pass_through"
					}
					send(helperDecision(held[1], decision(held[1])))
					send(helperDecision(held[0], decision(held[0])))
					held = nil
				}
			default:
				decision := "pass_through"
				if params["tool"] == "delete_record" {
					decision = "block"
				}
				send(helperDecision(req, decision))
			}
		default:
			send(map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"error": map[string]any{
					"code":    -32601,
					"message": "METHOD_NOT_FOUND",
					"data":    map[string]any{"retryable": false, "rule_ids": []string{}},
				},
			})
		}
	}
}

func helperDecision(req map[string]any, decision string) map[string]any {
	params, _ := req["params"].(map[string]any)
	eventID, _ := params["event_id"].(string)
	ruleIDs := []string{}
	riskIDs := []string{}
	reason := "NO_VIOLATION"
	if decision == "block" {
		ruleIDs = []string{"HW-TOOL-01"}
		riskIDs = []string{"LLM03:2026"}
		reason = "TOOL_NOT_PERMITTED"
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      req["id"],
		"result": map[string]any{
			"event_id":    eventID,
			"decision":    decision,
			"coverage":    "checked",
			"rule_ids":    ruleIDs,
			"risk_ids":    riskIDs,
			"reason_code": reason,
		},
	}
}
