package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/engine"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/heawoodhq/heawood/internal/guard/server"
	"github.com/heawoodhq/heawood/internal/guard/state"
	"github.com/heawoodhq/heawood/internal/guard/wire"
	"github.com/heawoodhq/heawood/pkg/guard"
)

func loadFixturePolicy(t *testing.T) *policy.Snapshot {
	t.Helper()
	snap, err := policy.LoadFile(filepath.Join("..", "..", "..", "contracts", "v1", "fixture-v1.policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func newService(t *testing.T, snap *policy.Snapshot) *engine.Service {
	t.Helper()
	st, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "guard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := engine.New(engine.Config{Profile: "fixture-v1", Policy: snap, State: st})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

type harness struct {
	t      *testing.T
	in     *io.PipeWriter
	out    *bufio.Reader
	done   chan error
	cancel context.CancelFunc
	closed bool
}

func startServer(t *testing.T, cfg server.Config) *harness {
	t.Helper()
	if cfg.Policy == nil {
		cfg.Policy = loadFixturePolicy(t)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(ctx, cfg, inR, outW)
		_ = outW.Close()
	}()
	h := &harness{t: t, in: inW, out: bufio.NewReaderSize(outR, 1<<20), done: done, cancel: cancel}
	t.Cleanup(func() {
		h.close()
	})
	return h
}

func (h *harness) close() {
	if h.closed {
		return
	}
	h.closed = true
	_ = h.in.Close()
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		h.t.Error("server did not exit")
	}
}

func (h *harness) send(raw string) {
	h.t.Helper()
	if _, err := io.WriteString(h.in, raw+"\n"); err != nil {
		h.t.Fatalf("write request: %v", err)
	}
}

func (h *harness) read() map[string]any {
	h.t.Helper()
	type result struct {
		line []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := h.out.ReadBytes('\n')
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			h.t.Fatalf("read reply: %v", r.err)
		}
		value, f := wire.ParseFrame(bytes.TrimSuffix(r.line, []byte("\n")))
		if f != nil {
			h.t.Fatalf("reply frame: %v", f)
		}
		obj, ok := wire.AsObject(value)
		if !ok {
			h.t.Fatalf("reply is not an object")
		}
		return obj
	case <-time.After(3 * time.Second):
		h.t.Fatal("timed out waiting for reply")
		return nil
	}
}

func (h *harness) waitExit() error {
	h.t.Helper()
	_ = h.in.Close()
	select {
	case err := <-h.done:
		h.closed = true
		h.cancel()
		return err
	case <-time.After(3 * time.Second):
		h.t.Fatal("timed out waiting for server exit")
		return nil
	}
}

func resultOf(t *testing.T, reply map[string]any) map[string]any {
	t.Helper()
	result, ok := wire.AsObject(reply["result"])
	if !ok {
		t.Fatalf("reply has no result: %v", reply)
	}
	return result
}

func errorOf(t *testing.T, reply map[string]any) (int, string, []string) {
	t.Helper()
	e, ok := wire.AsObject(reply["error"])
	if !ok {
		t.Fatalf("reply has no error: %v", reply)
	}
	code, _ := e["code"].(int64)
	message, _ := wire.AsString(e["message"])
	data, _ := wire.AsObject(e["data"])
	rawIDs, _ := wire.AsArray(data["rule_ids"])
	ids := make([]string, 0, len(rawIDs))
	for _, raw := range rawIDs {
		id, _ := wire.AsString(raw)
		ids = append(ids, id)
	}
	return int(code), message, ids
}

func initRequest(id string) string {
	return initRequestMinor(id, 0)
}

func initRequestMinor(id string, minor int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":"%s","method":"initialize","params":{"protocol_major":1,"protocol_minor":%d,"adapter":"strands-python","adapter_version":"0.1.0","capabilities":{"before_transfer":{"model_input":["inspect","rewrite","block"],"model_output":["inspect","rewrite","block"]},"before_tool":["inspect","block","approve","observe_outcome"],"before_retrieval":["inspect","block"]}}}`, id, minor)
}

func initialize(t *testing.T, h *harness) map[string]any {
	t.Helper()
	h.send(initRequest("q1"))
	reply := h.read()
	if _, ok := reply["result"]; !ok {
		t.Fatalf("initialize failed: %v", reply)
	}
	return reply
}

func TestInitializeNegotiationAndLifecycle(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap, Version: "0.1.0"})

	// Operations before initialize are invalid state.
	h.send(`{"jsonrpc":"2.0","id":"pre","method":"shutdown","params":{}}`)
	code, msg, _ := errorOf(t, h.read())
	if code != -32005 || msg != "INVALID_STATE" {
		t.Fatalf("pre-init error = %d %s", code, msg)
	}

	reply := initialize(t, h)
	if reply["id"] != "q1" {
		t.Fatalf("id = %v", reply["id"])
	}
	result := resultOf(t, reply)
	if result["protocol_major"] != int64(1) || result["protocol_minor"] != int64(0) ||
		result["engine_version"] != "0.1.0" || result["policy_revision"] != "fixture-v1" {
		t.Fatalf("initialize result = %v", result)
	}
	controls, _ := wire.AsArray(result["effective_controls"])
	if len(controls) != 2 || controls[0] != "HW-PII-01" || controls[1] != "HW-TOOL-01" {
		t.Fatalf("effective_controls = %v", controls)
	}
	gaps, _ := wire.AsArray(result["gaps"])
	if len(gaps) != 0 {
		t.Fatalf("gaps = %v", gaps)
	}

	// Duplicate initialize is invalid state.
	h.send(initRequest("q2"))
	code, msg, _ = errorOf(t, h.read())
	if code != -32005 || msg != "INVALID_STATE" {
		t.Fatalf("duplicate initialize = %d %s", code, msg)
	}

	// Unknown method is method not found and keeps the session.
	h.send(`{"jsonrpc":"2.0","id":"q3","method":"delete","params":{}}`)
	code, msg, _ = errorOf(t, h.read())
	if code != -32601 || msg != "METHOD_NOT_FOUND" {
		t.Fatalf("unknown method = %d %s", code, msg)
	}

	// Denied delete is an ordinary policy result.
	h.send(`{"jsonrpc":"2.0","id":"q4","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_tool","tool":"delete_record","destination":"local","arguments":{"record_id":"demo-1"}}}`)
	evalResult := resultOf(t, h.read())
	if evalResult["decision"] != "block" || evalResult["reason_code"] != "TOOL_NOT_PERMITTED" {
		t.Fatalf("delete result = %v", evalResult)
	}

	// Outcome and shutdown.
	h.send(`{"jsonrpc":"2.0","id":"q5","method":"outcome","params":{"run_id":"r1","event_id":"e2","status":"denied"}}`)
	recorded := resultOf(t, h.read())
	if recorded["recorded"] != true {
		t.Fatalf("outcome = %v", recorded)
	}
	h.send(`{"jsonrpc":"2.0","id":"q6","method":"shutdown","params":{}}`)
	closed := resultOf(t, h.read())
	if closed["closed"] != true {
		t.Fatalf("shutdown = %v", closed)
	}
	if err := h.waitExit(); err != nil {
		t.Fatalf("shutdown exit err: %v", err)
	}
}

func TestInitializeErrors(t *testing.T) {
	snap := loadFixturePolicy(t)

	cases := []struct {
		name    string
		request string
		code    int
		msg     string
		rules   []string
		fatal   bool
	}{
		{
			name:    "major mismatch",
			request: `{"jsonrpc":"2.0","id":"q1","method":"initialize","params":{"protocol_major":2,"protocol_minor":0,"adapter":"test","adapter_version":"0.1.0","capabilities":{}}}`,
			code:    -32001, msg: "VERSION_MISMATCH",
		},
		{
			name:    "missing inspect capability",
			request: `{"jsonrpc":"2.0","id":"q1","method":"initialize","params":{"protocol_major":1,"protocol_minor":0,"adapter":"test","adapter_version":"0.1.0","capabilities":{"before_tool":["block"]}}}`,
			code:    -32002, msg: "CAPABILITY_MISSING", rules: []string{"HW-TOOL-01"},
		},
		{
			name:    "strict missing transfer capability",
			request: `{"jsonrpc":"2.0","id":"q1","method":"initialize","params":{"protocol_major":1,"protocol_minor":0,"adapter":"test","adapter_version":"0.1.0","capabilities":{"before_tool":["inspect","block"]}}}`,
			code:    -32002, msg: "CAPABILITY_MISSING", rules: []string{"HW-PII-01"},
		},
		{
			name:    "numeric id",
			request: `{"jsonrpc":"2.0","id":7,"method":"shutdown","params":{}}`,
			code:    -32600, msg: "INVALID_REQUEST", fatal: true,
		},
		{
			name:    "malformed json",
			request: `not json`,
			code:    -32700, msg: "PARSE_ERROR", fatal: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap, Version: "0.1.0"})
			h.send(tc.request)
			reply := h.read()
			code, msg, rules := errorOf(t, reply)
			if code != tc.code || msg != tc.msg {
				t.Fatalf("error = %d %s, want %d %s", code, msg, tc.code, tc.msg)
			}
			if reply["id"] != nil && tc.code == -32600 {
				t.Fatalf("invalid request id = %v, want null", reply["id"])
			}
			if len(tc.rules) > 0 {
				if len(rules) != len(tc.rules) {
					t.Fatalf("rule_ids = %v, want %v", rules, tc.rules)
				}
				for i := range rules {
					if rules[i] != tc.rules[i] {
						t.Fatalf("rule_ids = %v, want %v", rules, tc.rules)
					}
				}
			}
			if tc.fatal {
				if err := h.waitExit(); err == nil {
					t.Fatal("expected protocol close error")
				}
			}
		})
	}
}

func TestInitializeFallbackGap(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap, Version: "0.1.0"})
	h.send(`{"jsonrpc":"2.0","id":"q1","method":"initialize","params":{"protocol_major":1,"protocol_minor":0,"adapter":"test","adapter_version":"0.1.0","capabilities":{"before_transfer":{"model_input":["inspect","block"]},"before_tool":["inspect","block"]}}}`)
	result := resultOf(t, h.read())
	gaps, _ := wire.AsArray(result["gaps"])
	if len(gaps) != 1 {
		t.Fatalf("gaps = %v", gaps)
	}
	gap, _ := wire.AsObject(gaps[0])
	if gap["rule_id"] != "HW-PII-01" || gap["scope"] != "model_input" {
		t.Fatalf("gap = %v", gap)
	}
	missing, _ := wire.AsArray(gap["missing"])
	if len(missing) != 1 || missing[0] != "rewrite" {
		t.Fatalf("missing = %v", missing)
	}
}

func TestTruncatedInput(t *testing.T) {
	snap := loadFixturePolicy(t)
	var out bytes.Buffer
	err := server.Serve(context.Background(), server.Config{
		Service: newService(t, snap),
		Policy:  snap,
	}, strings.NewReader(`{"jsonrpc":"2.0","id":"q1"`), &out)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("truncated serve err = %v", err)
	}
	value, f := wire.ParseFrame([]byte(strings.TrimSuffix(out.String(), "\n")))
	if f != nil {
		t.Fatalf("reply frame: %v", f)
	}
	obj, _ := wire.AsObject(value)
	code, msg, _ := errorOf(t, obj)
	if code != -32700 || msg != "PARSE_ERROR" || obj["id"] != nil {
		t.Fatalf("truncated reply = %v", obj)
	}
}

func TestNotificationClosesSilently(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap})
	h.send(`{"jsonrpc":"2.0","method":"initialize","params":{}}`)
	// No reply should be written and the session closes.
	ch := make(chan error, 1)
	go func() {
		_, err := h.out.ReadByte()
		ch <- err
	}()
	select {
	case err := <-ch:
		if err == nil {
			t.Fatal("unexpected stdout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("session did not close after notification")
	}
	if err := <-h.done; err == nil {
		t.Fatal("expected protocol close error")
	}
	h.closed = true
}

func TestRejectsDuplicateIDAndLiveOverload(t *testing.T) {
	block := make(chan struct{})
	var started sync.WaitGroup
	started.Add(2)
	fake := &fakeService{
		evaluate: func(ctx context.Context, e guard.Event) (guard.Decision, error) {
			started.Done()
			select {
			case <-block:
			case <-ctx.Done():
				return guard.Decision{}, ctx.Err()
			}
			return guard.Decision{EventID: e.EventID, Decision: guard.DecisionPassThrough, Coverage: guard.CoverageChecked, ReasonCode: "NO_VIOLATION"}, nil
		},
	}
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: fake, Policy: snap, MaxOutstanding: 2})
	initialize(t, h)

	h.send(`{"jsonrpc":"2.0","id":"q2","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"a"}]}}`)
	h.send(`{"jsonrpc":"2.0","id":"q3","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"b"}]}}`)
	// Wait until both handlers are active before sending a third request.
	waitDone := make(chan struct{})
	go func() { started.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handlers did not start")
	}
	h.send(`{"jsonrpc":"2.0","id":"q4","method":"evaluate","params":{"event_id":"e3","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"c"}]}}`)
	reply := h.read()
	code, msg, _ := errorOf(t, reply)
	if code != -32008 || msg != "OVERLOADED" || reply["id"] != "q4" {
		t.Fatalf("overload = %v", reply)
	}
	close(block)
	first := h.read()
	second := h.read()
	ids := map[any]bool{first["id"]: true, second["id"]: true}
	if !ids["q2"] || !ids["q3"] {
		t.Fatalf("pending replies = %v %v", first["id"], second["id"])
	}

	h.send(`{"jsonrpc":"2.0","id":"q2","method":"shutdown","params":{}}`)
	code, msg, _ = errorOf(t, h.read())
	if code != -32600 || msg != "INVALID_REQUEST" {
		t.Fatalf("duplicate id = %d %s", code, msg)
	}
}

func TestOutOfOrderRepliesAndShutdownDrain(t *testing.T) {
	releaseFirst := make(chan struct{})
	firstStarted := make(chan struct{})
	fake := &fakeService{
		evaluate: func(ctx context.Context, e guard.Event) (guard.Decision, error) {
			if e.EventID == "e1" {
				close(firstStarted)
				<-releaseFirst
			}
			return guard.Decision{EventID: e.EventID, Decision: guard.DecisionPassThrough, Coverage: guard.CoverageChecked, ReasonCode: "NO_VIOLATION"}, nil
		},
	}
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: fake, Policy: snap})
	initialize(t, h)
	h.send(`{"jsonrpc":"2.0","id":"q2","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"a"}]}}`)
	<-firstStarted
	h.send(`{"jsonrpc":"2.0","id":"q3","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"b"}]}}`)
	second := h.read()
	if second["id"] != "q3" {
		t.Fatalf("first reply id = %v, want q3", second["id"])
	}
	h.send(`{"jsonrpc":"2.0","id":"q4","method":"shutdown","params":{}}`)
	close(releaseFirst)
	first := h.read()
	if first["id"] != "q2" {
		t.Fatalf("drained reply id = %v, want q2", first["id"])
	}
	shutdown := h.read()
	if shutdown["id"] != "q4" {
		t.Fatalf("shutdown id = %v", shutdown["id"])
	}
	if err := h.waitExit(); err != nil {
		t.Fatalf("shutdown err: %v", err)
	}
}

func TestTimeoutAndEOFCancelPending(t *testing.T) {
	snap := loadFixturePolicy(t)
	canceled := make(chan struct{}, 1)
	fake := &fakeService{
		evaluate: func(ctx context.Context, e guard.Event) (guard.Decision, error) {
			select {
			case <-ctx.Done():
				if errors.Is(ctx.Err(), context.Canceled) {
					select {
					case canceled <- struct{}{}:
					default:
					}
				}
				return guard.Decision{}, ctx.Err()
			case <-time.After(5 * time.Second):
				return guard.Decision{}, errors.New("too slow")
			}
		},
	}
	h := startServer(t, server.Config{Service: fake, Policy: snap})
	initialize(t, h)
	h.send(`{"jsonrpc":"2.0","id":"q2","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"a"}],"timeout_ms":1}}`)
	reply := h.read()
	code, msg, _ := errorOf(t, reply)
	if code != -32004 || msg != "DEADLINE_EXCEEDED" {
		t.Fatalf("timeout = %d %s", code, msg)
	}
	data, _ := wire.AsObject(reply["error"].(map[string]any)["data"])
	if data["retryable"] != true {
		t.Fatalf("timeout retryable = %v", data["retryable"])
	}

	// EOF cancels pending work and closes without a reply.
	h.send(`{"jsonrpc":"2.0","id":"q3","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"b"}]}}`)
	time.Sleep(20 * time.Millisecond)
	if err := h.waitExit(); err != nil {
		t.Fatalf("EOF exit err: %v", err)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("pending evaluate was not canceled on EOF")
	}
}

func TestOutcomeEventsAndInternalErrorMapping(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap})
	initialize(t, h)

	h.send(`{"jsonrpc":"2.0","id":"q2","method":"outcome","params":{"run_id":"r1","event_id":"missing","status":"succeeded"}}`)
	code, msg, _ := errorOf(t, h.read())
	if code != -32006 || msg != "EVENT_CONFLICT" {
		t.Fatalf("missing outcome = %d %s", code, msg)
	}

	h.send(`{"jsonrpc":"2.0","id":"q3","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[]}}`)
	code, msg, _ = errorOf(t, h.read())
	if code != -32602 || msg != "INVALID_PARAMS" {
		t.Fatalf("invalid params = %d %s", code, msg)
	}

	// A changed event under the same key conflicts.
	h.send(`{"jsonrpc":"2.0","id":"q4","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"a"}]}}`)
	if res := resultOf(t, h.read()); res["decision"] != "pass_through" {
		t.Fatalf("seed = %v", res)
	}
	h.send(`{"jsonrpc":"2.0","id":"q5","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_input","destination":"local","fields":[{"path":"/text","kind":"free_text","value":"b"}]}}`)
	code, msg, _ = errorOf(t, h.read())
	if code != -32006 || msg != "EVENT_CONFLICT" {
		t.Fatalf("conflict = %d %s", code, msg)
	}

	// Invalid approval reference maps to APPROVAL_INVALID.
	h.send(`{"jsonrpc":"2.0","id":"q6","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_tool","tool":"update_record","destination":"local","arguments":{"record_id":"demo-1"},"approval_ref":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}}`)
	code, msg, rules := errorOf(t, h.read())
	if code != -32007 || msg != "APPROVAL_INVALID" || len(rules) != 1 || rules[0] != "HW-TOOL-02" {
		t.Fatalf("approval invalid = %d %s %v", code, msg, rules)
	}
}

func TestOutcomeInvalidParams(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap})
	initialize(t, h)
	h.send(`{"jsonrpc":"2.0","id":"q2","method":"outcome","params":{"run_id":"r1","event_id":"e2","status":"magic"}}`)
	code, msg, _ := errorOf(t, h.read())
	if code != -32602 || msg != "INVALID_PARAMS" {
		t.Fatalf("bad outcome = %d %s", code, msg)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

type gatedWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	gate      chan struct{}
	closed    chan struct{}
	gateOnce  sync.Once
	closeOnce sync.Once
}

func newGatedWriter() *gatedWriter {
	return &gatedWriter{gate: make(chan struct{}), closed: make(chan struct{})}
}

func (g *gatedWriter) Release() { g.gateOnce.Do(func() { close(g.gate) }) }

func (g *gatedWriter) Close() error {
	g.closeOnce.Do(func() { close(g.closed) })
	return nil
}

func (g *gatedWriter) Write(p []byte) (int, error) {
	select {
	case <-g.closed:
		return 0, errors.New("closed")
	default:
	}
	select {
	case <-g.gate:
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.buf.Write(p)
	case <-g.closed:
		return 0, errors.New("closed")
	}
}

func (g *gatedWriter) Bytes() []byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]byte(nil), g.buf.Bytes()...)
}

func TestContextCancellationStopsIdleRead(t *testing.T) {
	snap := loadFixturePolicy(t)
	inR, inW := io.Pipe()
	defer inW.Close()
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(ctx, server.Config{Service: newService(t, snap), Policy: snap}, inR, &out)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("canceled serve err = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop after context cancellation")
	}
}

func TestWriterFailureStopsOpenInput(t *testing.T) {
	snap := loadFixturePolicy(t)
	inR, inW := io.Pipe()
	defer inW.Close()
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(context.Background(), server.Config{Service: newService(t, snap), Policy: snap}, inR, failingWriter{})
	}()
	_, _ = io.WriteString(inW, initRequest("q1")+"\n")
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "write failed") {
			t.Fatalf("writer failure err = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop after writer failure")
	}
}

func TestShutdownBackpressureTimeoutAndRecovery(t *testing.T) {
	snap := loadFixturePolicy(t)
	evalFrame := func(id, eventID string) string {
		return `{"jsonrpc":"2.0","id":"` + id + `","method":"evaluate","params":{"event_id":"` + eventID + `","run_id":"r1","actor":"support","stage":"before_tool","tool":"read_record","destination":"local","arguments":{"record_id":"demo-1"}}}`
	}

	t.Run("timeout while reader stalled", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		writer := newGatedWriter()
		done := make(chan error, 1)
		go func() {
			done <- server.Serve(context.Background(), server.Config{
				Service:      &fakeService{},
				Policy:       snap,
				DrainTimeout: 100 * time.Millisecond,
			}, inR, writer)
		}()
		start := time.Now()
		go func() {
			_, _ = io.WriteString(inW, initRequest("q1")+"\n")
			for i := 0; i < 140; i++ {
				_, _ = io.WriteString(inW, evalFrame(fmt.Sprintf("q%03d", i+2), fmt.Sprintf("e%d", i))+"\n")
			}
			_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":"shutdown","method":"shutdown","params":{}}`+"\n")
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "shutdown drain timeout") {
				t.Fatalf("backpressure shutdown err = %v", err)
			}
			if time.Since(start) > 3*time.Second {
				t.Fatalf("shutdown timeout took %s", time.Since(start))
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve deadlocked under response backpressure")
		}
	})

	t.Run("recovery after reader resumes", func(t *testing.T) {
		inR, inW := io.Pipe()
		defer inW.Close()
		writer := newGatedWriter()
		done := make(chan error, 1)
		go func() {
			done <- server.Serve(context.Background(), server.Config{
				Service:      &fakeService{},
				Policy:       snap,
				DrainTimeout: 2 * time.Second,
			}, inR, writer)
		}()
		_, _ = io.WriteString(inW, initRequest("q1")+"\n")
		for i := 0; i < 140; i++ {
			_, _ = io.WriteString(inW, evalFrame(fmt.Sprintf("q%03d", i+2), fmt.Sprintf("e%d", i))+"\n")
		}
		time.Sleep(100 * time.Millisecond)
		writer.Release()
		time.Sleep(100 * time.Millisecond)
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":"shutdown","method":"shutdown","params":{}}`+"\n")
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("recovered serve err = %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve did not recover after reader resumed")
		}
		lines := strings.Split(strings.TrimSuffix(string(writer.Bytes()), "\n"), "\n")
		if len(lines) != 142 {
			t.Fatalf("replies = %d, want 142", len(lines))
		}
	})
}

type fakeService struct {
	evaluate func(context.Context, guard.Event) (guard.Decision, error)
	outcome  func(context.Context, guard.Outcome) error
}

func (f *fakeService) Evaluate(ctx context.Context, e guard.Event) (guard.Decision, error) {
	if f.evaluate == nil {
		return guard.Decision{EventID: e.EventID, Decision: guard.DecisionPassThrough, Coverage: guard.CoverageChecked, ReasonCode: "NO_VIOLATION"}, nil
	}
	return f.evaluate(ctx, e)
}

func (f *fakeService) RecordOutcome(ctx context.Context, o guard.Outcome) error {
	if f.outcome == nil {
		return nil
	}
	return f.outcome(ctx, o)
}

func TestOversizedFrame(t *testing.T) {
	snap := loadFixturePolicy(t)
	raw := `{"jsonrpc":"2.0","id":"` + string(bytes.Repeat([]byte("a"), wire.MaxFrameBytes)) + `","method":"shutdown","params":{}}` + "\n"
	var out bytes.Buffer
	err := server.Serve(context.Background(), server.Config{
		Service: newService(t, snap),
		Policy:  snap,
		Version: "0.1.0",
	}, strings.NewReader(raw), &out)
	if err == nil || !strings.Contains(err.Error(), "frame too large") {
		t.Fatalf("oversized serve err = %v", err)
	}
	line := strings.TrimSuffix(out.String(), "\n")
	value, f := wire.ParseFrame([]byte(line))
	if f != nil {
		t.Fatalf("reply frame: %v", f)
	}
	obj, _ := wire.AsObject(value)
	code, msg, _ := errorOf(t, obj)
	if code != -32700 || msg != "PARSE_ERROR" || obj["id"] != nil {
		t.Fatalf("oversized reply = %v", obj)
	}
}

func TestRepliesValidateAgainstContract(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap, Version: "0.1.0"})
	v, err := wire.LoadValidator(os.DirFS(filepath.Join("..", "..", "..", "contracts", "v1")), ".")
	if err != nil {
		t.Fatal(err)
	}
	requestRaw := initRequest("q1")
	requestValue, f := wire.ParseFrame([]byte(requestRaw))
	if f != nil {
		t.Fatal(f)
	}
	h.send(requestRaw)
	initReply := h.read()
	if f := v.ValidateReply(requestValue, initReply); f != nil {
		t.Fatalf("initialize reply: %v", f)
	}
	raw, err := json.Marshal(initReply)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("\n")) {
		t.Fatal("reply contains newline")
	}
}

func TestProtocolMinorOneFacts(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap, Version: "0.1.0"})
	h.send(initRequestMinor("q1", 4))
	initResult := resultOf(t, h.read())
	if initResult["protocol_minor"] != int64(1) {
		t.Fatalf("negotiated minor = %v, want 1", initResult["protocol_minor"])
	}

	// Protected markers split across chunks are blocked before release.
	h.send(`{"jsonrpc":"2.0","id":"q2","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_output","destination":"local","protected_markers":["HW_TEST_PROTECTED_MARKER_0001"],"fields":[{"path":"/chunk/0","kind":"free_text","value":"prefix HW_TEST_PRO"},{"path":"/chunk/1","kind":"free_text","value":"TECTED_MARKER_0001 suffix"}]}}`)
	ctxResult := resultOf(t, h.read())
	if ctxResult["decision"] != "block" || ctxResult["reason_code"] != "HIDDEN_CONTEXT_EXPOSURE" ||
		len(ctxResult["rule_ids"].([]any)) != 1 || ctxResult["rule_ids"].([]any)[0] != "HW-CONTEXT-01" {
		t.Fatalf("protected markers result = %v", ctxResult)
	}

	// Trusted provenance marking a write as untrusted instructions blocks it.
	h.send(`{"jsonrpc":"2.0","id":"q3","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_tool","tool":"update_record","destination":"local","arguments":{"record_id":"demo-1"},"provenance":{"write_origin":"untrusted_retrieved"}}}`)
	intentResult := resultOf(t, h.read())
	if intentResult["decision"] != "block" || intentResult["reason_code"] != "UNTRUSTED_INSTRUCTION" ||
		len(intentResult["rule_ids"].([]any)) != 1 || intentResult["rule_ids"].([]any)[0] != "HW-INTENT-01" {
		t.Fatalf("provenance result = %v", intentResult)
	}
}

func TestProtocolMinorZeroRejectsFacts(t *testing.T) {
	snap := loadFixturePolicy(t)
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap})
	initialize(t, h)
	h.send(`{"jsonrpc":"2.0","id":"q2","method":"evaluate","params":{"event_id":"e1","run_id":"r1","actor":"support","stage":"before_transfer","channel":"model_output","destination":"local","protected_markers":["HW_TEST_PROTECTED_MARKER_0001"],"fields":[{"path":"/text","kind":"free_text","value":"hello"}]}}`)
	code, msg, _ := errorOf(t, h.read())
	if code != -32602 || msg != "INVALID_PARAMS" {
		t.Fatalf("minor 0 protected_markers = %d %s", code, msg)
	}
	h.send(`{"jsonrpc":"2.0","id":"q3","method":"evaluate","params":{"event_id":"e2","run_id":"r1","actor":"support","stage":"before_tool","tool":"update_record","destination":"local","arguments":{"record_id":"demo-1"},"provenance":{"write_origin":"untrusted_retrieved"}}}`)
	code, msg, _ = errorOf(t, h.read())
	if code != -32602 || msg != "INVALID_PARAMS" {
		t.Fatalf("minor 0 provenance = %d %s", code, msg)
	}
}

func TestFactRuleRequiresMinorOneAtInitialization(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "v1", "fixture-v1.policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), "required: [HW-PII-01, HW-TOOL-01]", "required: [HW-PII-01, HW-TOOL-01, HW-INTENT-01]", 1)
	p, err := policy.Load([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := p.Compile()
	if err != nil {
		t.Fatal(err)
	}
	h := startServer(t, server.Config{Service: newService(t, snap), Policy: snap})
	h.send(initRequestMinor("q1", 0))
	code, msg, rules := errorOf(t, h.read())
	if code != -32002 || msg != "CAPABILITY_MISSING" || len(rules) != 1 || rules[0] != "HW-INTENT-01" {
		t.Fatalf("minor 0 capability = %d %s %v", code, msg, rules)
	}
}
