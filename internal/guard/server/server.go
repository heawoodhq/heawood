// Package server serves the guard JSON-RPC v1 protocol over a pair of streams.
// It keeps policy and state behind the shared transport-independent service.
package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/heawoodhq/heawood/contracts"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/heawoodhq/heawood/internal/guard/wire"
	"github.com/heawoodhq/heawood/pkg/guard"
)

const (
	defaultMaxOutstanding = 64
	defaultDrainTimeout   = 5 * time.Second
	maxResponseBuffer     = 128
	maxProtocolMinor      = 1
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// Service is the transport-independent guard application service.
type Service interface {
	Evaluate(ctx context.Context, e guard.Event) (guard.Decision, error)
	RecordOutcome(ctx context.Context, o guard.Outcome) error
}

// Config wires trusted startup configuration for one stdio session.
type Config struct {
	Service        Service
	Policy         *policy.Snapshot
	Version        string
	SessionID      string
	MaxOutstanding int
	DrainTimeout   time.Duration
}

type sessionState int

const (
	stateNew sessionState = iota
	stateReady
	stateDraining
	stateClosed
)

type server struct {
	cfg          Config
	validator    *wire.Validator
	sessionID    string
	drainTimeout time.Duration
	in           io.Reader
	out          io.Writer

	ctx       context.Context
	cancel    context.CancelFunc
	abortOnce sync.Once
	finished  chan struct{}

	responses chan []byte
	slots     chan struct{}
	wg        sync.WaitGroup

	writerDone chan struct{}
	writeMu    sync.Mutex
	writeErr   error

	state           sessionState
	seenIDs         map[string]bool
	negotiatedMinor int
}

// Serve runs one JSON-RPC stdio session until clean EOF or shutdown. A
// protocol violation closes the connection and returns an error.
func Serve(ctx context.Context, cfg Config, in io.Reader, out io.Writer) error {
	if cfg.Service == nil || cfg.Policy == nil {
		return errors.New("guard server: service and policy are required")
	}
	if cfg.MaxOutstanding <= 0 {
		cfg.MaxOutstanding = defaultMaxOutstanding
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = defaultDrainTimeout
	}
	v, err := wire.LoadValidator(contracts.V1, "v1")
	if err != nil {
		return fmt.Errorf("guard server: load contracts: %w", err)
	}
	sessionID := cfg.SessionID
	if sessionID == "" {
		var b [16]byte
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return fmt.Errorf("guard server: session id: %w", err)
		}
		sessionID = hex.EncodeToString(b[:])
	}
	connCtx, cancel := context.WithCancel(ctx)
	s := &server{
		cfg:          cfg,
		validator:    v,
		sessionID:    sessionID,
		drainTimeout: cfg.DrainTimeout,
		in:           in,
		out:          out,
		ctx:          connCtx,
		cancel:       cancel,
		finished:     make(chan struct{}),
		responses:    make(chan []byte, maxResponseBuffer),
		slots:        make(chan struct{}, cfg.MaxOutstanding),
		writerDone:   make(chan struct{}),
		state:        stateNew,
		seenIDs:      map[string]bool{},
	}
	defer close(s.finished)
	defer cancel()

	go s.writeLoop(out)
	// Closing a Closer input (os.Stdin, a pipe) unblocks a pending read on
	// cancellation or writer failure.
	go func() {
		select {
		case <-s.ctx.Done():
			closeIfCloser(s.in)
		case <-s.finished:
		}
	}()
	// Parent cancellation aborts both sides so Serve returns promptly even when
	// the output writer is blocked.
	go func() {
		select {
		case <-ctx.Done():
			s.abort()
		case <-s.finished:
		}
	}()

	err = s.readLoop(bufio.NewReader(in))
	s.cancel()
	s.wg.Wait()
	close(s.responses)
	<-s.writerDone
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	werr := s.writeErr
	s.writeMu.Unlock()
	if werr != nil {
		return fmt.Errorf("guard server: write: %w", werr)
	}
	return nil
}

func closeIfCloser(v any) {
	if c, ok := v.(io.Closer); ok {
		_ = c.Close()
	}
}

func (s *server) abort() {
	s.abortOnce.Do(func() {
		s.cancel()
		closeIfCloser(s.in)
		closeIfCloser(s.out)
	})
}

func (s *server) writeLoop(out io.Writer) {
	defer close(s.writerDone)
	for frame := range s.responses {
		if len(frame) > wire.MaxFrameBytes {
			continue
		}
		line := make([]byte, 0, len(frame)+1)
		line = append(line, frame...)
		line = append(line, '\n')
		if _, err := out.Write(line); err != nil {
			s.writeMu.Lock()
			if s.writeErr == nil {
				s.writeErr = err
			}
			s.writeMu.Unlock()
			s.abort()
			return
		}
	}
}

func (s *server) enqueue(ctx context.Context, frame []byte) bool {
	select {
	case s.responses <- frame:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *server) sendError(_ context.Context, id any, e *rpcError) bool {
	select {
	case s.responses <- encodeError(id, e):
		return true
	case <-s.ctx.Done():
		return false
	default:
		// The output queue is full behind a stalled reader. Close the session
		// instead of blocking the input reader indefinitely.
		s.abort()
		return false
	}
}

func (s *server) readLoop(r *bufio.Reader) error {
	for {
		raw, err := readFrameLine(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				// EOF cancels pending work and closes silently.
				return nil
			}
			if s.ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, errFrameTooLarge) {
				s.sendError(s.ctx, nil, errParseError)
				return errors.New("guard server: frame too large")
			}
			if errors.Is(err, errTruncated) {
				s.sendError(s.ctx, nil, errParseError)
				return errors.New("guard server: truncated frame")
			}
			return fmt.Errorf("guard server: read: %w", err)
		}
		received := time.Now()
		fatal, err := s.handleFrame(raw, received)
		if err != nil {
			return err
		}
		if fatal {
			if s.state == stateDraining || s.state == stateClosed {
				return nil
			}
			return errProtocolClosed
		}
		if s.state == stateDraining {
			return nil
		}
	}
}

var (
	errFrameTooLarge  = errors.New("frame too large")
	errTruncated      = errors.New("truncated frame")
	errProtocolClosed = errors.New("guard server: protocol violation")
)

// readFrameLine requires a complete LF-terminated line and rejects oversized
// input before keeping more than MaxFrameBytes in memory.
func readFrameLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if len(buf)+len(chunk) > wire.MaxFrameBytes {
				return nil, errFrameTooLarge
			}
			buf = append(buf, chunk...)
			continue
		}
		if err == io.EOF {
			if len(buf) == 0 && len(chunk) == 0 {
				return nil, io.EOF
			}
			return nil, errTruncated
		}
		if err != nil {
			return nil, err
		}
		frameLen := len(buf) + len(chunk) - 1
		if frameLen > wire.MaxFrameBytes {
			return nil, errFrameTooLarge
		}
		buf = append(buf, chunk[:len(chunk)-1]...)
		return buf, nil
	}
}

// handleFrame returns fatal=true when the connection must close (after the
// shutdown reply when the session is draining).
func (s *server) handleFrame(raw []byte, received time.Time) (bool, error) {
	value, f := wire.ParseFrame(raw)
	if f != nil {
		s.sendError(s.ctx, nil, errParseError)
		return true, fmt.Errorf("%w: %s", errProtocolClosed, f.Code)
	}
	obj, ok := wire.AsObject(value)
	if !ok {
		s.sendError(s.ctx, nil, errInvalidRequest)
		return true, fmt.Errorf("%w: not_object", errProtocolClosed)
	}
	if _, hasMethod := obj["method"]; hasMethod {
		if _, hasID := obj["id"]; !hasID {
			// Notifications receive no reply and have no effect.
			return true, fmt.Errorf("%w: notification", errProtocolClosed)
		}
	}
	idVal, hasID := obj["id"]
	id, idOK := wire.AsString(idVal)
	if !hasID || !idOK || !idPattern.MatchString(id) {
		s.sendError(s.ctx, nil, errInvalidRequest)
		return true, fmt.Errorf("%w: invalid_id", errProtocolClosed)
	}
	methodVal, hasMethod := obj["method"]
	method, methodOK := wire.AsString(methodVal)
	if !hasMethod || !methodOK {
		s.sendError(s.ctx, id, errInvalidRequest)
		return true, fmt.Errorf("%w: invalid_method", errProtocolClosed)
	}
	if jsonrpc, ok := wire.AsString(obj["jsonrpc"]); !ok || jsonrpc != "2.0" {
		s.sendError(s.ctx, id, errInvalidRequest)
		return true, fmt.Errorf("%w: invalid_jsonrpc", errProtocolClosed)
	}
	if s.seenIDs[id] {
		s.sendError(s.ctx, id, errInvalidRequest)
		return true, fmt.Errorf("%w: duplicate_id", errProtocolClosed)
	}
	s.seenIDs[id] = true

	switch method {
	case "initialize", "evaluate", "outcome", "shutdown":
	default:
		s.sendError(s.ctx, id, errMethodNotFound)
		return false, nil
	}

	if s.state == stateNew && method != "initialize" {
		s.sendError(s.ctx, id, errInvalidState)
		return false, nil
	}
	if s.state == stateReady && method == "initialize" {
		s.sendError(s.ctx, id, errInvalidState)
		return false, nil
	}
	if s.state != stateNew && s.state != stateReady {
		s.sendError(s.ctx, id, errInvalidState)
		return false, nil
	}

	params, _ := wire.AsObject(obj["params"])
	if method == "initialize" {
		return s.handleInitialize(id, obj, params)
	}
	if f := wire.ValidateRequest(s.validator, value); f != nil {
		s.sendError(s.ctx, id, errInvalidParams)
		return false, nil
	}
	if method == "shutdown" {
		return s.handleShutdown(id)
	}
	if err := s.admit(id, method, params, received); err != nil {
		return false, err
	}
	return false, nil
}

func (s *server) handleInitialize(id string, obj map[string]any, params map[string]any) (bool, error) {
	if params == nil {
		s.sendError(s.ctx, id, errInvalidParams)
		return false, nil
	}
	if majorVal, ok := params["protocol_major"]; ok {
		if major, ok := intValue(majorVal); ok && major != 1 {
			s.sendError(s.ctx, id, errVersionMismatch())
			return false, nil
		}
	}
	if missingInspect, ruleIDs := s.capabilityShapeError(params); missingInspect {
		s.sendError(s.ctx, id, errCapabilityMissing(ruleIDs))
		return false, nil
	}
	if f := wire.ValidateRequest(s.validator, obj); f != nil {
		s.sendError(s.ctx, id, errInvalidParams)
		return false, nil
	}
	caps := parseCapabilities(params)
	clientMinor := 0
	if v, ok := params["protocol_minor"]; ok {
		if n, ok := intValue(v); ok {
			clientMinor = int(n)
		}
	}
	minor := clientMinor
	if minor > maxProtocolMinor {
		minor = maxProtocolMinor
	}
	if minor < 0 {
		minor = 0
	}
	controls, gaps, missing := negotiate(s.cfg.Policy, caps, minor)
	if len(missing) > 0 && s.cfg.Policy.Mode() == "strict" {
		s.sendError(s.ctx, id, errCapabilityMissing(missing))
		return false, nil
	}
	result := map[string]any{
		"protocol_major":     1,
		"protocol_minor":     minor,
		"engine_version":     nonEmpty(s.cfg.Version, "0.1.0"),
		"policy_revision":    s.cfg.Policy.Revision(),
		"effective_controls": controls,
		"gaps":               gaps,
	}
	s.state = stateReady
	s.negotiatedMinor = minor
	if !s.enqueue(s.ctx, encodeSuccess(id, result)) {
		return true, nil
	}
	return false, nil
}

func (s *server) handleShutdown(id string) (bool, error) {
	s.state = stateDraining
	// Wait for earlier handlers to finish and enqueue their replies, then
	// reply to shutdown last so every accepted call is drained first.
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(s.drainTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		s.abort()
		<-done
		return true, errors.New("guard server: shutdown drain timeout")
	case <-s.ctx.Done():
		<-done
		return true, errors.New("guard server: shutdown canceled")
	}
	s.state = stateClosed
	if !s.enqueue(s.ctx, encodeSuccess(id, map[string]any{"closed": true})) {
		return true, nil
	}
	return true, nil
}

func (s *server) admit(id, method string, params map[string]any, received time.Time) error {
	select {
	case s.slots <- struct{}{}:
	default:
		s.sendError(s.ctx, id, errOverloaded)
		return nil
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() { <-s.slots }()
		var frame []byte
		if method == "evaluate" {
			frame = s.handleEvaluate(id, params, received)
		} else {
			frame = s.handleOutcome(id, params, received)
		}
		if frame != nil {
			s.enqueue(s.ctx, frame)
		}
	}()
	return nil
}

func (s *server) handleEvaluate(id string, params map[string]any, received time.Time) []byte {
	if s.negotiatedMinor < 1 {
		if _, ok := params["provenance"]; ok {
			return encodeError(id, errInvalidParams)
		}
		if _, ok := params["protected_markers"]; ok {
			return encodeError(id, errInvalidParams)
		}
	}
	event, err := eventFromParams(params, s.sessionID)
	if err != nil {
		return encodeError(id, errInvalidParams)
	}
	ctx, cancel := s.requestContext(received, event.TimeoutMS)
	defer cancel()
	decision, evalErr := s.cfg.Service.Evaluate(ctx, event)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return encodeError(id, errDeadlineExceeded)
	}
	if s.ctx.Err() != nil {
		return nil
	}
	if evalErr != nil {
		return encodeError(id, s.mapEngineError(evalErr, params))
	}
	return encodeSuccess(id, decisionResult(decision))
}

func (s *server) handleOutcome(id string, params map[string]any, received time.Time) []byte {
	runID, _ := wire.AsString(params["run_id"])
	eventID, _ := wire.AsString(params["event_id"])
	status, _ := wire.AsString(params["status"])
	ctx, cancel := s.requestContext(received, 0)
	defer cancel()
	err := s.cfg.Service.RecordOutcome(ctx, guard.Outcome{
		RunID:   runID,
		EventID: eventID,
		Status:  guard.OutcomeStatus(status),
	})
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return encodeError(id, errDeadlineExceeded)
	}
	if s.ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return encodeError(id, s.mapEngineError(err, params))
	}
	return encodeSuccess(id, map[string]any{"recorded": true})
}

func (s *server) requestContext(received time.Time, timeoutMS int) (context.Context, context.CancelFunc) {
	if timeoutMS <= 0 {
		return context.WithCancel(s.ctx)
	}
	deadline := received.Add(time.Duration(timeoutMS) * time.Millisecond)
	return context.WithDeadline(s.ctx, deadline)
}

func (s *server) mapEngineError(err error, params map[string]any) *rpcError {
	switch {
	case errors.Is(err, guard.ErrEventConflict), errors.Is(err, guard.ErrEventNotFound):
		return errEventConflict
	case errors.Is(err, guard.ErrApprovalInvalid):
		return errApprovalInvalid(s.approvalRuleIDs(params))
	case errors.Is(err, guard.ErrInvalidEvent):
		return errInvalidParams
	case errors.Is(err, guard.ErrInvalidState):
		return errInvalidState
	default:
		return errInternalError
	}
}

func (s *server) approvalRuleIDs(params map[string]any) []string {
	if stage, _ := wire.AsString(params["stage"]); stage != string(guard.StageBeforeTool) {
		return []string{}
	}
	var ids []string
	for _, rule := range s.cfg.Policy.Rules() {
		if rule.Stage == string(guard.StageBeforeTool) && rule.Decision == string(guard.DecisionRequestApproval) {
			ids = append(ids, rule.ID)
		}
	}
	return sortedUnique(ids)
}

func eventFromParams(params map[string]any, sessionID string) (guard.Event, error) {
	stage, _ := wire.AsString(params["stage"])
	e := guard.Event{
		EventID: stringField(params, "event_id"),
		RunID:   stringField(params, "run_id"),
		Actor:   stringField(params, "actor"),
		Stage:   guard.Stage(stage),
		Session: sessionID,
	}
	if v, ok := intValue(params["timeout_ms"]); ok {
		e.TimeoutMS = int(v)
	}
	if ext, ok := wire.AsObject(params["extensions"]); ok {
		e.Extensions = ext
	}
	switch e.Stage {
	case guard.StageBeforeTransfer:
		e.Channel = stringField(params, "channel")
		e.Destination = stringField(params, "destination")
		rawFields, _ := wire.AsArray(params["fields"])
		for _, raw := range rawFields {
			field, _ := wire.AsObject(raw)
			kind, _ := wire.AsString(field["kind"])
			e.Fields = append(e.Fields, guard.Field{
				Path:  stringField(field, "path"),
				Kind:  guard.FieldKind(kind),
				Value: field["value"],
			})
		}
		if raw, ok := params["protected_markers"]; ok {
			arr, _ := wire.AsArray(raw)
			markers := make([]string, 0, len(arr))
			for _, item := range arr {
				if marker, ok := wire.AsString(item); ok {
					markers = append(markers, marker)
				}
			}
			e.ProtectedMarkers = markers
		}
	case guard.StageBeforeTool:
		e.Tool = stringField(params, "tool")
		e.Destination = stringField(params, "destination")
		args, ok := wire.AsObject(params["arguments"])
		if !ok {
			return guard.Event{}, guard.ErrInvalidEvent
		}
		e.Arguments = args
		if ref, ok := wire.AsString(params["approval_ref"]); ok {
			e.ApprovalRef = ref
		}
		if provenance, ok := wire.AsObject(params["provenance"]); ok {
			e.WriteOrigin = stringField(provenance, "write_origin")
		}
	case guard.StageBeforeRetrieval:
		e.Principal = stringField(params, "principal")
		e.Scope = stringField(params, "scope")
		rawResources, _ := wire.AsArray(params["resources"])
		for _, raw := range rawResources {
			res, _ := wire.AsObject(raw)
			r := guard.Resource{ID: stringField(res, "id")}
			if scopes, ok := wire.AsArray(res["allowed_scopes"]); ok {
				for _, rawScope := range scopes {
					scope, _ := wire.AsString(rawScope)
					r.AllowedScopes = append(r.AllowedScopes, scope)
				}
			}
			e.Resources = append(e.Resources, r)
		}
	default:
		return guard.Event{}, guard.ErrInvalidEvent
	}
	return e, nil
}

func stringField(obj map[string]any, key string) string {
	s, _ := wire.AsString(obj[key])
	return s
}

func intValue(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	}
	return 0, false
}

func decisionResult(d guard.Decision) map[string]any {
	result := map[string]any{
		"event_id":    d.EventID,
		"decision":    string(d.Decision),
		"coverage":    string(d.Coverage),
		"rule_ids":    sortedUnique(d.RuleIDs),
		"risk_ids":    sortedUnique(d.RiskIDs),
		"reason_code": d.ReasonCode,
	}
	switch d.Decision {
	case guard.DecisionRedact:
		replacements := make([]any, 0, len(d.Replacements))
		for _, r := range d.Replacements {
			replacements = append(replacements, map[string]any{"path": r.Path, "value": r.Value})
		}
		result["replacements"] = replacements
	case guard.DecisionRequestApproval:
		result["approval_ref"] = d.ApprovalRef
		result["expires_at"] = d.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	return result
}

func sortedUnique(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func nonEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// Capability negotiation.

type clientCapabilities struct {
	beforeTransfer  map[string][]string
	beforeTool      []string
	beforeRetrieval []string
}

type gap struct {
	RuleID  string   `json:"rule_id"`
	Scope   string   `json:"scope"`
	Missing []string `json:"missing"`
}

func parseCapabilities(params map[string]any) clientCapabilities {
	var caps clientCapabilities
	raw, ok := wire.AsObject(params["capabilities"])
	if !ok {
		return caps
	}
	if bt, ok := wire.AsObject(raw["before_transfer"]); ok {
		caps.beforeTransfer = map[string][]string{}
		for ch, v := range bt {
			caps.beforeTransfer[ch] = stringsFromArray(v)
		}
	}
	if arr, ok := wire.AsArray(raw["before_tool"]); ok {
		caps.beforeTool = stringsFromArray(arr)
	}
	if arr, ok := wire.AsArray(raw["before_retrieval"]); ok {
		caps.beforeRetrieval = stringsFromArray(arr)
	}
	return caps
}

func stringsFromArray(v any) []string {
	arr, _ := wire.AsArray(v)
	out := make([]string, 0, len(arr))
	for _, raw := range arr {
		if s, ok := wire.AsString(raw); ok {
			out = append(out, s)
		}
	}
	return out
}

// capabilityShapeError detects action flags advertised without inspect before
// schema validation turns them into a generic invalid-params error.
func (s *server) capabilityShapeError(params map[string]any) (bool, []string) {
	raw, ok := wire.AsObject(params["capabilities"])
	if !ok {
		return false, nil
	}
	var ids []string
	found := false
	check := func(scope, stage string, arr []any) {
		flags := map[string]bool{}
		for _, rawFlag := range arr {
			if flag, ok := wire.AsString(rawFlag); ok {
				flags[flag] = true
			}
		}
		if hasActionFlag(flags) && !flags["inspect"] {
			found = true
			ids = append(ids, s.requiredRulesForStage(stage)...)
		}
	}
	if bt, ok := wire.AsObject(raw["before_transfer"]); ok {
		for _, ch := range sortedKeys(bt) {
			arr, _ := wire.AsArray(bt[ch])
			check(ch, string(guard.StageBeforeTransfer), arr)
		}
	}
	if arr, ok := wire.AsArray(raw["before_tool"]); ok {
		check("before_tool", string(guard.StageBeforeTool), arr)
	}
	if arr, ok := wire.AsArray(raw["before_retrieval"]); ok {
		check("before_retrieval", string(guard.StageBeforeRetrieval), arr)
	}
	return found, sortedUnique(ids)
}

func hasActionFlag(flags map[string]bool) bool {
	for _, f := range []string{"block", "rewrite", "approve", "observe_outcome"} {
		if flags[f] {
			return true
		}
	}
	return false
}

func (s *server) requiredRulesForStage(stage string) []string {
	var ids []string
	for _, id := range s.cfg.Policy.Required() {
		rule, ok := s.cfg.Policy.Rule(id)
		if ok && rule.Stage == stage {
			ids = append(ids, id)
		}
	}
	return ids
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func negotiate(p *policy.Snapshot, caps clientCapabilities, minor int) ([]string, []gap, []string) {
	var controls []string
	var gaps []gap
	var missingRules []string
	seenGap := map[string]bool{}
	addGap := func(g gap) {
		g.Missing = sortedUnique(g.Missing)
		if len(g.Missing) == 0 {
			return
		}
		key := g.RuleID + "\x00" + g.Scope + "\x00" + strings.Join(g.Missing, ",")
		if seenGap[key] {
			return
		}
		seenGap[key] = true
		gaps = append(gaps, g)
	}
	for _, id := range sortedUnique(p.Required()) {
		rule, ok := p.Rule(id)
		if !ok {
			missingRules = append(missingRules, id)
			continue
		}
		req := append([]string(nil), rule.Requires...)
		if rule.MinProtocolMinor() > minor {
			missingRules = append(missingRules, id)
			scope := "model_input"
			if rule.Stage == string(guard.StageBeforeTool) {
				scope = "before_tool"
			}
			addGap(gap{RuleID: id, Scope: scope, Missing: req})
			continue
		}
		switch rule.Stage {
		case string(guard.StageBeforeTransfer):
			channels := sortedKeys(caps.beforeTransfer)
			if len(channels) == 0 {
				missingRules = append(missingRules, id)
				addGap(gap{RuleID: id, Scope: "model_input", Missing: append(req, "block")})
				continue
			}
			allEnforced := true
			for _, ch := range channels {
				ok, miss, fallback := enforced(caps.beforeTransfer[ch], rule)
				if !ok {
					allEnforced = false
					addGap(gap{RuleID: id, Scope: ch, Missing: append(miss, "block")})
					continue
				}
				if fallback {
					addGap(gap{RuleID: id, Scope: ch, Missing: miss})
				}
			}
			if allEnforced {
				controls = append(controls, id)
			} else {
				missingRules = append(missingRules, id)
			}
		case string(guard.StageBeforeTool):
			ok, miss, _ := enforced(caps.beforeTool, rule)
			if ok {
				controls = append(controls, id)
			} else {
				missingRules = append(missingRules, id)
				addGap(gap{RuleID: id, Scope: "before_tool", Missing: miss})
			}
		case string(guard.StageBeforeRetrieval):
			ok, miss, _ := enforced(caps.beforeRetrieval, rule)
			if ok {
				controls = append(controls, id)
			} else {
				missingRules = append(missingRules, id)
				addGap(gap{RuleID: id, Scope: "before_retrieval", Missing: miss})
			}
		}
	}
	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].RuleID != gaps[j].RuleID {
			return gaps[i].RuleID < gaps[j].RuleID
		}
		return gaps[i].Scope < gaps[j].Scope
	})
	if gaps == nil {
		gaps = []gap{}
	}
	if controls == nil {
		controls = []string{}
	}
	return sortedUnique(controls), gaps, sortedUnique(missingRules)
}

func enforced(flags []string, rule policy.Rule) (bool, []string, bool) {
	present := make(map[string]bool, len(flags))
	for _, f := range flags {
		present[f] = true
	}
	var missing []string
	for _, req := range sortedUnique(rule.Requires) {
		if !present[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) == 0 {
		return true, []string{}, false
	}
	// A redaction rule may enforce by blocking when rewriting is unavailable.
	if rule.Stage == string(guard.StageBeforeTransfer) && rule.Decision == string(guard.DecisionRedact) &&
		present["inspect"] && present["block"] && !present["rewrite"] {
		return true, missing, true
	}
	return false, missing, false
}

// Errors.

type errorData struct {
	Retryable bool     `json:"retryable"`
	RuleIDs   []string `json:"rule_ids"`
}

type rpcError struct {
	Code    int
	Message string
	Data    errorData
}

func makeError(code int, message string, retryable bool, ruleIDs []string) *rpcError {
	if ruleIDs == nil {
		ruleIDs = []string{}
	}
	return &rpcError{Code: code, Message: message, Data: errorData{Retryable: retryable, RuleIDs: sortedUnique(ruleIDs)}}
}

var (
	errParseError       = makeError(-32700, "PARSE_ERROR", false, nil)
	errInvalidRequest   = makeError(-32600, "INVALID_REQUEST", false, nil)
	errMethodNotFound   = makeError(-32601, "METHOD_NOT_FOUND", false, nil)
	errInvalidParams    = makeError(-32602, "INVALID_PARAMS", false, nil)
	errInternalError    = makeError(-32603, "INTERNAL_ERROR", false, nil)
	errCapMissingBase   = makeError(-32002, "CAPABILITY_MISSING", false, nil)
	errDeadlineExceeded = makeError(-32004, "DEADLINE_EXCEEDED", true, nil)
	errInvalidState     = makeError(-32005, "INVALID_STATE", false, nil)
	errEventConflict    = makeError(-32006, "EVENT_CONFLICT", false, nil)
	errOverloaded       = makeError(-32008, "OVERLOADED", true, nil)
)

func errVersionMismatch() *rpcError { return makeError(-32001, "VERSION_MISMATCH", false, nil) }

func errCapabilityMissing(ruleIDs []string) *rpcError {
	return makeError(errCapMissingBase.Code, errCapMissingBase.Message, false, ruleIDs)
}

func errApprovalInvalid(ruleIDs []string) *rpcError {
	return makeError(-32007, "APPROVAL_INVALID", false, ruleIDs)
}

func encodeSuccess(id string, result any) []byte {
	frame, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	if err != nil || len(frame) > wire.MaxFrameBytes {
		return encodeError(id, errInternalError)
	}
	return frame
}

func encodeError(id any, e *rpcError) []byte {
	frame, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error": map[string]any{
			"code":    e.Code,
			"message": e.Message,
			"data":    e.Data,
		},
	})
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"INTERNAL_ERROR","data":{"retryable":false,"rule_ids":[]}}}`)
	}
	return frame
}
