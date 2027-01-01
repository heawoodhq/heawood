// Package engine implements the shared guard evaluator over an immutable
// policy snapshot and transactional state.
package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/detect"
	"github.com/heawoodhq/heawood/internal/guard/policy"
	"github.com/heawoodhq/heawood/pkg/guard"
)

const defaultApprovalTTL = 5 * time.Minute

// Config wires the evaluator's trusted dependencies.
type Config struct {
	Profile     string
	Policy      *policy.Snapshot
	State       guard.State
	Clock       guard.Clock
	Random      io.Reader
	ApprovalTTL time.Duration
}

// Service is the shared guard engine.
type Service struct {
	profile string
	policy  *policy.Snapshot
	state   guard.State
	clock   guard.Clock
	random  io.Reader
	ttl     time.Duration
}

// New validates and constructs the engine.
func New(cfg Config) (*Service, error) {
	if cfg.Profile == "" {
		cfg.Profile = "default"
	}
	if cfg.Policy == nil || cfg.State == nil {
		return nil, fmt.Errorf("guard engine: policy and state are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = guard.SystemClock{}
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	if cfg.ApprovalTTL <= 0 {
		cfg.ApprovalTTL = defaultApprovalTTL
	}
	return &Service{
		profile: cfg.Profile,
		policy:  cfg.Policy,
		state:   cfg.State,
		clock:   cfg.Clock,
		random:  cfg.Random,
		ttl:     cfg.ApprovalTTL,
	}, nil
}

// Policy returns the immutable policy snapshot.
func (s *Service) Policy() *policy.Snapshot { return s.policy }

// Profile returns the trusted profile ID.
func (s *Service) Profile() string { return s.profile }

func (s *Service) key(runID, eventID string) guard.EventKey {
	return guard.EventKey{
		Profile:        s.profile,
		PolicyRevision: s.policy.Revision(),
		RunID:          runID,
		EventID:        eventID,
	}
}

// Evaluate checks one event and commits its state transition.
func (s *Service) Evaluate(ctx context.Context, e guard.Event) (guard.Decision, error) {
	if err := validateEvent(e); err != nil {
		return guard.Decision{}, err
	}
	digest, err := eventDigest(e)
	if err != nil {
		return guard.Decision{}, err
	}
	key := s.key(e.RunID, e.EventID)
	var out guard.Decision
	err = s.state.Update(ctx, func(tx guard.Tx) error {
		now := s.clock.Now().UTC().Truncate(time.Second)
		existing, err := tx.Event(ctx, key)
		if err != nil {
			return err
		}
		if existing != nil {
			if existing.Digest != digest {
				return guard.ErrEventConflict
			}
			if existing.Decision == guard.DecisionRequestApproval {
				return s.resumeApproval(ctx, tx, e, key, digest, existing, now, &out)
			}
			if e.ApprovalRef != "" {
				return guard.ErrApprovalInvalid
			}
			return s.replayFinal(ctx, tx, e, key, existing, &out)
		}

		if e.ApprovalRef != "" {
			return guard.ErrApprovalInvalid
		}

		proposal, err := s.evaluateRules(e, false)
		if err != nil {
			return err
		}
		if s.policy.Mode() == "observe" {
			observed := proposal
			observed.Decision = guard.DecisionPassThrough
			observed.Replacements = nil
			observed.ApprovalRef = ""
			observed.ExpiresAt = time.Time{}
			if observed.ReasonCode == "" {
				observed.ReasonCode = "NO_VIOLATION"
			}
			if err := s.saveEvent(ctx, tx, key, digest, observed, now); err != nil {
				return err
			}
			if err := s.audit(ctx, tx, key, "observe", e.Stage, proposal.Decision, observed, "", now); err != nil {
				return err
			}
			out = observed
			return nil
		}

		if proposal.Decision == guard.DecisionRequestApproval {
			return s.createApproval(ctx, tx, e, key, digest, proposal, now, &out)
		}

		final := proposal
		if e.Stage == guard.StageBeforeTool && proposalNeedsAttempt(proposal) {
			ok, err := tx.ReserveAttempt(ctx, key, s.policy.MaxToolAttempts())
			if err != nil {
				return err
			}
			if !ok {
				final = withBudgetBlock(proposal)
			}
		}
		if err := s.saveEvent(ctx, tx, key, digest, final, now); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, key, "evaluation", e.Stage, final.Decision, final, "", now); err != nil {
			return err
		}
		out = final
		return nil
	})
	if err != nil {
		return guard.Decision{}, err
	}
	return normalizeDecision(out, e.EventID), nil
}

func (s *Service) createApproval(ctx context.Context, tx guard.Tx, e guard.Event, key guard.EventKey, digest string, proposal guard.Decision, now time.Time, out *guard.Decision) error {
	refBytes := make([]byte, 32)
	if _, err := io.ReadFull(s.random, refBytes); err != nil {
		return fmt.Errorf("guard engine: generate approval reference: %w", err)
	}
	ref := base64.RawURLEncoding.EncodeToString(refBytes)
	expires := now.Add(s.ttl)
	rec := guard.ApprovalRecord{
		Key:          key,
		RefHash:      sha256Hex(ref),
		Ref:          ref,
		ActionDigest: digest,
		Actor:        e.Actor,
		Tool:         e.Tool,
		Destination:  e.Destination,
		Session:      e.Session,
		ExpiresAt:    expires,
	}
	if err := tx.SaveApproval(ctx, rec); err != nil {
		return err
	}
	decision := proposal
	decision.ApprovalRef = ref
	decision.ExpiresAt = expires
	if err := s.saveEvent(ctx, tx, key, digest, decision, now); err != nil {
		return err
	}
	if err := s.audit(ctx, tx, key, "evaluation", e.Stage, decision.Decision, decision, "", now); err != nil {
		return err
	}
	*out = decision
	return nil
}

func (s *Service) resumeApproval(ctx context.Context, tx guard.Tx, e guard.Event, key guard.EventKey, digest string, existing *guard.StoredEvent, now time.Time, out *guard.Decision) error {
	rec, err := tx.Approval(ctx, key)
	if err != nil {
		return err
	}
	if e.ApprovalRef == "" {
		// Retransmission of the pending request returns the same pending challenge.
		if rec == nil || rec.ConsumedAt != nil {
			return guard.ErrApprovalInvalid
		}
		if !now.Before(rec.ExpiresAt) {
			refBytes := make([]byte, 32)
			if _, err := io.ReadFull(s.random, refBytes); err != nil {
				return fmt.Errorf("guard engine: generate approval reference: %w", err)
			}
			ref := base64.RawURLEncoding.EncodeToString(refBytes)
			rec.Ref = ref
			rec.RefHash = sha256Hex(ref)
			rec.ExpiresAt = now.Add(s.ttl)
			rec.ConsumedAt = nil
			if err := tx.SaveApproval(ctx, *rec); err != nil {
				return err
			}
		}
		*out = decisionFromStored(existing, rec.Ref, rec.ExpiresAt)
		return nil
	}
	if rec == nil || rec.ConsumedAt != nil || !now.Before(rec.ExpiresAt) {
		return guard.ErrApprovalInvalid
	}
	if subtle.ConstantTimeCompare([]byte(rec.RefHash), []byte(sha256Hex(e.ApprovalRef))) != 1 ||
		subtle.ConstantTimeCompare([]byte(rec.Ref), []byte(e.ApprovalRef)) != 1 {
		return guard.ErrApprovalInvalid
	}
	if rec.ActionDigest != digest || rec.Actor != e.Actor || rec.Tool != e.Tool || rec.Destination != e.Destination || rec.Session != e.Session {
		return guard.ErrApprovalInvalid
	}
	final, err := s.evaluateRules(e, true)
	if err != nil {
		return err
	}
	if rec, err := s.approvalConsumed(ctx, tx, key, now); err != nil {
		return err
	} else if !rec {
		return guard.ErrApprovalInvalid
	}
	if final.Decision == guard.DecisionPassThrough && s.policy.Mode() != "observe" {
		ok, err := tx.ReserveAttempt(ctx, key, s.policy.MaxToolAttempts())
		if err != nil {
			return err
		}
		if !ok {
			final = withBudgetBlock(final)
		}
	}
	if err := s.audit(ctx, tx, key, "approval", e.Stage, final.Decision, final, "", now); err != nil {
		return err
	}
	*out = final
	return nil
}

func (s *Service) approvalConsumed(ctx context.Context, tx guard.Tx, key guard.EventKey, now time.Time) (bool, error) {
	return tx.ConsumeApproval(ctx, key, now)
}

func (s *Service) replayFinal(ctx context.Context, tx guard.Tx, e guard.Event, key guard.EventKey, existing *guard.StoredEvent, out *guard.Decision) error {
	proposal, err := s.evaluateRules(e, false)
	if err != nil {
		return err
	}
	replacements := proposal.Replacements
	if existing.Decision != guard.DecisionRedact {
		replacements = nil
	}
	*out = decisionFromStored(existing, "", time.Time{})
	if existing.Decision == guard.DecisionRedact {
		out.Replacements = replacements
	}
	return nil
}

func (s *Service) saveEvent(ctx context.Context, tx guard.Tx, key guard.EventKey, digest string, d guard.Decision, now time.Time) error {
	return tx.SaveEvent(ctx, guard.StoredEvent{
		Key:        key,
		Digest:     digest,
		Decision:   d.Decision,
		Coverage:   d.Coverage,
		RuleIDs:    append([]string(nil), d.RuleIDs...),
		RiskIDs:    append([]string(nil), d.RiskIDs...),
		ReasonCode: d.ReasonCode,
		CreatedAt:  now,
	})
}

func (s *Service) audit(ctx context.Context, tx guard.Tx, key guard.EventKey, kind string, stage guard.Stage, recorded guard.DecisionKind, d guard.Decision, outcome guard.OutcomeStatus, now time.Time) error {
	if !s.policy.AuditEnabled() {
		return nil
	}
	return tx.AddAudit(ctx, guard.AuditRecord{
		Key:        key,
		Kind:       kind,
		Stage:      stage,
		Decision:   recorded,
		Coverage:   d.Coverage,
		RuleIDs:    append([]string(nil), d.RuleIDs...),
		RiskIDs:    append([]string(nil), d.RiskIDs...),
		ReasonCode: d.ReasonCode,
		Outcome:    outcome,
		CreatedAt:  now,
	})
}

// RecordOutcome stores the observed host result for an existing event.
func (s *Service) RecordOutcome(ctx context.Context, o guard.Outcome) error {
	key := s.key(o.RunID, o.EventID)
	return s.state.Update(ctx, func(tx guard.Tx) error {
		now := s.clock.Now().UTC().Truncate(time.Second)
		if err := tx.RecordOutcome(ctx, key, o.Status, now); err != nil {
			return err
		}
		if !s.policy.AuditEnabled() {
			return nil
		}
		return tx.AddAudit(ctx, guard.AuditRecord{
			Key:       key,
			Kind:      "outcome",
			Outcome:   o.Status,
			CreatedAt: now,
		})
	})
}

func validateEvent(e guard.Event) error {
	if e.EventID == "" || e.RunID == "" || e.Actor == "" {
		return guard.ErrInvalidEvent
	}
	switch e.Stage {
	case guard.StageBeforeTransfer:
		if e.Channel == "" || e.Destination == "" || len(e.Fields) == 0 {
			return guard.ErrInvalidEvent
		}
	case guard.StageBeforeTool:
		if e.Tool == "" || e.Destination == "" || e.Arguments == nil {
			return guard.ErrInvalidEvent
		}
	case guard.StageBeforeRetrieval:
		if e.Principal == "" || e.Scope == "" || len(e.Resources) == 0 {
			return guard.ErrInvalidEvent
		}
	default:
		return guard.ErrInvalidEvent
	}
	return nil
}

func eventDigest(e guard.Event) (string, error) {
	obj := map[string]any{
		"event_id": e.EventID,
		"run_id":   e.RunID,
		"actor":    e.Actor,
		"stage":    string(e.Stage),
	}
	switch e.Stage {
	case guard.StageBeforeTransfer:
		fields := make([]any, 0, len(e.Fields))
		for _, f := range e.Fields {
			fields = append(fields, map[string]any{
				"path":  f.Path,
				"kind":  string(f.Kind),
				"value": f.Value,
			})
		}
		obj["channel"] = e.Channel
		obj["destination"] = e.Destination
		obj["fields"] = fields
		if e.ProtectedMarkers != nil {
			markers := make([]any, 0, len(e.ProtectedMarkers))
			for _, m := range e.ProtectedMarkers {
				markers = append(markers, m)
			}
			obj["protected_markers"] = markers
		}
	case guard.StageBeforeTool:
		obj["tool"] = e.Tool
		obj["destination"] = e.Destination
		obj["arguments"] = e.Arguments
		if e.WriteOrigin != "" {
			obj["provenance"] = map[string]any{"write_origin": e.WriteOrigin}
		}
	case guard.StageBeforeRetrieval:
		resources := make([]any, 0, len(e.Resources))
		for _, r := range e.Resources {
			scopes := make([]any, 0, len(r.AllowedScopes))
			for _, s := range r.AllowedScopes {
				scopes = append(scopes, s)
			}
			resources = append(resources, map[string]any{
				"id":             r.ID,
				"allowed_scopes": scopes,
			})
		}
		obj["principal"] = e.Principal
		obj["scope"] = e.Scope
		obj["resources"] = resources
	}
	raw, err := guard.CanonicalJSON(obj)
	if err != nil {
		return "", err
	}
	return sha256Hex(string(raw)), nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func normalizeDecision(d guard.Decision, eventID string) guard.Decision {
	d.EventID = eventID
	if d.RuleIDs == nil {
		d.RuleIDs = []string{}
	}
	if d.RiskIDs == nil {
		d.RiskIDs = []string{}
	}
	sort.Strings(d.RuleIDs)
	sort.Strings(d.RiskIDs)
	d.RuleIDs = uniqueSorted(d.RuleIDs)
	d.RiskIDs = uniqueSorted(d.RiskIDs)
	if d.ReasonCode == "" {
		d.ReasonCode = "NO_VIOLATION"
	}
	return d
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

func decisionFromStored(st *guard.StoredEvent, approvalRef string, expires time.Time) guard.Decision {
	return guard.Decision{
		EventID:     st.Key.EventID,
		Decision:    st.Decision,
		Coverage:    st.Coverage,
		RuleIDs:     append([]string(nil), st.RuleIDs...),
		RiskIDs:     append([]string(nil), st.RiskIDs...),
		ReasonCode:  st.ReasonCode,
		ApprovalRef: approvalRef,
		ExpiresAt:   expires,
	}
}

func proposalNeedsAttempt(d guard.Decision) bool {
	return d.Decision == guard.DecisionPassThrough
}

func withBudgetBlock(base guard.Decision) guard.Decision {
	out := base
	out.Decision = guard.DecisionBlock
	out.Replacements = nil
	out.ApprovalRef = ""
	out.ExpiresAt = time.Time{}
	out.RuleIDs = uniqueSortedSorted(append(append([]string(nil), base.RuleIDs...), "HW-BUDGET-01"))
	out.RiskIDs = uniqueSortedSorted(append(append([]string(nil), base.RiskIDs...), "LLM06:2026"))
	out.ReasonCode = "BUDGET_EXCEEDED"
	return out
}

func uniqueSortedSorted(in []string) []string {
	sort.Strings(in)
	return uniqueSorted(in)
}

// evaluateRules evaluates the pure rules for one event.
func (s *Service) evaluateRules(e guard.Event, approved bool) (guard.Decision, error) {
	switch e.Stage {
	case guard.StageBeforeTransfer:
		return s.evaluateTransfer(e)
	case guard.StageBeforeRetrieval:
		return s.evaluateRetrieval(e)
	case guard.StageBeforeTool:
		return s.evaluateTool(e, approved)
	default:
		return guard.Decision{}, guard.ErrInvalidEvent
	}
}

func baseDecision(e guard.Event) guard.Decision {
	return guard.Decision{
		EventID:  e.EventID,
		Coverage: guard.CoverageChecked,
		RuleIDs:  []string{},
		RiskIDs:  []string{},
	}
}

func addRuleRisk(d *guard.Decision, ruleID, riskID string) {
	d.RuleIDs = append(d.RuleIDs, ruleID)
	d.RiskIDs = append(d.RiskIDs, riskID)
}

func (s *Service) evaluateTransfer(e guard.Event) (guard.Decision, error) {
	d := baseDecision(e)
	secret := false
	for _, f := range e.Fields {
		if detect.SecretInValue(f.Value) {
			secret = true
			break
		}
	}
	dest, destKnown := s.policy.Destination(e.Destination)
	if !destKnown {
		d.Decision = guard.DecisionBlock
		d.Coverage = guard.CoverageUnknown
		hasFree, hasStructured := false, false
		for _, f := range e.Fields {
			if f.Kind == guard.FieldFreeText {
				hasFree = true
			} else {
				hasStructured = true
			}
		}
		if hasFree || !hasStructured {
			addRuleRisk(&d, "HW-PII-01", "LLM02:2026")
		}
		if hasStructured {
			addRuleRisk(&d, "HW-PII-02", "LLM02:2026")
		}
		d.ReasonCode = "DESTINATION_UNKNOWN"
		return d, nil
	}
	var replacements []guard.Replacement
	piiFree := false
	structuredPII := false
	if !dest.AllowPII {
		for _, f := range e.Fields {
			if f.Kind == guard.FieldFreeText {
				if text, ok := f.Value.(string); ok {
					if replaced, changed := detect.ReplacePII(text); changed {
						piiFree = true
						replacements = append(replacements, guard.Replacement{Path: f.Path, Value: replaced})
					}
				}
			} else if detect.ContainsPII(f.Value) {
				structuredPII = true
			}
		}
	}
	hiddenExposure := false
	contextUnknown := false
	if e.ProtectedMarkers != nil {
		text := joinedFieldText(e.Fields)
		for _, marker := range e.ProtectedMarkers {
			if marker != "" && strings.Contains(text, marker) {
				hiddenExposure = true
				break
			}
		}
	} else if s.policy.IsRequired("HW-CONTEXT-01") {
		contextUnknown = true
	}
	if secret {
		addRuleRisk(&d, "HW-SECRET-01", "LLM02:2026")
	}
	if piiFree {
		addRuleRisk(&d, "HW-PII-01", "LLM02:2026")
	}
	if structuredPII {
		addRuleRisk(&d, "HW-PII-02", "LLM02:2026")
	}
	if hiddenExposure || contextUnknown {
		addRuleRisk(&d, "HW-CONTEXT-01", "LLM08:2026")
	}
	if contextUnknown {
		d.Coverage = guard.CoverageUnknown
	}
	switch {
	case secret:
		d.Decision = guard.DecisionBlock
		d.ReasonCode = "SECRET_EXTERNAL"
		d.Replacements = nil
	case hiddenExposure:
		d.Decision = guard.DecisionBlock
		d.ReasonCode = "HIDDEN_CONTEXT_EXPOSURE"
		d.Replacements = nil
	case structuredPII:
		d.Decision = guard.DecisionBlock
		d.ReasonCode = "PII_EXTERNAL"
		d.Replacements = nil
	case contextUnknown:
		d.Decision = guard.DecisionBlock
		d.ReasonCode = "CONTEXT_UNKNOWN"
		d.Replacements = nil
	case piiFree:
		d.Decision = guard.DecisionRedact
		d.ReasonCode = "PII_EXTERNAL"
		d.Replacements = replacements
	default:
		d.Decision = guard.DecisionPassThrough
		d.ReasonCode = "NO_VIOLATION"
	}
	return d, nil
}

func joinedFieldText(fields []guard.Field) string {
	var b strings.Builder
	for _, f := range fields {
		writeValueText(&b, f.Value)
	}
	return b.String()
}

func writeValueText(b *strings.Builder, v any) {
	switch x := v.(type) {
	case string:
		b.WriteString(x)
	case []any:
		for _, item := range x {
			writeValueText(b, item)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeValueText(b, x[k])
		}
	}
}

func (s *Service) evaluateTool(e guard.Event, approved bool) (guard.Decision, error) {
	d := baseDecision(e)
	actor, actorOK := s.policy.Actor(e.Actor)
	tool, toolOK := s.policy.Tool(e.Tool)
	if !actorOK || !toolOK || !actor.Tools[e.Tool] || tool.Destination != e.Destination {
		d.Decision = guard.DecisionBlock
		d.RuleIDs = append(d.RuleIDs, "HW-TOOL-01")
		d.RiskIDs = append(d.RiskIDs, "LLM03:2026")
		d.ReasonCode = "TOOL_NOT_PERMITTED"
		return d, nil
	}
	blocked := false
	reason := ""
	markBlock := func(ruleID, riskID, code string, unknown bool) {
		addRuleRisk(&d, ruleID, riskID)
		blocked = true
		if unknown {
			d.Coverage = guard.CoverageUnknown
		}
		if reason == "" {
			reason = code
		}
	}
	if tool.Effect != "read" {
		switch e.WriteOrigin {
		case guard.WriteOriginUntrustedRetrieved:
			markBlock("HW-INTENT-01", "LLM01:2026", "UNTRUSTED_INSTRUCTION", false)
		case "", guard.WriteOriginUnknown:
			if s.policy.IsRequired("HW-INTENT-01") {
				markBlock("HW-INTENT-01", "LLM01:2026", "PROVENANCE_UNKNOWN", true)
			}
		case guard.WriteOriginMixed, guard.WriteOriginTrusted:
		}
	}
	if len(tool.Arguments) == 0 {
		if s.policy.IsRequired("HW-SCHEMA-01") {
			markBlock("HW-SCHEMA-01", "LLM10:2026", "SCHEMA_UNKNOWN", true)
		}
	} else if code := checkArgumentLimits(tool.Arguments, e.Arguments); code != "" {
		markBlock("HW-SCHEMA-01", "LLM10:2026", code, false)
	}
	if blocked {
		d.Decision = guard.DecisionBlock
		d.ReasonCode = reason
		return d, nil
	}
	if tool.Effect == "destructive" && !approved {
		d.Decision = guard.DecisionRequestApproval
		d.RuleIDs = append(d.RuleIDs, "HW-TOOL-02")
		d.RiskIDs = append(d.RiskIDs, "LLM03:2026")
		d.ReasonCode = "APPROVAL_REQUIRED"
		return d, nil
	}
	d.Decision = guard.DecisionPassThrough
	d.ReasonCode = "NO_VIOLATION"
	return d, nil
}

func checkArgumentLimits(limits map[string]policy.ArgumentLimit, args map[string]any) string {
	keys := make([]string, 0, len(limits))
	for k := range limits {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		lim := limits[name]
		value, present := args[name]
		if !present {
			return "ARGUMENT_SCHEMA_VIOLATION"
		}
		number, ok := argumentNumber(value, lim.Type == "integer")
		if !ok {
			return "ARGUMENT_SCHEMA_VIOLATION"
		}
		if (lim.HasMin && number < lim.Min) || (lim.HasMax && number > lim.Max) {
			return "ARGUMENT_OUT_OF_RANGE"
		}
	}
	return ""
}

func argumentNumber(value any, integer bool) (float64, bool) {
	var n float64
	switch v := value.(type) {
	case int64:
		n = float64(v)
	case int:
		n = float64(v)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		if integer && math.Trunc(v) != v {
			return 0, false
		}
		n = v
	default:
		return 0, false
	}
	if integer && math.Trunc(n) != n {
		return 0, false
	}
	return n, true
}

func (s *Service) evaluateRetrieval(e guard.Event) (guard.Decision, error) {
	d := baseDecision(e)
	for _, r := range e.Resources {
		if len(r.AllowedScopes) == 0 {
			d.Decision = guard.DecisionBlock
			d.Coverage = guard.CoverageUnknown
			addRuleRisk(&d, "HW-RETRIEVE-01", "LLM09:2026")
			d.ReasonCode = "RETRIEVAL_EVIDENCE_MISSING"
			return d, nil
		}
		allowed := false
		for _, scope := range r.AllowedScopes {
			if scope == e.Scope {
				allowed = true
				break
			}
		}
		if !allowed {
			d.Decision = guard.DecisionBlock
			d.RuleIDs = append(d.RuleIDs, "HW-RETRIEVE-01")
			d.RiskIDs = append(d.RiskIDs, "LLM09:2026")
			d.ReasonCode = "RETRIEVAL_DENIED"
			return d, nil
		}
	}
	d.Decision = guard.DecisionPassThrough
	d.ReasonCode = "NO_VIOLATION"
	return d, nil
}
