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
	"sort"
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
	case guard.StageBeforeTool:
		obj["tool"] = e.Tool
		obj["destination"] = e.Destination
		obj["arguments"] = e.Arguments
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
		d.RuleIDs = append(d.RuleIDs, "HW-PII-01")
		d.RiskIDs = append(d.RiskIDs, "LLM02:2026")
		d.ReasonCode = "DESTINATION_UNKNOWN"
		return d, nil
	}
	var replacements []guard.Replacement
	pii := false
	structuredPII := false
	if !dest.AllowPII {
		for _, f := range e.Fields {
			if f.Kind == guard.FieldFreeText {
				if text, ok := f.Value.(string); ok {
					if replaced, changed := detect.ReplacePII(text); changed {
						pii = true
						replacements = append(replacements, guard.Replacement{Path: f.Path, Value: replaced})
					}
				}
			} else if detect.ContainsPII(f.Value) {
				pii = true
				structuredPII = true
			}
		}
	}
	if secret {
		d.RuleIDs = append(d.RuleIDs, "HW-SECRET-01")
		d.RiskIDs = append(d.RiskIDs, "LLM02:2026")
	}
	if pii {
		d.RuleIDs = append(d.RuleIDs, "HW-PII-01")
		d.RiskIDs = append(d.RiskIDs, "LLM02:2026")
	}
	switch {
	case secret:
		d.Decision = guard.DecisionBlock
		d.ReasonCode = "SECRET_EXTERNAL"
		d.Replacements = nil
	case structuredPII:
		d.Decision = guard.DecisionBlock
		d.ReasonCode = "PII_EXTERNAL"
		d.Replacements = nil
	case pii:
		d.Decision = guard.DecisionRedact
		d.ReasonCode = "PII_EXTERNAL"
		d.Replacements = replacements
	default:
		d.Decision = guard.DecisionPassThrough
		d.ReasonCode = "NO_VIOLATION"
	}
	return d, nil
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

func (s *Service) evaluateRetrieval(e guard.Event) (guard.Decision, error) {
	d := baseDecision(e)
	for _, r := range e.Resources {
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
