// Package guard defines transport-independent types and interfaces for the
// local policy engine. It does not import Cobra, cloud providers or transports.
package guard

import (
	"context"
	"errors"
	"time"
)

// Stage is the point in the agent loop being checked.
type Stage string

const (
	StageBeforeTransfer    Stage = "before_transfer"
	StageBeforeTool        Stage = "before_tool"
	StageBeforeRetrieval   Stage = "before_retrieval"
	StageOfflineReview     Stage = "offline_review"
	StageOfflineEvaluation Stage = "offline_evaluation"
)

// DecisionKind is the action the host must apply.
type DecisionKind string

const (
	DecisionPassThrough     DecisionKind = "pass_through"
	DecisionBlock           DecisionKind = "block"
	DecisionRedact          DecisionKind = "redact"
	DecisionRequestApproval DecisionKind = "request_approval"
	DecisionReport          DecisionKind = "report"
)

// Coverage describes how completely the applicable checks ran.
type Coverage string

const (
	CoverageChecked     Coverage = "checked"
	CoveragePartial     Coverage = "partial"
	CoverageUnknown     Coverage = "unknown"
	CoverageUnsupported Coverage = "unsupported"
)

// FieldKind describes whether a transfer field may be rewritten.
type FieldKind string

const (
	FieldFreeText   FieldKind = "free_text"
	FieldStructured FieldKind = "structured"
)

// Field is one supplied transfer value addressed by a JSON Pointer.
type Field struct {
	Path  string
	Kind  FieldKind
	Value any
}

// Resource is one retrieval resource with trusted ACL evidence.
type Resource struct {
	ID            string
	AllowedScopes []string
}

// Event is one immutable check request from a trusted adapter.
type Event struct {
	EventID string
	RunID   string
	Actor   string
	Stage   Stage
	// Session is trusted transport context supplied by the worker. It is not
	// part of the wire evaluate params.
	Session    string
	TimeoutMS  int
	Extensions map[string]any

	// before_transfer
	Channel     string
	Destination string
	Fields      []Field
	// ProtectedMarkers is an optional v1.1 trusted fact. Nil means the host
	// did not supply markers; an empty non-nil slice means none are configured.
	ProtectedMarkers []string

	// before_tool
	Tool        string
	Arguments   map[string]any
	ApprovalRef string
	// WriteOrigin is the optional v1.1 trusted provenance for the action.
	WriteOrigin string

	// before_retrieval
	Principal string
	Scope     string
	Resources []Resource
}

// Replacement is a full replacement string for one free-text path.
type Replacement struct {
	Path  string
	Value string
}

// Decision is the immutable result of evaluating an event.
type Decision struct {
	EventID      string
	Decision     DecisionKind
	Coverage     Coverage
	RuleIDs      []string
	RiskIDs      []string
	ReasonCode   string
	Replacements []Replacement
	ApprovalRef  string
	ExpiresAt    time.Time
}

// Trusted write provenance values supplied by a host at protocol minor 1.
const (
	WriteOriginUntrustedRetrieved = "untrusted_retrieved"
	WriteOriginMixed              = "mixed"
	WriteOriginTrusted            = "trusted"
	WriteOriginUnknown            = "unknown"
)

// OfflineInput is the trusted input for one offline review or evaluation
// check. It never authorizes a live action.
type OfflineInput struct {
	FixtureID string
	RuleID    string
	Reference map[string]any
	Actual    map[string]any
}

// OutcomeStatus is the host's observed result for one event.
type OutcomeStatus string

const (
	OutcomeSucceeded OutcomeStatus = "succeeded"
	OutcomeFailed    OutcomeStatus = "failed"
	OutcomeDenied    OutcomeStatus = "denied"
	OutcomeCancelled OutcomeStatus = "cancelled"
	OutcomeUnknown   OutcomeStatus = "unknown"
)

// Outcome reports what happened after a decision. It cannot authorise work.
type Outcome struct {
	RunID   string
	EventID string
	Status  OutcomeStatus
}

// Clock supplies time. Tests inject a fake clock.
type Clock interface {
	Now() time.Time
}

// SystemClock is the wall clock in UTC.
type SystemClock struct{}

// Now returns the current UTC time.
func (SystemClock) Now() time.Time { return time.Now().UTC() }

// Engine is the shared policy service used by the CLI, stdio worker and HTTP
// gateway.
type Engine interface {
	Evaluate(ctx context.Context, e Event) (Decision, error)
	RecordOutcome(ctx context.Context, o Outcome) error
}

// EventKey identifies a logical event inside one trusted profile and policy
// revision.
type EventKey struct {
	Profile        string
	PolicyRevision string
	RunID          string
	EventID        string
}

// StoredEvent is the persisted decision metadata for an event. It never stores
// submitted values or replacements.
type StoredEvent struct {
	Key        EventKey
	Digest     string
	Decision   DecisionKind
	Coverage   Coverage
	RuleIDs    []string
	RiskIDs    []string
	ReasonCode string
	Outcome    OutcomeStatus
	CreatedAt  time.Time
}

// ApprovalRecord binds one pending approval challenge to an event and action.
type ApprovalRecord struct {
	Key          EventKey
	RefHash      string
	Ref          string
	ActionDigest string
	Actor        string
	Tool         string
	Destination  string
	Session      string
	ExpiresAt    time.Time
	ConsumedAt   *time.Time
}

// AuditRecord is a content-free audit entry. It must not contain raw prompts,
// arguments, replacements or approval references.
type AuditRecord struct {
	Key        EventKey
	Kind       string
	Stage      Stage
	Decision   DecisionKind
	Coverage   Coverage
	RuleIDs    []string
	RiskIDs    []string
	ReasonCode string
	Outcome    OutcomeStatus
	CreatedAt  time.Time
}

// Tx exposes one serialised state transaction.
type Tx interface {
	Event(ctx context.Context, key EventKey) (*StoredEvent, error)
	SaveEvent(ctx context.Context, rec StoredEvent) error
	ReserveAttempt(ctx context.Context, key EventKey, limit int) (bool, error)
	Approval(ctx context.Context, key EventKey) (*ApprovalRecord, error)
	SaveApproval(ctx context.Context, rec ApprovalRecord) error
	ConsumeApproval(ctx context.Context, key EventKey, now time.Time) (bool, error)
	RecordOutcome(ctx context.Context, key EventKey, status OutcomeStatus, now time.Time) error
	AddAudit(ctx context.Context, rec AuditRecord) error
}

// State persists transactional event, approval, budget and audit records.
type State interface {
	Update(ctx context.Context, fn func(Tx) error) error
	Close() error
}

var (
	// ErrEventConflict means an event ID was reused with changed content or an
	// outcome conflicts with the recorded terminal status.
	ErrEventConflict = errors.New("event conflict")
	// ErrApprovalInvalid means an approval reference is missing, expired,
	// replayed or bound to different content.
	ErrApprovalInvalid = errors.New("approval invalid")
	// ErrEventNotFound means an outcome refers to an event that was never
	// checked.
	ErrEventNotFound = errors.New("event not found")
	// ErrInvalidState means mandatory state is unavailable or corrupt.
	ErrInvalidState = errors.New("invalid guard state")
	// ErrInvalidEvent means the caller supplied an incomplete event.
	ErrInvalidEvent = errors.New("invalid guard event")
)
