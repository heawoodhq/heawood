// Package state stores guard event, approval, budget and audit records in a
// separate SQLite database with owner-only permissions.
package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/heawoodhq/heawood/pkg/guard"
	_ "modernc.org/sqlite" // pure Go SQLite driver
)

const schemaVersion = 1

// ErrNewerSchema means the database was written by a later version.
var ErrNewerSchema = errors.New("guard database was written by a newer version")

// Store is the SQLite guard state database.
type Store struct {
	db *sql.DB
}

// DefaultPath is the default guard database location.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".heawood", "guard.db"), nil
}

// Open opens or creates the guard database at path.
func Open(ctx context.Context, path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := createPrivate(abs); err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	dsn := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(abs),
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate",
	}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	// One connection per process serialises local writers; SQLite's immediate
	// transactions and busy timeout handle other processes sharing the file.
	db.SetMaxOpenConns(1)
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func createPrivate(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(f.Chmod(0o600), f.Close())
}

func migrate(ctx context.Context, db *sql.DB) error {
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch {
	case version == schemaVersion:
		return nil
	case version > schemaVersion:
		return fmt.Errorf("%w (schema %d, this one reads %d)", ErrNewerSchema, version, schemaVersion)
	}
	_, err := db.ExecContext(ctx, `
		BEGIN;
		CREATE TABLE IF NOT EXISTS events (
			profile TEXT NOT NULL, policy_revision TEXT NOT NULL,
			run_id TEXT NOT NULL, event_id TEXT NOT NULL,
			digest TEXT NOT NULL, decision TEXT NOT NULL, coverage TEXT NOT NULL,
			rule_ids TEXT NOT NULL, risk_ids TEXT NOT NULL, reason_code TEXT NOT NULL,
			outcome TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
			PRIMARY KEY (profile, policy_revision, run_id, event_id)
		) WITHOUT ROWID;
		CREATE TABLE IF NOT EXISTS approvals (
			profile TEXT NOT NULL, policy_revision TEXT NOT NULL,
			run_id TEXT NOT NULL, event_id TEXT NOT NULL,
			ref_hash TEXT NOT NULL UNIQUE, ref TEXT NOT NULL,
			action_digest TEXT NOT NULL, actor TEXT NOT NULL, tool TEXT NOT NULL,
			destination TEXT NOT NULL, session TEXT NOT NULL,
			expires_at INTEGER NOT NULL, consumed_at INTEGER,
			PRIMARY KEY (profile, policy_revision, run_id, event_id)
		) WITHOUT ROWID;
		CREATE TABLE IF NOT EXISTS attempts (
			profile TEXT NOT NULL, policy_revision TEXT NOT NULL,
			run_id TEXT NOT NULL, event_id TEXT NOT NULL,
			PRIMARY KEY (profile, policy_revision, run_id, event_id)
		) WITHOUT ROWID;
		CREATE INDEX IF NOT EXISTS attempts_run
			ON attempts (profile, policy_revision, run_id);
		CREATE TABLE IF NOT EXISTS audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			profile TEXT NOT NULL, policy_revision TEXT NOT NULL,
			run_id TEXT NOT NULL, event_id TEXT NOT NULL,
			kind TEXT NOT NULL, stage TEXT NOT NULL, decision TEXT NOT NULL,
			coverage TEXT NOT NULL, rule_ids TEXT NOT NULL, risk_ids TEXT NOT NULL,
			reason_code TEXT NOT NULL, outcome TEXT NOT NULL, created_at INTEGER NOT NULL
		);
		PRAGMA user_version = 1;
		COMMIT;`)
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Update runs fn in one immediate transaction.
func (s *Store) Update(ctx context.Context, fn func(guard.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: begin: %v", guard.ErrInvalidState, err)
	}
	defer tx.Rollback()
	if err := fn(txWrapper{tx}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%w: commit: %v", guard.ErrInvalidState, err)
	}
	return nil
}

type txWrapper struct{ tx *sql.Tx }

func encodeIDs(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

func decodeIDs(raw string) []string {
	var ids []string
	_ = json.Unmarshal([]byte(raw), &ids)
	if ids == nil {
		return []string{}
	}
	return ids
}

func keyArgs(k guard.EventKey) [4]any {
	return [4]any{k.Profile, k.PolicyRevision, k.RunID, k.EventID}
}

func (t txWrapper) Event(ctx context.Context, key guard.EventKey) (*guard.StoredEvent, error) {
	args := keyArgs(key)
	var rec guard.StoredEvent
	var ruleRaw, riskRaw, outcome string
	var created int64
	err := t.tx.QueryRowContext(ctx, `SELECT digest, decision, coverage, rule_ids, risk_ids, reason_code, outcome, created_at
		FROM events WHERE profile=? AND policy_revision=? AND run_id=? AND event_id=?`,
		args[0], args[1], args[2], args[3]).Scan(
		&rec.Digest, &rec.Decision, &rec.Coverage, &ruleRaw, &riskRaw, &rec.ReasonCode, &outcome, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read event: %v", guard.ErrInvalidState, err)
	}
	rec.Key = key
	rec.RuleIDs = decodeIDs(ruleRaw)
	rec.RiskIDs = decodeIDs(riskRaw)
	rec.Outcome = guard.OutcomeStatus(outcome)
	rec.CreatedAt = time.Unix(created, 0).UTC()
	return &rec, nil
}

func (t txWrapper) SaveEvent(ctx context.Context, rec guard.StoredEvent) error {
	args := keyArgs(rec.Key)
	_, err := t.tx.ExecContext(ctx, `INSERT INTO events
		(profile, policy_revision, run_id, event_id, digest, decision, coverage, rule_ids, risk_ids, reason_code, outcome, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (profile, policy_revision, run_id, event_id) DO UPDATE SET
			digest=excluded.digest, decision=excluded.decision, coverage=excluded.coverage,
			rule_ids=excluded.rule_ids, risk_ids=excluded.risk_ids,
			reason_code=excluded.reason_code, created_at=excluded.created_at`,
		args[0], args[1], args[2], args[3], rec.Digest, string(rec.Decision), string(rec.Coverage),
		encodeIDs(rec.RuleIDs), encodeIDs(rec.RiskIDs), rec.ReasonCode, string(rec.Outcome), rec.CreatedAt.Unix())
	if err != nil {
		return fmt.Errorf("%w: save event: %v", guard.ErrInvalidState, err)
	}
	return nil
}

func (t txWrapper) ReserveAttempt(ctx context.Context, key guard.EventKey, limit int) (bool, error) {
	args := keyArgs(key)
	var exists int
	err := t.tx.QueryRowContext(ctx, `SELECT 1 FROM attempts WHERE profile=? AND policy_revision=? AND run_id=? AND event_id=?`,
		args[0], args[1], args[2], args[3]).Scan(&exists)
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("%w: read attempt: %v", guard.ErrInvalidState, err)
	}
	var count int
	if err := t.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM attempts WHERE profile=? AND policy_revision=? AND run_id=?`,
		args[0], args[1], args[2]).Scan(&count); err != nil {
		return false, fmt.Errorf("%w: count attempts: %v", guard.ErrInvalidState, err)
	}
	if count >= limit {
		return false, nil
	}
	if _, err := t.tx.ExecContext(ctx, `INSERT INTO attempts (profile, policy_revision, run_id, event_id) VALUES (?, ?, ?, ?)`,
		args[0], args[1], args[2], args[3]); err != nil {
		return false, fmt.Errorf("%w: reserve attempt: %v", guard.ErrInvalidState, err)
	}
	return true, nil
}

func (t txWrapper) Approval(ctx context.Context, key guard.EventKey) (*guard.ApprovalRecord, error) {
	args := keyArgs(key)
	rec := guard.ApprovalRecord{Key: key}
	var expires int64
	var consumed sql.NullInt64
	err := t.tx.QueryRowContext(ctx, `SELECT ref_hash, ref, action_digest, actor, tool, destination, session, expires_at, consumed_at
		FROM approvals WHERE profile=? AND policy_revision=? AND run_id=? AND event_id=?`,
		args[0], args[1], args[2], args[3]).Scan(
		&rec.RefHash, &rec.Ref, &rec.ActionDigest, &rec.Actor, &rec.Tool, &rec.Destination, &rec.Session, &expires, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read approval: %v", guard.ErrInvalidState, err)
	}
	rec.ExpiresAt = time.Unix(expires, 0).UTC()
	if consumed.Valid {
		v := time.Unix(consumed.Int64, 0).UTC()
		rec.ConsumedAt = &v
	}
	return &rec, nil
}

func (t txWrapper) SaveApproval(ctx context.Context, rec guard.ApprovalRecord) error {
	args := keyArgs(rec.Key)
	var consumed any
	if rec.ConsumedAt != nil {
		consumed = rec.ConsumedAt.Unix()
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO approvals
		(profile, policy_revision, run_id, event_id, ref_hash, ref, action_digest, actor, tool, destination, session, expires_at, consumed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (profile, policy_revision, run_id, event_id) DO UPDATE SET
			ref_hash=excluded.ref_hash, ref=excluded.ref, action_digest=excluded.action_digest,
			actor=excluded.actor, tool=excluded.tool, destination=excluded.destination,
			session=excluded.session, expires_at=excluded.expires_at, consumed_at=excluded.consumed_at`,
		args[0], args[1], args[2], args[3], rec.RefHash, rec.Ref, rec.ActionDigest,
		rec.Actor, rec.Tool, rec.Destination, rec.Session, rec.ExpiresAt.Unix(), consumed)
	if err != nil {
		return fmt.Errorf("%w: save approval: %v", guard.ErrInvalidState, err)
	}
	return nil
}

func (t txWrapper) ConsumeApproval(ctx context.Context, key guard.EventKey, now time.Time) (bool, error) {
	args := keyArgs(key)
	res, err := t.tx.ExecContext(ctx, `UPDATE approvals SET consumed_at=?
		WHERE profile=? AND policy_revision=? AND run_id=? AND event_id=? AND consumed_at IS NULL`,
		now.Unix(), args[0], args[1], args[2], args[3])
	if err != nil {
		return false, fmt.Errorf("%w: consume approval: %v", guard.ErrInvalidState, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("%w: consume approval: %v", guard.ErrInvalidState, err)
	}
	return n == 1, nil
}

func (t txWrapper) RecordOutcome(ctx context.Context, key guard.EventKey, status guard.OutcomeStatus, now time.Time) error {
	args := keyArgs(key)
	var current string
	err := t.tx.QueryRowContext(ctx, `SELECT outcome FROM events WHERE profile=? AND policy_revision=? AND run_id=? AND event_id=?`,
		args[0], args[1], args[2], args[3]).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return guard.ErrEventNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: read outcome: %v", guard.ErrInvalidState, err)
	}
	next := string(status)
	switch {
	case current == next:
		return nil
	case current == "":
	case current == string(guard.OutcomeUnknown) && status != guard.OutcomeUnknown:
	default:
		return guard.ErrEventConflict
	}
	if _, err := t.tx.ExecContext(ctx, `UPDATE events SET outcome=? WHERE profile=? AND policy_revision=? AND run_id=? AND event_id=?`,
		next, args[0], args[1], args[2], args[3]); err != nil {
		return fmt.Errorf("%w: save outcome: %v", guard.ErrInvalidState, err)
	}
	return nil
}

func (t txWrapper) AddAudit(ctx context.Context, rec guard.AuditRecord) error {
	args := keyArgs(rec.Key)
	_, err := t.tx.ExecContext(ctx, `INSERT INTO audit
		(profile, policy_revision, run_id, event_id, kind, stage, decision, coverage, rule_ids, risk_ids, reason_code, outcome, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		args[0], args[1], args[2], args[3], rec.Kind, string(rec.Stage), string(rec.Decision), string(rec.Coverage),
		encodeIDs(rec.RuleIDs), encodeIDs(rec.RiskIDs), rec.ReasonCode, string(rec.Outcome), rec.CreatedAt.Unix())
	if err != nil {
		return fmt.Errorf("%w: save audit: %v", guard.ErrInvalidState, err)
	}
	return nil
}
