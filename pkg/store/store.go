// Package store saves and loads snapshots of the graph on the local machine.
//
// A database holds one snapshot: saving replaces the one before it. It describes
// cloud accounts, so the file is readable only by its owner.
package store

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

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	_ "modernc.org/sqlite" // pure Go SQLite driver
)

// schemaVersion is stored in the database's user_version. Raise it when the
// tables change, and add a migration in migrate.
const schemaVersion = 1

var (
	// ErrNoSnapshot means nothing has been saved yet.
	ErrNoSnapshot = errors.New("no snapshot saved")
	// ErrNewerSchema means the database was written by a later version.
	ErrNewerSchema = errors.New("database was written by a newer version")
)

// Meta describes a snapshot.
type Meta struct {
	Provider cloud.Name
	Account  string
	TakenAt  time.Time
	// Limitations lists what could not be read, so that a missing resource isn't
	// taken for one that doesn't exist.
	Limitations []string
	// Duration is how long the account took to read.
	Duration time.Duration
	// Snapshot is what the provider read, kept so that it can work out the
	// effect of a change later.
	Snapshot []byte
}

// Store is a snapshot database. It is safe for concurrent use, including by
// more than one process.
type Store struct {
	db *sql.DB
}

// DefaultPath is where the snapshot is kept unless the user says otherwise.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find home directory: %w", err)
	}
	return filepath.Join(home, ".heawood", "state.db"), nil
}

// Open opens the database at path, creating it and its directory if needed.
func Open(ctx context.Context, path string) (*Store, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := createPrivate(abs); err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}

	// A URL, so that characters such as ? and # in the path aren't read as options.
	dsn := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(abs),
		// Wait for another writer instead of failing, and let readers carry on
		// while a snapshot is being saved.
		RawQuery: "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)",
	}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// createPrivate makes sure the file exists and only its owner can read it.
// SQLite gives its journal files the same permissions.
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
		CREATE TABLE IF NOT EXISTS meta (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			provider TEXT NOT NULL, account TEXT NOT NULL, taken_at TEXT NOT NULL, limitations TEXT NOT NULL,
			duration INTEGER NOT NULL, snapshot BLOB
		);
		CREATE TABLE IF NOT EXISTS nodes (
			id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
			provider TEXT NOT NULL, account TEXT NOT NULL, region TEXT NOT NULL, props TEXT
		) WITHOUT ROWID;
		CREATE TABLE IF NOT EXISTS edges (
			src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL, props TEXT,
			PRIMARY KEY (src, dst, kind)
		) WITHOUT ROWID;
		PRAGMA user_version = 1;
		COMMIT;`)
	return err
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Save replaces the stored snapshot. If it fails, the old one is kept.
func (s *Store) Save(ctx context.Context, g *graph.Graph, meta Meta) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("save snapshot: %w", err)
		}
	}()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after Commit

	if _, err := tx.ExecContext(ctx, "DELETE FROM meta; DELETE FROM nodes; DELETE FROM edges"); err != nil {
		return err
	}

	limitations, err := json.Marshal(meta.Limitations)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO meta VALUES (1, ?, ?, ?, ?, ?, ?)",
		meta.Provider, meta.Account, meta.TakenAt.UTC().Format(time.RFC3339Nano), string(limitations), meta.Duration, meta.Snapshot); err != nil {
		return err
	}

	insertNode, err := tx.PrepareContext(ctx, "INSERT INTO nodes VALUES (?, ?, ?, ?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer insertNode.Close()
	for _, n := range g.Nodes() {
		props, err := encodeProps(n.Props)
		if err != nil {
			return err
		}
		if _, err := insertNode.ExecContext(ctx, n.ID, n.Kind, n.Name, n.Provider, n.Account, n.Region, props); err != nil {
			return fmt.Errorf("node %q: %w", n.ID, err)
		}
	}

	insertEdge, err := tx.PrepareContext(ctx, "INSERT INTO edges VALUES (?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer insertEdge.Close()
	for _, e := range g.Edges() {
		props, err := encodeProps(e.Props)
		if err != nil {
			return err
		}
		if _, err := insertEdge.ExecContext(ctx, e.From, e.To, e.Kind, props); err != nil {
			return fmt.Errorf("edge %q -> %q: %w", e.From, e.To, err)
		}
	}
	return tx.Commit()
}

// Load returns the stored snapshot, or ErrNoSnapshot. Empty maps and slices
// come back as nil.
func (s *Store) Load(ctx context.Context) (g *graph.Graph, meta Meta, err error) {
	defer func() {
		if err != nil {
			g, meta, err = nil, Meta{}, fmt.Errorf("load snapshot: %w", err)
		}
	}()

	// One transaction, so a save in progress can't give us half of each.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, meta, err
	}
	defer tx.Rollback()

	var takenAt, limitations string
	err = tx.QueryRowContext(ctx, "SELECT provider, account, taken_at, limitations, duration, snapshot FROM meta").
		Scan(&meta.Provider, &meta.Account, &takenAt, &limitations, &meta.Duration, &meta.Snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, meta, ErrNoSnapshot
	}
	if err != nil {
		return nil, meta, err
	}
	if meta.TakenAt, err = time.Parse(time.RFC3339Nano, takenAt); err != nil {
		return nil, meta, err
	}
	if err := json.Unmarshal([]byte(limitations), &meta.Limitations); err != nil {
		return nil, meta, err
	}
	if len(meta.Limitations) == 0 {
		meta.Limitations = nil
	}

	g = graph.New()
	err = each(ctx, tx, "SELECT id, kind, name, provider, account, region, props FROM nodes ORDER BY id",
		func(rows *sql.Rows) error {
			var n graph.Node
			var props sql.NullString
			if err := rows.Scan(&n.ID, &n.Kind, &n.Name, &n.Provider, &n.Account, &n.Region, &props); err != nil {
				return err
			}
			if n.Props, err = decodeProps(props); err != nil {
				return fmt.Errorf("node %q: %w", n.ID, err)
			}
			return g.AddNode(n)
		})
	if err != nil {
		return nil, meta, err
	}
	err = each(ctx, tx, "SELECT src, dst, kind, props FROM edges ORDER BY src, dst, kind",
		func(rows *sql.Rows) error {
			var e graph.Edge
			var props sql.NullString
			if err := rows.Scan(&e.From, &e.To, &e.Kind, &props); err != nil {
				return err
			}
			if e.Props, err = decodeProps(props); err != nil {
				return fmt.Errorf("edge %q -> %q: %w", e.From, e.To, err)
			}
			return g.AddEdge(e)
		})
	if err != nil {
		return nil, meta, err
	}
	return g, meta, nil
}

func each(ctx context.Context, tx *sql.Tx, query string, row func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func encodeProps(props map[string]string) (sql.NullString, error) {
	if len(props) == 0 {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(props)
	return sql.NullString{String: string(b), Valid: true}, err
}

func decodeProps(s sql.NullString) (map[string]string, error) {
	if !s.Valid {
		return nil, nil
	}
	var props map[string]string
	err := json.Unmarshal([]byte(s.String), &props)
	return props, err
}
