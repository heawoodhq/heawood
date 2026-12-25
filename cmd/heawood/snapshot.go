package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws"
	"github.com/heawoodhq/heawood/pkg/store"
)

// analyzers makes sense of saved snapshots, by cloud.
var analyzers = map[cloud.Name]provider.Analyzer{cloud.AWS: aws.Analyzer{}}

// snapshot is a saved account, analysed.
type snapshot struct {
	meta     store.Meta
	analyzer provider.Analyzer
	analysis provider.Analysis
}

// loadSnapshot reads and analyses what sync saved.
func loadSnapshot(ctx context.Context, db string) (snapshot, error) {
	path, err := dbPath(db)
	if err != nil {
		return snapshot{}, err
	}
	// Don't create an empty database just by looking for one.
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return snapshot{}, fmt.Errorf("no snapshot at %s: run heawood sync first", path)
	}
	s, err := store.Open(ctx, path)
	if err != nil {
		return snapshot{}, err
	}
	defer s.Close()
	_, meta, err := s.Load(ctx)
	if errors.Is(err, store.ErrNoSnapshot) {
		return snapshot{}, fmt.Errorf("no snapshot at %s: run heawood sync first", path)
	}
	if err != nil {
		return snapshot{}, err
	}
	analyzer, ok := analyzers[meta.Provider]
	if !ok {
		return snapshot{}, fmt.Errorf("the snapshot is of cloud %q, which this version can't read", meta.Provider)
	}
	analysis, err := analyzer.Analyze(meta.Account, meta.Snapshot)
	if err != nil {
		return snapshot{}, err
	}
	return snapshot{meta, analyzer, analysis}, nil
}
