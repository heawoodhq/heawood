package aws

import (
	"encoding/json"
	"fmt"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
)

var _ provider.Analyzer = Analyzer{}

// Analyzer makes sense of AWS snapshots, offline.
type Analyzer struct{}

// Cloud implements provider.Analyzer.
func (Analyzer) Cloud() cloud.Name { return cloud.AWS }

// Analyze implements provider.Analyzer.
func (Analyzer) Analyze(account string, raw []byte) (provider.Analysis, error) {
	var s snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return provider.Analysis{}, fmt.Errorf("read snapshot: %w", err)
	}
	return analyze(account, s)
}

func analyze(account string, s snapshot) (provider.Analysis, error) {
	p := &Provider{account: account}
	b, err := p.builder(s)
	if err != nil {
		return provider.Analysis{}, fmt.Errorf("build graph: %w", err)
	}
	return provider.Analysis{Graph: b.g, Findings: findings(b, s)}, nil
}
