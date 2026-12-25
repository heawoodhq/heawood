package aws

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/heawoodhq/heawood/pkg/provider"
)

var _ provider.Planner = Analyzer{}

// editor applies a proposed change to a copy of a snapshot.
type editor struct {
	s       *snapshot
	account string
	// unchecked lists what the change does that can't be worked out.
	unchecked []string
}

func (e *editor) skip(format string, args ...any) {
	e.unchecked = append(e.unchecked, fmt.Sprintf(format, args...))
}

// Preview implements provider.Planner.
func (Analyzer) Preview(account string, raw []byte, change provider.Change) (provider.Preview, error) {
	var before, after snapshot
	// Decoded twice, so that editing one leaves the other alone.
	for _, s := range []*snapshot{&before, &after} {
		if err := json.Unmarshal(raw, s); err != nil {
			return provider.Preview{}, fmt.Errorf("read snapshot: %w", err)
		}
	}
	e := &editor{s: &after, account: account}
	switch {
	case change.TerraformPlan != nil:
		if err := e.terraform(change.TerraformPlan); err != nil {
			return provider.Preview{}, err
		}
	case len(change.Commands) > 0:
		for _, argv := range change.Commands {
			e.command(argv, change.ReadFile)
		}
	default:
		return provider.Preview{}, errors.New("nothing to preview")
	}
	out := provider.Preview{Unchecked: e.unchecked}
	var err error
	if out.Before, err = analyze(account, before); err != nil {
		return provider.Preview{}, err
	}
	if out.After, err = analyze(account, after); err != nil {
		return provider.Preview{}, err
	}
	return out, nil
}
