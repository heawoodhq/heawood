package aws

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
)

// The steps of reading an account, in order.
const (
	stepIdentity = iota
	stepCompute
	stepNetwork
	stepData
	stepAgents
)

// tracker keeps the state of each step and reports every change.
type tracker struct {
	report func([]provider.Step)

	mu      sync.Mutex
	steps   []provider.Step
	current int
}

func newTracker(report func([]provider.Step)) *tracker {
	return &tracker{report: report, steps: []provider.Step{
		stepIdentity: {Name: "Identity"},
		stepCompute:  {Name: "Compute"},
		stepNetwork:  {Name: "Network"},
		stepData:     {Name: "Data stores"},
		stepAgents:   {Name: "AI agents"},
	}}
}

// change edits the current step and reports all of them.
func (t *tracker) change(edit func(*provider.Step)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	edit(&t.steps[t.current])
	if t.report == nil {
		return
	}
	// The receiver keeps what it is given, so it can't share memory with this.
	steps := slices.Clone(t.steps)
	for i := range steps {
		steps[i].Reading = slices.Clone(steps[i].Reading)
	}
	t.report(steps)
}

func (t *tracker) start(step int) {
	t.mu.Lock()
	t.current = step
	t.mu.Unlock()
	t.change(func(s *provider.Step) { s.State = provider.Running })
}

// finish ends the current step. Counts that are empty are left out.
func (t *tracker) finish(unread []cloud.Limitation, found ...string) {
	found = slices.DeleteFunc(found, func(s string) bool { return s == "" })
	t.change(func(s *provider.Step) {
		s.State, s.Reading, s.Found = provider.Finished, nil, strings.Join(found, ", ")
		s.Unread = len(unread)
		if s.Found == "" && s.Unread == 0 {
			s.Found = "none"
		}
	})
}

func (t *tracker) expect(n int) {
	t.change(func(s *provider.Step) { s.Total += n })
}

func (t *tracker) reading(what string, done bool) {
	t.change(func(s *provider.Step) {
		if !done {
			s.Reading = append(s.Reading, what)
			return
		}
		s.Done++
		if i := slices.Index(s.Reading, what); i >= 0 {
			s.Reading = slices.Delete(s.Reading, i, i+1)
		}
	})
}

// count says how many there are, or nothing if there are none.
func count(n int, what string) string {
	switch {
	case n == 0:
		return ""
	case n == 1:
		return "1 " + what
	case strings.HasSuffix(what, "y"):
		what = strings.TrimSuffix(what, "y") + "ie"
	}
	return fmt.Sprintf("%d %ss", n, what)
}
