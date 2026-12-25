package aws

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
)

func TestCollectReportsEachStep(t *testing.T) {
	p := fake()
	var last []provider.Step
	order := []string{}
	p.progress = func(steps []provider.Step) {
		last = steps
		for _, s := range steps {
			if s.State == provider.Running && !slices.Contains(order, s.Name) {
				order = append(order, s.Name)
			}
		}
	}
	if _, err := p.Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(order, []string{"Identity", "Compute", "Network", "Data stores", "AI agents"}) {
		t.Errorf("order %q", order)
	}
	for _, s := range last {
		if s.State != provider.Finished || s.Found == "" {
			t.Errorf("not finished: %+v", s)
		}
	}
	if last[stepIdentity].Found != "1 role, 1 user" {
		t.Errorf("found %q", last[stepIdentity].Found)
	}
}

func TestTracker(t *testing.T) {
	var seen [][]provider.Step
	tr := newTracker(func(s []provider.Step) { seen = append(seen, s) })
	tr.start(stepCompute)
	tr.expect(20)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.reading("eu-west-1", false)
			tr.reading("eu-west-1", true)
		}()
	}
	wg.Wait()
	s := seen[len(seen)-1][stepCompute]
	if s.Done != 20 || s.Total != 20 || len(s.Reading) != 0 {
		t.Errorf("%+v", s)
	}
	// A failed read is not the same as having none.
	tr.finish([]cloud.Limitation{{}}, count(0, "instance"))
	if s := seen[len(seen)-1][stepCompute]; s.Found != "" || s.Unread != 1 {
		t.Errorf("%+v", s)
	}
	if count(1, "policy") != "1 policy" || count(2, "policy") != "2 policies" || count(3, "role") != "3 roles" {
		t.Error("count")
	}
}
