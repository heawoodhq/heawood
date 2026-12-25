package collect

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/cloud"
)

func goldenJSON(t *testing.T, file string, v any) {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	compare(t, "testdata/"+file, append(data, '\n'))
}

func TestComputeMatchesExpected(t *testing.T) {
	c, _ := fake(t, nil)
	got, limits, err := c.Compute(context.Background(), []string{"eu-west-1"})
	if err != nil || len(limits) != 0 {
		t.Fatalf("err %v, limitations %v", err, limits)
	}
	goldenJSON(t, "expected-compute.json", got)
}

func TestComputeFailuresAreReported(t *testing.T) {
	for _, operation := range []string{"DescribeInstances", "ListFunctions", "ListFunctionUrlConfigs", "GetPolicy",
		"ListClusters", "ListServices", "DescribeServices", "DescribeTaskDefinition"} {
		c, _ := fake(t, func(_, op string, _ int) error {
			if op == operation {
				return denied()
			}
			return nil
		})
		_, limits, err := c.Compute(context.Background(), []string{"eu-west-1"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(limits, func(l cloud.Limitation) bool { return l.Reason == "UnauthorizedOperation" }) || len(limits) != 1 {
			t.Errorf("%s: limitations %v", operation, limits)
		}
	}
}
