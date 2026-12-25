package collect

import (
	"context"
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/cloud"
)

func TestDataMatchesExpected(t *testing.T) {
	c, _ := fake(t, nil)
	got, limits, err := c.Data(context.Background(), "111111111111", []string{"eu-west-1"})
	if err != nil || len(limits) != 0 {
		t.Fatalf("err %v, limitations %v", err, limits)
	}
	goldenJSON(t, "expected-data.json", got)
}

func TestDataFailuresAreReported(t *testing.T) {
	for _, operation := range []string{"DescribeDBInstances", "ListSecrets", "DescribeParameters", "ListBuckets",
		"GetPublicAccessBlock", "GetBucketPolicy", "GetBucketAcl", "GetAccountPublicAccessBlock"} {
		c, _ := fake(t, func(_, op string, _ int) error {
			if op == operation {
				return denied()
			}
			return nil
		})
		_, limits, err := c.Data(context.Background(), "111111111111", []string{"eu-west-1"})
		if err != nil {
			t.Fatal(err)
		}
		if len(limits) == 0 || !slices.ContainsFunc(limits, func(l cloud.Limitation) bool { return l.Reason == "UnauthorizedOperation" }) {
			t.Errorf("%s: limitations %v", operation, limits)
		}
	}
}
