package aws

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/inventory"
)

const goldenIAM = "testdata/expected-iam.json"

func TestIAMMatchesExpected(t *testing.T) {
	c, f := fake(t, nil)
	got, limits, err := c.IAM(context.Background())
	if err != nil || len(limits) != 0 {
		t.Fatalf("err %v, limitations %v", err, limits)
	}
	if n := f.calls["global GetAccountAuthorizationDetails"]; n != 2 {
		t.Errorf("read %d pages", n)
	}
	for _, r := range got.Roles {
		if !json.Valid([]byte(r.TrustPolicy)) {
			t.Errorf("%s: trust policy is not JSON: %q", r.Name, r.TrustPolicy)
		}
	}
	if doc := got.Users[0].InlinePolicies[0].Document; doc != `{"Sid":"a+b c","Statement":[]}` {
		t.Errorf("decoded %q", doc)
	}
	data, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	if *update {
		if err := os.WriteFile(goldenIAM, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(goldenIAM)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(want) {
		t.Errorf("inventory differs from %s; run with -update and review the diff\n%s", goldenIAM, data)
	}
}

func TestIAMFailuresAreReported(t *testing.T) {
	for page, users := range map[int]int{1: 0, 2: 1} {
		c, _ := fake(t, func(_, _ string, n int) error {
			if n == page {
				return denied()
			}
			return nil
		})
		got, limits, err := c.IAM(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		want := []inventory.Limitation{{Region: "global", Operation: "iam:GetAccountAuthorizationDetails", Reason: "UnauthorizedOperation"}}
		if !slices.Equal(limits, want) || len(got.Users) != users {
			t.Errorf("page %d: limitations %v, %d users", page, limits, len(got.Users))
		}
	}
}

func TestIAMCancelledContextIsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, _ := fake(t, nil)
	if _, _, err := c.IAM(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}
