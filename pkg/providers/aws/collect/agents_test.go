package collect

import (
	"context"
	"net"
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/cloud"
)

func TestAgentsMatchesExpected(t *testing.T) {
	c, _ := fake(t, nil)
	got, limits, err := c.Agents(context.Background(), []string{"eu-west-1"})
	if err != nil || len(limits) != 0 {
		t.Fatalf("err %v, limitations %v", err, limits)
	}
	goldenJSON(t, "expected-agents.json", got)
}

func TestAgentsFailuresAreReported(t *testing.T) {
	for _, operation := range []string{"ListAgentRuntimes", "GetAgentRuntime", "ListGateways", "GetGateway",
		"ListGatewayTargets", "GetGatewayTarget"} {
		c, _ := fake(t, func(_, op string, _ int) error {
			if op == operation {
				return denied()
			}
			return nil
		})
		_, limits, err := c.Agents(context.Background(), []string{"eu-west-1"})
		if err != nil {
			t.Fatal(err)
		}
		if len(limits) != 1 || !slices.ContainsFunc(limits, func(l cloud.Limitation) bool { return l.Reason == "UnauthorizedOperation" }) {
			t.Errorf("%s: limitations %v", operation, limits)
		}
	}
}

func TestRegionWithoutAgentCoreIsNotALimitation(t *testing.T) {
	c, _ := fake(t, func(_, op string, _ int) error {
		return &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", IsNotFound: true}}
	})
	got, limits, err := c.Agents(context.Background(), []string{"xx-none-1"})
	if err != nil || len(limits) != 0 || len(got.Runtimes)+len(got.Gateways) != 0 {
		t.Fatalf("%v %v %+v", err, limits, got)
	}
}
