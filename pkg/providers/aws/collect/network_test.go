package collect

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

var update = flag.Bool("update", false, "rewrite testdata/expected-network.json")

const golden = "testdata/expected-network.json"

func TestNetworkMatchesExpected(t *testing.T) {
	c, _ := fake(t, nil)
	network, limits, err := c.Network(context.Background(), []string{"eu-west-1"})
	if err != nil || len(limits) != 0 {
		t.Fatalf("err %v, limitations %v", err, limits)
	}
	got, err := json.MarshalIndent(network, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("inventory differs from %s; run with -update and review the diff\n%s", golden, got)
	}
}

func TestUnreadableRegionIsReportedNotFatal(t *testing.T) {
	c, _ := fake(t, func(region, _ string, _ int) error {
		if region == "ap-south-1" {
			return denied()
		}
		return nil
	})
	network, limits, err := c.Network(context.Background(), []string{"eu-west-1", "ap-south-1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(network.VPCs) != 2 || network.VPCs[0].Region != "eu-west-1" {
		t.Errorf("the readable region is missing: %+v", network.VPCs)
	}
	var operations []string
	for _, l := range limits {
		if l.Region != "ap-south-1" || l.Reason != "UnauthorizedOperation" {
			t.Errorf("unexpected limitation: %v", l)
		}
		operations = append(operations, l.Operation)
	}
	// Listeners, rules and health are never asked for when the lists fail.
	want := []string{
		"ec2:DescribeEgressOnlyInternetGateways", "ec2:DescribeInternetGateways", "ec2:DescribeNatGateways",
		"ec2:DescribeNetworkAcls", "ec2:DescribeNetworkInterfaces", "ec2:DescribeRouteTables",
		"ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
		"elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetGroups",
	}
	if !slices.Equal(operations, want) {
		t.Errorf("operations %v", operations)
	}
}

func TestPartialReads(t *testing.T) {
	tests := []struct {
		operation string
		page      int
		want      string
		check     func(inventory.Network) bool
	}{
		{"DescribeVpcs", 2, "ec2:DescribeVpcs", func(n inventory.Network) bool {
			return len(n.VPCs) == 1 && n.VPCs[0].ID == "vpc-b" && len(n.Subnets) == 1
		}},
		{"DescribeListeners", 1, "elasticloadbalancing:DescribeListeners", func(n inventory.Network) bool {
			return len(n.LoadBalancers) == 2 && len(n.TargetGroups) == 1
		}},
		{"DescribeRules", 2, "elasticloadbalancing:DescribeRules", func(n inventory.Network) bool {
			return len(n.LoadBalancers[0].Listeners) == 1
		}},
		{"DescribeTargetHealth", 1, "elasticloadbalancing:DescribeTargetHealth", func(n inventory.Network) bool {
			return len(n.TargetGroups) == 1 && n.TargetGroups[0].Targets == nil
		}},
	}
	for _, tt := range tests {
		t.Run(tt.operation, func(t *testing.T) {
			c, _ := fake(t, func(_, operation string, page int) error {
				if operation == tt.operation && page == tt.page {
					return errors.New("connection reset")
				}
				return nil
			})
			network, limits, err := c.Network(context.Background(), []string{"eu-west-1"})
			if err != nil {
				t.Fatal(err)
			}
			want := []cloud.Limitation{{Region: "eu-west-1", Operation: tt.want, Reason: "connection reset"}}
			if !slices.Equal(limits, want) {
				t.Errorf("limitations %v", limits)
			}
			if !tt.check(network) {
				t.Errorf("unexpected inventory: %+v", network)
			}
		})
	}
}

func TestRulesAreOnlyReadForApplicationLoadBalancers(t *testing.T) {
	c, f := fake(t, nil)
	if _, _, err := c.Network(context.Background(), []string{"eu-west-1"}); err != nil {
		t.Fatal(err)
	}
	if n := f.calls["eu-west-1 DescribeRules"]; n != 2 { // one listener, two pages
		t.Errorf("DescribeRules called %d times", n)
	}
}

func TestCancelledContextIsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, _ := fake(t, nil)
	if _, _, err := c.Network(ctx, []string{"eu-west-1"}); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

// The collector can only call what its interfaces list, so this keeps it
// read-only.
func TestOnlyReadOperationsAreAvailable(t *testing.T) {
	for _, api := range []reflect.Type{reflect.TypeFor[EC2API](), reflect.TypeFor[ELBAPI](), reflect.TypeFor[IAMAPI](), reflect.TypeFor[LambdaAPI](), reflect.TypeFor[ECSAPI](), reflect.TypeFor[AgentCoreAPI](),
		reflect.TypeFor[RDSAPI](), reflect.TypeFor[S3API](), reflect.TypeFor[S3AccountAPI](), reflect.TypeFor[SecretsAPI](), reflect.TypeFor[SSMAPI]()} {
		for i := range api.NumMethod() {
			if name := api.Method(i).Name; !strings.HasPrefix(name, "Describe") && !strings.HasPrefix(name, "Get") && !strings.HasPrefix(name, "List") {
				t.Errorf("%s has %s", api.Name(), name)
			}
		}
	}
}

type regionList struct{ names []string }

func (r regionList) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	if r.names == nil {
		return nil, denied()
	}
	out := &ec2.DescribeRegionsOutput{}
	for _, n := range r.names {
		out.Regions = append(out.Regions, ec2types.Region{RegionName: &n})
	}
	return out, nil
}

func TestRegions(t *testing.T) {
	got, err := Regions(context.Background(), regionList{[]string{"us-east-1", "eu-west-1"}})
	if err != nil || !slices.Equal(got, []string{"eu-west-1", "us-east-1"}) {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := Regions(context.Background(), regionList{}); err == nil {
		t.Error("expected an error")
	}
}

// Names starting Get or Describe are not enough: these also read data.
func TestNoInterfaceCanReadData(t *testing.T) {
	banned := []string{"GetObject", "GetSecretValue", "BatchGetSecretValue", "GetParameter", "GetParameters", "GetParametersByPath",
		"GetParameterHistory", "GetItem", "GetRecords", "GetLogEvents"}
	for _, api := range []reflect.Type{reflect.TypeFor[S3API](), reflect.TypeFor[SecretsAPI](), reflect.TypeFor[SSMAPI](), reflect.TypeFor[RDSAPI]()} {
		for i := range api.NumMethod() {
			if name := api.Method(i).Name; slices.Contains(banned, name) {
				t.Errorf("%s can call %s", api.Name(), name)
			}
		}
	}
}
