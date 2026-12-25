package aws

import (
	"context"
	"errors"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/collect"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

const (
	userARN = "arn:aws:iam::111111111111:user/dev"
	roleARN = "arn:aws:iam::111111111111:role/admin"
)

type noBuckets struct{ collect.S3API }

func (noBuckets) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{}, nil
}

type noBlock struct{}

func (noBlock) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	return &s3control.GetPublicAccessBlockOutput{}, nil
}

type fakeIAM struct{}

func (fakeIAM) GetAccountAuthorizationDetails(context.Context, *sdk.GetAccountAuthorizationDetailsInput, ...func(*sdk.Options)) (*sdk.GetAccountAuthorizationDetailsOutput, error) {
	return &sdk.GetAccountAuthorizationDetailsOutput{
		UserDetailList: []types.UserDetail{{
			Arn: awssdk.String(userARN), UserName: awssdk.String("dev"),
			UserPolicyList: []types.PolicyDetail{{PolicyName: awssdk.String("assume"), PolicyDocument: awssdk.String(
				`{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}}`)}},
		}},
		RoleDetailList: []types.RoleDetail{{
			Arn: awssdk.String(roleARN), RoleName: awssdk.String("admin"),
			AssumeRolePolicyDocument: awssdk.String(`{"Statement":{"Effect":"Allow","Principal":{"AWS":"111111111111"},"Action":"sts:AssumeRole"}}`),
		}},
	}, nil
}

func fake() *Provider {
	return &Provider{
		account: "111111111111",
		regions: func(context.Context) ([]string, error) { return nil, nil }, // no regional resources
		collector: &collect.Collector{
			Identity:  func() collect.IAMAPI { return fakeIAM{} },
			S3:        func(string) collect.S3API { return noBuckets{} },
			S3Account: func() collect.S3AccountAPI { return noBlock{} },
		},
	}
}

func TestWorkloadsLinkToTheirRoles(t *testing.T) {
	const profile = "arn:aws:iam::111111111111:instance-profile/web"
	g, err := fake().build(snapshot{
		IAM: inventory.IAM{Roles: []inventory.Role{{ARN: roleARN, Name: "admin", InstanceProfileARNs: []string{profile}}}},
		Compute: inventory.Compute{
			Instances: []inventory.Instance{
				{Region: "eu-west-1", ID: "i-1", State: "running", InstanceProfileARN: profile},
				{Region: "eu-west-1", ID: "i-gone", State: "terminated", InstanceProfileARN: profile},
			},
			Functions: []inventory.Function{{Region: "eu-west-1", ARN: "arn:aws:lambda:eu-west-1:111111111111:function:f", Name: "f", RoleARN: roleARN}},
			Services:  []inventory.ContainerService{{Region: "eu-west-1", ARN: "arn:aws:ecs:eu-west-1:111111111111:service/c/s", Name: "s", TaskRoleARN: "arn:aws:iam::222222222222:role/other"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for from, to := range map[graph.NodeID]graph.NodeID{
		"arn:aws:ec2:eu-west-1:111111111111:instance/i-1":  roleARN,
		"arn:aws:lambda:eu-west-1:111111111111:function:f": roleARN,
		"arn:aws:ecs:eu-west-1:111111111111:service/c/s":   "arn:aws:iam::222222222222:role/other",
	} {
		out := g.Out(from)
		if len(out) != 1 || out[0].To != to || out[0].Kind != graph.EdgeRunsAs {
			t.Errorf("%s: %+v", from, out)
		}
	}
	// A role IAM did not list still gets a node, in its own account.
	if n, ok := g.Node("arn:aws:iam::222222222222:role/other"); !ok || n.Account != "222222222222" || n.Name != "other" {
		t.Errorf("unlisted role %+v", n)
	}
	if _, ok := g.Node("arn:aws:ec2:eu-west-1:111111111111:instance/i-gone"); ok {
		t.Error("a terminated instance is in the graph")
	}
}

func TestCollect(t *testing.T) {
	got, err := fake().Collect(context.Background())
	if err != nil || got.Account != "111111111111" || len(got.Limitations) != 0 || len(got.Snapshot) == 0 {
		t.Fatalf("%+v %v", got, err)
	}
	user, ok := got.Graph.Node(userARN)
	if !ok || user.Kind != graph.KindUser || user.Provider != cloud.AWS {
		t.Errorf("user %+v", user)
	}
	edges := got.Graph.Out(userARN)
	if len(edges) != 1 || edges[0].To != roleARN || edges[0].Kind != graph.EdgeCanAssume || edges[0].Props["conditional"] != "true" {
		t.Errorf("edges %+v", edges)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fake().Collect(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

func TestNew(t *testing.T) {
	if New(awssdk.Config{}, "1").Cloud() != cloud.AWS {
		t.Error("wrong cloud")
	}
}
