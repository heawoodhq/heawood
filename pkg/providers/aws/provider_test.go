package aws

import (
	"context"
	"errors"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/collect"
)

const (
	userARN = "arn:aws:iam::111111111111:user/dev"
	roleARN = "arn:aws:iam::111111111111:role/admin"
)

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
	return &Provider{account: "111111111111", collector: &collect.Collector{Identity: func() collect.IAMAPI { return fakeIAM{} }}}
}

func TestCollect(t *testing.T) {
	got, err := fake().Collect(context.Background())
	if err != nil || got.Account != "111111111111" || len(got.Limitations) != 0 {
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
