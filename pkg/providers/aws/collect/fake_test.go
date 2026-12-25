package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	agenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"os"
	"strconv"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/smithy-go"
)

// fixtures answers AWS calls from testdata. A file holds an operation's pages; a
// page's NextToken or NextMarker is "p<n>", naming the page that follows.
type fixtures struct {
	t *testing.T
	// fail returns an error for a call, or nil. page counts from 1.
	fail func(region, operation string, page int) error

	mu    sync.Mutex
	calls map[string]int
}

func denied() error {
	return &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "secret detail"}
}

func answer[Out any](f *fixtures, region, operation string, token *string) (*Out, error) {
	page := 1
	if token != nil && *token != "" {
		n, err := strconv.Atoi((*token)[1:])
		if err != nil {
			return nil, fmt.Errorf("bad token %q", *token)
		}
		page = n
	}
	f.mu.Lock()
	f.calls[region+" "+operation]++
	f.mu.Unlock()
	if f.fail != nil {
		if err := f.fail(region, operation, page); err != nil {
			return nil, err
		}
	}

	data, err := os.ReadFile("testdata/" + operation + ".json")
	if err != nil {
		return nil, err
	}
	var pages []*Out
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields() // a misspelt field would silently test nothing
	if err := d.Decode(&pages); err != nil {
		f.t.Errorf("%s: %v", operation, err)
		return nil, err
	}
	return pages[page-1], nil
}

type fakeEC2 struct {
	f      *fixtures
	region string
}

func (c fakeEC2) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return answer[ec2.DescribeVpcsOutput](c.f, c.region, "DescribeVpcs", in.NextToken)
}
func (c fakeEC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return answer[ec2.DescribeSubnetsOutput](c.f, c.region, "DescribeSubnets", in.NextToken)
}
func (c fakeEC2) DescribeRouteTables(_ context.Context, in *ec2.DescribeRouteTablesInput, _ ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	return answer[ec2.DescribeRouteTablesOutput](c.f, c.region, "DescribeRouteTables", in.NextToken)
}
func (c fakeEC2) DescribeInternetGateways(_ context.Context, in *ec2.DescribeInternetGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	return answer[ec2.DescribeInternetGatewaysOutput](c.f, c.region, "DescribeInternetGateways", in.NextToken)
}
func (c fakeEC2) DescribeEgressOnlyInternetGateways(_ context.Context, in *ec2.DescribeEgressOnlyInternetGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeEgressOnlyInternetGatewaysOutput, error) {
	return answer[ec2.DescribeEgressOnlyInternetGatewaysOutput](c.f, c.region, "DescribeEgressOnlyInternetGateways", in.NextToken)
}
func (c fakeEC2) DescribeNatGateways(_ context.Context, in *ec2.DescribeNatGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error) {
	return answer[ec2.DescribeNatGatewaysOutput](c.f, c.region, "DescribeNatGateways", in.NextToken)
}
func (c fakeEC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return answer[ec2.DescribeSecurityGroupsOutput](c.f, c.region, "DescribeSecurityGroups", in.NextToken)
}
func (c fakeEC2) DescribeNetworkAcls(_ context.Context, in *ec2.DescribeNetworkAclsInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	return answer[ec2.DescribeNetworkAclsOutput](c.f, c.region, "DescribeNetworkAcls", in.NextToken)
}
func (c fakeEC2) DescribeNetworkInterfaces(_ context.Context, in *ec2.DescribeNetworkInterfacesInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	return answer[ec2.DescribeNetworkInterfacesOutput](c.f, c.region, "DescribeNetworkInterfaces", in.NextToken)
}

type fakeELB struct {
	f      *fixtures
	region string
}

func (c fakeELB) DescribeLoadBalancers(_ context.Context, in *elb.DescribeLoadBalancersInput, _ ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	return answer[elb.DescribeLoadBalancersOutput](c.f, c.region, "DescribeLoadBalancers", in.Marker)
}
func (c fakeELB) DescribeListeners(_ context.Context, in *elb.DescribeListenersInput, _ ...func(*elb.Options)) (*elb.DescribeListenersOutput, error) {
	// Only the first load balancer in the fixtures has a listener.
	if *in.LoadBalancerArn != "arn:aws:elasticloadbalancing:eu-west-1:111111111111:loadbalancer/app/web/1" {
		return &elb.DescribeListenersOutput{}, nil
	}
	return answer[elb.DescribeListenersOutput](c.f, c.region, "DescribeListeners", in.Marker)
}
func (c fakeELB) DescribeRules(_ context.Context, in *elb.DescribeRulesInput, _ ...func(*elb.Options)) (*elb.DescribeRulesOutput, error) {
	return answer[elb.DescribeRulesOutput](c.f, c.region, "DescribeRules", in.Marker)
}
func (c fakeELB) DescribeTargetGroups(_ context.Context, in *elb.DescribeTargetGroupsInput, _ ...func(*elb.Options)) (*elb.DescribeTargetGroupsOutput, error) {
	return answer[elb.DescribeTargetGroupsOutput](c.f, c.region, "DescribeTargetGroups", in.Marker)
}
func (c fakeELB) DescribeTargetHealth(_ context.Context, _ *elb.DescribeTargetHealthInput, _ ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error) {
	return answer[elb.DescribeTargetHealthOutput](c.f, c.region, "DescribeTargetHealth", nil)
}

type fakeIAM struct{ f *fixtures }

func (c fakeIAM) GetAccountAuthorizationDetails(_ context.Context, in *iam.GetAccountAuthorizationDetailsInput, _ ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	return answer[iam.GetAccountAuthorizationDetailsOutput](c.f, "global", "GetAccountAuthorizationDetails", in.Marker)
}

func (c fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return answer[ec2.DescribeInstancesOutput](c.f, c.region, "DescribeInstances", in.NextToken)
}

type fakeLambda struct {
	f      *fixtures
	region string
}

func (c fakeLambda) ListFunctions(_ context.Context, in *lambda.ListFunctionsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	return answer[lambda.ListFunctionsOutput](c.f, c.region, "ListFunctions", in.Marker)
}
func (c fakeLambda) ListFunctionUrlConfigs(_ context.Context, in *lambda.ListFunctionUrlConfigsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionUrlConfigsOutput, error) {
	if *in.FunctionName != "api" {
		return &lambda.ListFunctionUrlConfigsOutput{}, nil
	}
	return answer[lambda.ListFunctionUrlConfigsOutput](c.f, c.region, "ListFunctionUrlConfigs", in.Marker)
}
func (c fakeLambda) GetPolicy(_ context.Context, in *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	if *in.FunctionName != "api" { // what Lambda says when there is no policy
		return nil, &lambdatypes.ResourceNotFoundException{}
	}
	return answer[lambda.GetPolicyOutput](c.f, c.region, "GetPolicy", nil)
}

type fakeECS struct {
	f      *fixtures
	region string
}

func (c fakeECS) ListClusters(_ context.Context, in *ecs.ListClustersInput, _ ...func(*ecs.Options)) (*ecs.ListClustersOutput, error) {
	return answer[ecs.ListClustersOutput](c.f, c.region, "ListClusters", in.NextToken)
}
func (c fakeECS) ListServices(_ context.Context, in *ecs.ListServicesInput, _ ...func(*ecs.Options)) (*ecs.ListServicesOutput, error) {
	return answer[ecs.ListServicesOutput](c.f, c.region, "ListServices", in.NextToken)
}
func (c fakeECS) DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	return answer[ecs.DescribeServicesOutput](c.f, c.region, "DescribeServices", nil)
}
func (c fakeECS) DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error) {
	return answer[ecs.DescribeTaskDefinitionOutput](c.f, c.region, "DescribeTaskDefinition", nil)
}

type fakeData struct {
	f      *fixtures
	region string
}

func (c fakeData) DescribeDBInstances(_ context.Context, in *rds.DescribeDBInstancesInput, _ ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	return answer[rds.DescribeDBInstancesOutput](c.f, c.region, "DescribeDBInstances", in.Marker)
}
func (c fakeData) ListSecrets(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
	return answer[secretsmanager.ListSecretsOutput](c.f, c.region, "ListSecrets", in.NextToken)
}
func (c fakeData) DescribeParameters(_ context.Context, in *ssm.DescribeParametersInput, _ ...func(*ssm.Options)) (*ssm.DescribeParametersOutput, error) {
	return answer[ssm.DescribeParametersOutput](c.f, c.region, "DescribeParameters", in.NextToken)
}

type fakeS3 struct {
	f      *fixtures
	region string
}

func (c fakeS3) ListBuckets(_ context.Context, in *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return answer[s3.ListBucketsOutput](c.f, c.region, "ListBuckets", in.ContinuationToken)
}
func (c fakeS3) GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	return answer[s3.GetBucketLocationOutput](c.f, c.region, "GetBucketLocation", nil)
}

// The "site" bucket is shared with everyone; "logs" has nothing set.
func (c fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	if *in.Bucket != "site" {
		return nil, &smithy.GenericAPIError{Code: "NoSuchPublicAccessBlockConfiguration"}
	}
	return answer[s3.GetPublicAccessBlockOutput](c.f, c.region, "GetPublicAccessBlock", nil)
}
func (c fakeS3) GetBucketPolicy(_ context.Context, in *s3.GetBucketPolicyInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	if *in.Bucket != "site" {
		return nil, &smithy.GenericAPIError{Code: "NoSuchBucketPolicy"}
	}
	return answer[s3.GetBucketPolicyOutput](c.f, c.region, "GetBucketPolicy", nil)
}
func (c fakeS3) GetBucketAcl(_ context.Context, in *s3.GetBucketAclInput, _ ...func(*s3.Options)) (*s3.GetBucketAclOutput, error) {
	if *in.Bucket != "site" {
		return &s3.GetBucketAclOutput{}, nil
	}
	return answer[s3.GetBucketAclOutput](c.f, c.region, "GetBucketAcl", nil)
}

type fakeS3Account struct{ f *fixtures }

func (c fakeS3Account) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	return answer[s3control.GetPublicAccessBlockOutput](c.f, "global", "GetAccountPublicAccessBlock", nil)
}

type fakeAgentCore struct {
	f      *fixtures
	region string
}

func (c fakeAgentCore) ListAgentRuntimes(_ context.Context, in *bedrockagentcorecontrol.ListAgentRuntimesInput, _ ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.ListAgentRuntimesOutput, error) {
	return answer[bedrockagentcorecontrol.ListAgentRuntimesOutput](c.f, c.region, "ListAgentRuntimes", in.NextToken)
}
func (c fakeAgentCore) ListGateways(_ context.Context, in *bedrockagentcorecontrol.ListGatewaysInput, _ ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.ListGatewaysOutput, error) {
	return answer[bedrockagentcorecontrol.ListGatewaysOutput](c.f, c.region, "ListGateways", in.NextToken)
}
func (c fakeAgentCore) ListGatewayTargets(_ context.Context, in *bedrockagentcorecontrol.ListGatewayTargetsInput, _ ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.ListGatewayTargetsOutput, error) {
	return answer[bedrockagentcorecontrol.ListGatewayTargetsOutput](c.f, c.region, "ListGatewayTargets", in.NextToken)
}

// The responses that hold unions are built here, since JSON can't decode them.
// The fixtures' answer function is still asked, so that tests can fail a call.
func (c fakeAgentCore) GetAgentRuntime(context.Context, *bedrockagentcorecontrol.GetAgentRuntimeInput, ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetAgentRuntimeOutput, error) {
	out, err := answer[bedrockagentcorecontrol.GetAgentRuntimeOutput](c.f, c.region, "GetAgentRuntime", nil)
	if err == nil {
		out.EnvironmentVariables = map[string]string{"TOKEN": "must-not-be-copied"}
		out.AuthorizerConfiguration = &agenttypes.AuthorizerConfigurationMemberCustomJWTAuthorizer{}
	}
	return out, err
}
func (c fakeAgentCore) GetGateway(context.Context, *bedrockagentcorecontrol.GetGatewayInput, ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetGatewayOutput, error) {
	return answer[bedrockagentcorecontrol.GetGatewayOutput](c.f, c.region, "GetGateway", nil)
}
func (c fakeAgentCore) GetGatewayTarget(context.Context, *bedrockagentcorecontrol.GetGatewayTargetInput, ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetGatewayTargetOutput, error) {
	out, err := answer[bedrockagentcorecontrol.GetGatewayTargetOutput](c.f, c.region, "GetGatewayTarget", nil)
	if err == nil {
		out.TargetConfiguration = &agenttypes.TargetConfigurationMemberMcp{Value: &agenttypes.McpTargetConfigurationMemberLambda{
			Value: agenttypes.McpLambdaTargetConfiguration{
				LambdaArn:  aws.String("arn:aws:lambda:eu-west-1:111111111111:function:api"),
				ToolSchema: &agenttypes.ToolSchemaMemberInlinePayload{Value: []agenttypes.ToolDefinition{{Name: aws.String("lookup_customer")}}},
			},
		}}
	}
	return out, err
}

func fake(t *testing.T, fail func(region, operation string, page int) error) (*Collector, *fixtures) {
	f := &fixtures{t: t, fail: fail, calls: map[string]int{}}
	return &Collector{
		EC2:       func(region string) EC2API { return fakeEC2{f, region} },
		ELB:       func(region string) ELBAPI { return fakeELB{f, region} },
		Identity:  func() IAMAPI { return fakeIAM{f} },
		Lambda:    func(region string) LambdaAPI { return fakeLambda{f, region} },
		ECS:       func(region string) ECSAPI { return fakeECS{f, region} },
		AgentCore: func(region string) AgentCoreAPI { return fakeAgentCore{f, region} },
		RDS:       func(region string) RDSAPI { return fakeData{f, region} },
		Secrets:   func(region string) SecretsAPI { return fakeData{f, region} },
		SSM:       func(region string) SSMAPI { return fakeData{f, region} },
		S3:        func(region string) S3API { return fakeS3{f, region} },
		S3Account: func() S3AccountAPI { return fakeS3Account{f} },
	}, f
}
