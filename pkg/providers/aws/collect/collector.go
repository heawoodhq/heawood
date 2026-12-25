// Package collect reads an AWS account into an inventory. It only ever calls
// operations that read configuration.
package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"slices"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/smithy-go"
)

// EC2API is the part of EC2 the collector uses.
type EC2API interface {
	ec2.DescribeVpcsAPIClient
	ec2.DescribeSubnetsAPIClient
	ec2.DescribeRouteTablesAPIClient
	ec2.DescribeInternetGatewaysAPIClient
	ec2.DescribeEgressOnlyInternetGatewaysAPIClient
	ec2.DescribeNatGatewaysAPIClient
	ec2.DescribeSecurityGroupsAPIClient
	ec2.DescribeNetworkAclsAPIClient
	ec2.DescribeNetworkInterfacesAPIClient
	ec2.DescribeInstancesAPIClient
}

// LambdaAPI is the part of Lambda the collector uses.
type LambdaAPI interface {
	lambda.ListFunctionsAPIClient
	lambda.ListFunctionUrlConfigsAPIClient
	GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error)
}

// ECSAPI is the part of ECS the collector uses.
type ECSAPI interface {
	ecs.ListClustersAPIClient
	ecs.ListServicesAPIClient
	DescribeServices(context.Context, *ecs.DescribeServicesInput, ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	DescribeTaskDefinition(context.Context, *ecs.DescribeTaskDefinitionInput, ...func(*ecs.Options)) (*ecs.DescribeTaskDefinitionOutput, error)
}

// RDSAPI is the part of RDS the collector uses.
type RDSAPI interface {
	rds.DescribeDBInstancesAPIClient
}

// S3API is the part of S3 the collector uses. It has no way to read an object.
type S3API interface {
	s3.ListBucketsAPIClient
	GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
	GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
	GetBucketPolicy(context.Context, *s3.GetBucketPolicyInput, ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error)
	GetBucketAcl(context.Context, *s3.GetBucketAclInput, ...func(*s3.Options)) (*s3.GetBucketAclOutput, error)
}

// S3AccountAPI is the part of S3 Control the collector uses.
type S3AccountAPI interface {
	GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error)
}

// SecretsAPI is the part of Secrets Manager the collector uses. It has no way
// to read a secret's value.
type SecretsAPI interface {
	secretsmanager.ListSecretsAPIClient
}

// SSMAPI is the part of SSM the collector uses. It has no way to read a
// parameter's value.
type SSMAPI interface {
	ssm.DescribeParametersAPIClient
}

// AgentCoreAPI is the part of the AgentCore control plane the collector uses.
type AgentCoreAPI interface {
	bedrockagentcorecontrol.ListAgentRuntimesAPIClient
	bedrockagentcorecontrol.ListGatewaysAPIClient
	bedrockagentcorecontrol.ListGatewayTargetsAPIClient
	GetAgentRuntime(context.Context, *bedrockagentcorecontrol.GetAgentRuntimeInput, ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetAgentRuntimeOutput, error)
	GetGateway(context.Context, *bedrockagentcorecontrol.GetGatewayInput, ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetGatewayOutput, error)
	GetGatewayTarget(context.Context, *bedrockagentcorecontrol.GetGatewayTargetInput, ...func(*bedrockagentcorecontrol.Options)) (*bedrockagentcorecontrol.GetGatewayTargetOutput, error)
}

// ELBAPI is the part of Elastic Load Balancing the collector uses.
type ELBAPI interface {
	elb.DescribeLoadBalancersAPIClient
	elb.DescribeListenersAPIClient
	elb.DescribeTargetGroupsAPIClient
	DescribeRules(context.Context, *elb.DescribeRulesInput, ...func(*elb.Options)) (*elb.DescribeRulesOutput, error)
	DescribeTargetHealth(context.Context, *elb.DescribeTargetHealthInput, ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error)
}

// Collector reads an account.
type Collector struct {
	// EC2 and ELB return the client for a region.
	EC2       func(region string) EC2API
	ELB       func(region string) ELBAPI
	Lambda    func(region string) LambdaAPI
	ECS       func(region string) ECSAPI
	AgentCore func(region string) AgentCoreAPI
	RDS       func(region string) RDSAPI
	S3        func(region string) S3API
	S3Account func() S3AccountAPI
	Secrets   func(region string) SecretsAPI
	SSM       func(region string) SSMAPI
	// Identity returns the IAM client.
	Identity func() IAMAPI
	// Concurrency is how many regions are read at once. Zero means 4.
	Concurrency int
	// Expect is told how many more things are about to be read, and Reading
	// when each one starts and ends. Both are optional, and are called from
	// several goroutines at once.
	Expect  func(n int)
	Reading func(what string, done bool)
}

func (c *Collector) expect(n int) {
	if c.Expect != nil {
		c.Expect(n)
	}
}

// reading reports the start of a read, and returns a function that reports its end.
func (c *Collector) reading(what string) func() {
	if c.Reading == nil {
		return func() {}
	}
	c.Reading(what, false)
	return func() { c.Reading(what, true) }
}

// New returns a collector that uses the given AWS configuration.
func New(cfg awssdk.Config) *Collector {
	return &Collector{
		EC2: func(region string) EC2API {
			return ec2.NewFromConfig(cfg, func(o *ec2.Options) { o.Region = region })
		},
		ELB: func(region string) ELBAPI {
			return elb.NewFromConfig(cfg, func(o *elb.Options) { o.Region = region })
		},
		Lambda: func(region string) LambdaAPI {
			return lambda.NewFromConfig(cfg, func(o *lambda.Options) { o.Region = region })
		},
		ECS: func(region string) ECSAPI {
			return ecs.NewFromConfig(cfg, func(o *ecs.Options) { o.Region = region })
		},
		RDS: func(region string) RDSAPI {
			return rds.NewFromConfig(cfg, func(o *rds.Options) { o.Region = region })
		},
		S3: func(region string) S3API {
			return s3.NewFromConfig(cfg, func(o *s3.Options) { o.Region = region })
		},
		S3Account: func() S3AccountAPI {
			return s3control.NewFromConfig(cfg, func(o *s3control.Options) {
				if o.Region == "" {
					o.Region = "us-east-1"
				}
			})
		},
		Secrets: func(region string) SecretsAPI {
			return secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) { o.Region = region })
		},
		SSM: func(region string) SSMAPI {
			return ssm.NewFromConfig(cfg, func(o *ssm.Options) { o.Region = region })
		},
		AgentCore: func(region string) AgentCoreAPI {
			return bedrockagentcorecontrol.NewFromConfig(cfg, func(o *bedrockagentcorecontrol.Options) { o.Region = region })
		},
		Identity: func() IAMAPI {
			// IAM is global, but the SDK needs a region to sign for.
			return iam.NewFromConfig(cfg, func(o *iam.Options) { o.Region = cmp.Or(o.Region, "us-east-1") })
		},
	}
}

// Regions lists the regions enabled for the account.
func Regions(ctx context.Context, client interface {
	DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
}) ([]string, error) {
	out, err := client.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		return nil, fmt.Errorf("list regions: %w", err)
	}
	var regions []string
	for _, r := range out.Regions {
		regions = append(regions, awssdk.ToString(r.RegionName))
	}
	slices.Sort(regions)
	return regions, nil
}

// limitations gathers what couldn't be read, once per region and operation.
type limitations struct {
	mu   sync.Mutex
	seen map[[2]string]bool
	list []cloud.Limitation
}

func (l *limitations) add(region, operation string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[[2]string{region, operation}] {
		return
	}
	if l.seen == nil {
		l.seen = map[[2]string]bool{}
	}
	l.seen[[2]string{region, operation}] = true
	l.list = append(l.list, cloud.Limitation{Region: region, Operation: operation, Reason: reason(err)})
}

// reason is AWS's error code where there is one: full messages can carry account
// details and encoded policy text.
func reason(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return err.Error()
}

// pager is implemented by the SDK's paginators.
type pager[Out, Opt any] interface {
	HasMorePages() bool
	NextPage(context.Context, ...func(*Opt)) (Out, error)
}

// pages hands each page to add, stopping at the first error. What was already
// read is kept.
func pages[Out, Opt any](ctx context.Context, p pager[Out, Opt], add func(Out)) error {
	for p.HasMorePages() {
		out, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		add(out)
	}
	return nil
}
