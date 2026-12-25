// Package aws reads an AWS account into an inventory. It only ever calls
// operations that read configuration.
package aws

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/smithy-go"
	"github.com/heawoodhq/heawood/pkg/inventory"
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
	EC2 func(region string) EC2API
	ELB func(region string) ELBAPI
	// Identity returns the IAM client.
	Identity func() IAMAPI
	// Concurrency is how many regions are read at once. Zero means 4.
	Concurrency int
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
	list []inventory.Limitation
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
	l.list = append(l.list, inventory.Limitation{Region: region, Operation: operation, Reason: reason(err)})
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
