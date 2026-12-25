// Package aws is the AWS provider.
package aws

import (
	"context"
	"encoding/json"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws/collect"
)

var _ provider.Provider = (*Provider)(nil)

// Provider reads an AWS account.
type Provider struct {
	account   string
	collector *collect.Collector
	regions   func(context.Context) ([]string, error)
	progress  func([]provider.Step)
}

// New returns a provider for the account the configuration signs in to.
func New(cfg awssdk.Config, accountID string) *Provider {
	client := ec2.NewFromConfig(cfg, func(o *ec2.Options) {
		if o.Region == "" {
			o.Region = "us-east-1"
		}
	})
	return &Provider{
		account:   accountID,
		collector: collect.New(cfg),
		regions:   func(ctx context.Context) ([]string, error) { return collect.Regions(ctx, client) },
	}
}

// Cloud implements provider.Provider.
func (p *Provider) Cloud() cloud.Name { return cloud.AWS }

// Collect implements provider.Provider.
func (p *Provider) Collect(ctx context.Context) (provider.Result, error) {
	s, limitations, err := p.read(ctx)
	if err != nil {
		return provider.Result{}, err
	}
	g, err := p.build(s)
	if err != nil {
		return provider.Result{}, fmt.Errorf("build graph: %w", err)
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return provider.Result{}, fmt.Errorf("keep what was read: %w", err)
	}
	return provider.Result{Account: p.account, Graph: g, Snapshot: raw, Limitations: limitations}, nil
}

func (p *Provider) read(ctx context.Context) (s snapshot, limitations []cloud.Limitation, err error) {
	t := newTracker(p.progress)
	// A copy, so that two reads at once don't report to each other.
	c := *p.collector
	c.Expect, c.Reading = t.expect, t.reading

	t.start(stepIdentity)
	regions, err := p.regions(ctx)
	if err != nil {
		return s, nil, err
	}
	s.IAM, limitations, err = c.IAM(ctx)
	if err != nil {
		return s, nil, fmt.Errorf("read IAM: %w", err)
	}
	t.finish(limitations, count(len(s.IAM.Roles), "role"), count(len(s.IAM.Users), "user"), count(len(s.IAM.Policies), "policy"))

	t.start(stepCompute)
	compute, more, err := c.Compute(ctx, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read compute: %w", err)
	}
	s.Compute = compute
	limitations = append(limitations, more...)
	t.finish(more, count(len(compute.Instances), "instance"), count(len(compute.Functions), "function"), count(len(compute.Services), "container service"))

	t.start(stepNetwork)
	s.Network, more, err = c.Network(ctx, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read networks: %w", err)
	}
	limitations = append(limitations, more...)
	t.finish(more, count(len(s.Network.VPCs), "VPC"), count(len(s.Network.SecurityGroups), "security group"), count(len(s.Network.LoadBalancers), "load balancer"))

	t.start(stepData)
	s.Data, more, err = c.Data(ctx, p.account, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read data stores: %w", err)
	}
	limitations = append(limitations, more...)
	t.finish(more, count(len(s.Data.Buckets), "bucket"), count(len(s.Data.Databases), "database"), count(len(s.Data.Secrets), "secret"), count(len(s.Data.Parameters), "parameter"))

	t.start(stepAgents)
	s.Agents, more, err = c.Agents(ctx, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read agents: %w", err)
	}
	t.finish(more, count(len(s.Agents.Runtimes), "agent"), count(len(s.Agents.Gateways), "tool gateway"))
	return s, append(limitations, more...), nil
}
