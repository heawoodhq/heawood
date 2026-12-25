// Package aws is the AWS provider.
package aws

import (
	"context"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws/collect"
)

var _ provider.Provider = (*Provider)(nil)

// Provider reads an AWS account. So far its graph holds identities, who can
// assume which role, and what each workload runs as; network paths are not in
// it yet.
type Provider struct {
	account   string
	collector *collect.Collector
	regions   func(context.Context) ([]string, error)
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
	return provider.Result{Account: p.account, Graph: g, Limitations: limitations}, nil
}

func (p *Provider) read(ctx context.Context) (s snapshot, limitations []cloud.Limitation, err error) {
	regions, err := p.regions(ctx)
	if err != nil {
		return s, nil, err
	}
	s.IAM, limitations, err = p.collector.IAM(ctx)
	if err != nil {
		return s, nil, fmt.Errorf("read IAM: %w", err)
	}
	compute, more, err := p.collector.Compute(ctx, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read compute: %w", err)
	}
	s.Compute = compute
	limitations = append(limitations, more...)
	s.Data, more, err = p.collector.Data(ctx, p.account, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read data stores: %w", err)
	}
	limitations = append(limitations, more...)
	s.Agents, more, err = p.collector.Agents(ctx, regions)
	if err != nil {
		return s, nil, fmt.Errorf("read agents: %w", err)
	}
	return s, append(limitations, more...), nil
}
