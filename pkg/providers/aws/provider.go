// Package aws is the AWS provider.
package aws

import (
	"context"
	"fmt"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/provider"
	"github.com/heawoodhq/heawood/pkg/providers/aws/collect"
	"github.com/heawoodhq/heawood/pkg/providers/aws/iam"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

var _ provider.Provider = (*Provider)(nil)

// Provider reads an AWS account. So far its graph holds identities and who can
// assume which role; network paths are not in it yet.
type Provider struct {
	account   string
	collector *collect.Collector
}

// New returns a provider for the account the configuration signs in to.
func New(cfg awssdk.Config, accountID string) *Provider {
	return &Provider{account: accountID, collector: collect.New(cfg)}
}

// Cloud implements provider.Provider.
func (p *Provider) Cloud() cloud.Name { return cloud.AWS }

// Collect implements provider.Provider.
func (p *Provider) Collect(ctx context.Context) (provider.Result, error) {
	in, limitations, err := p.collector.IAM(ctx)
	if err != nil {
		return provider.Result{}, fmt.Errorf("read IAM: %w", err)
	}
	g, err := p.graph(in)
	if err != nil {
		return provider.Result{}, fmt.Errorf("build graph: %w", err)
	}
	return provider.Result{Account: p.account, Graph: g, Limitations: limitations}, nil
}

func (p *Provider) graph(in inventory.IAM) (*graph.Graph, error) {
	identities := iam.Build(p.account, in)
	g := graph.New()
	for _, id := range identities.Identities {
		kind := graph.KindRole
		if id.User != nil {
			kind = graph.KindUser
		}
		node := graph.Node{ID: graph.NodeID(id.ARN), Kind: kind, Name: id.Name, Provider: cloud.AWS, Account: p.account}
		if err := g.AddNode(node); err != nil {
			return nil, err
		}
	}
	for _, e := range identities.Edges {
		edge := graph.Edge{From: graph.NodeID(e.From), To: graph.NodeID(e.To), Kind: graph.EdgeCanAssume}
		if e.Conditional {
			edge.Props = map[string]string{"conditional": "true"}
		}
		if err := g.AddEdge(edge); err != nil {
			return nil, err
		}
	}
	return g, nil
}
