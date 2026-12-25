package aws

import (
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// agents adds AgentCore runtimes, the gateways their roles let them call, and
// the tools behind each gateway, so that the graph runs from agent to gateway
// to tool to the role the tool acts as.
func (b *builder) agents(s snapshot) {
	functions := map[string]inventory.Function{}
	for _, f := range s.Compute.Functions {
		functions[f.ARN] = f
	}
	for _, g := range s.Agents.Gateways {
		id := graph.NodeID(g.ARN)
		b.node(graph.Node{ID: id, Kind: graph.KindGateway, Name: g.Name, Region: g.Region, Props: map[string]string{"authorizer": g.Authorizer}})
		if g.Authorizer == "NONE" {
			b.edge(graph.Edge{From: graph.Internet, To: id, Kind: graph.EdgeInvokes})
		}
		for _, t := range g.Targets {
			tool := graph.NodeID(g.ARN + "/target/" + t.ID)
			props := map[string]string{"type": t.Type}
			if len(t.Tools) > 0 {
				props["tools"] = strings.Join(t.Tools, ", ")
			}
			b.node(graph.Node{ID: tool, Kind: graph.KindTool, Name: t.Name, Region: g.Region, Props: props})
			b.edge(graph.Edge{From: id, To: tool, Kind: graph.EdgeInvokes})
			if t.LambdaARN == "" {
				continue
			}
			// The ARN may name a version or alias of the function.
			arn := unqualified(t.LambdaARN)
			f, known := functions[arn]
			if !known {
				continue
			}
			b.edge(graph.Edge{From: tool, To: graph.NodeID(arn), Kind: graph.EdgeInvokes})
			if f.RoleARN != "" {
				b.edge(graph.Edge{From: tool, To: b.role(f.RoleARN), Kind: graph.EdgeRunsAs})
			}
		}
	}
	for _, r := range s.Agents.Runtimes {
		id := graph.NodeID(r.ARN)
		b.node(graph.Node{ID: id, Kind: graph.KindAgent, Name: r.Name, Region: r.Region, Props: map[string]string{"authorizer": r.Authorizer}})
		if r.RoleARN == "" {
			continue
		}
		b.edge(graph.Edge{From: id, To: b.role(r.RoleARN), Kind: graph.EdgeRunsAs})
		identity, ok := b.identityOf(r.RoleARN)
		if !ok {
			continue
		}
		// A gateway with another kind of authorizer doesn't ask IAM who is calling.
		for _, g := range s.Agents.Gateways {
			if g.Authorizer != "AWS_IAM" {
				continue
			}
			result := identity.Policies.Evaluate("bedrock-agentcore:InvokeGateway", g.ARN)
			if !result.Decision.Allows() {
				continue
			}
			b.edge(graph.Edge{From: id, To: graph.NodeID(g.ARN), Kind: graph.EdgeInvokes, Props: conditional(result.Decision)})
		}
	}
}

// unqualified drops the version or alias from a function ARN.
func unqualified(arn string) string {
	parts := strings.Split(arn, ":")
	return strings.Join(slices.Clip(parts[:min(len(parts), 7)]), ":")
}
