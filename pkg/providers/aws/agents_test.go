package aws

import (
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

const (
	agentARN   = "arn:aws:bedrock-agentcore:eu-west-1:111111111111:runtime/support"
	gatewayARN = "arn:aws:bedrock-agentcore:eu-west-1:111111111111:gateway/tools"
	lambdaARN  = "arn:aws:lambda:eu-west-1:111111111111:function:export"
	agentRole  = "arn:aws:iam::111111111111:role/agent"
	toolRole   = "arn:aws:iam::111111111111:role/tool"
)

func inline(document string) []inventory.InlinePolicy {
	return []inventory.InlinePolicy{{Name: "p", Document: document}}
}

func agentSnapshot(authorizer string) snapshot {
	return snapshot{
		IAM: inventory.IAM{Roles: []inventory.Role{
			{ARN: agentRole, Name: "agent", InlinePolicies: inline(`{"Statement":{"Effect":"Allow","Action":"bedrock-agentcore:InvokeGateway","Resource":"` + gatewayARN + `"}}`)},
			{ARN: toolRole, Name: "tool"},
		}},
		Compute: inventory.Compute{Functions: []inventory.Function{{ARN: lambdaARN, Name: "export", RoleARN: toolRole}}},
		Agents: inventory.Agents{
			Runtimes: []inventory.Runtime{{ARN: agentARN, Name: "support", RoleARN: agentRole}},
			Gateways: []inventory.ToolGateway{{ARN: gatewayARN, Name: "tools", Authorizer: authorizer, Targets: []inventory.ToolTarget{
				{ID: "T1", Name: "export", Type: "lambda", LambdaARN: lambdaARN + ":live", Tools: []string{"export_customers"}},
			}}},
		},
	}
}

func path(t *testing.T, g *graph.Graph, from, to graph.NodeID) []graph.NodeID {
	t.Helper()
	paths := g.Paths(graph.Query{From: []graph.NodeID{from}, Target: func(n graph.Node) bool { return n.ID == to }})
	if len(paths) == 0 {
		return nil
	}
	var ids []graph.NodeID
	for _, n := range paths[0].Nodes {
		ids = append(ids, n.ID)
	}
	return ids
}

func TestAgentToToolRole(t *testing.T) {
	g, err := fake().build(agentSnapshot("AWS_IAM"))
	if err != nil {
		t.Fatal(err)
	}
	want := []graph.NodeID{agentARN, gatewayARN, gatewayARN + "/target/T1", toolRole}
	if got := path(t, g, agentARN, toolRole); !slices.Equal(got, want) {
		t.Errorf("path %v", got)
	}
}

func TestAgentNeedsPermissionAndOpenGatewaysDoNot(t *testing.T) {
	s := agentSnapshot("AWS_IAM")
	s.IAM.Roles[0].InlinePolicies = nil
	g, err := fake().build(s)
	if err != nil || path(t, g, agentARN, toolRole) != nil {
		t.Errorf("an agent with no permission reaches the tool: %v", err)
	}
	g, err = fake().build(agentSnapshot("NONE"))
	if err != nil || path(t, g, graph.Internet, toolRole) == nil {
		t.Errorf("an open gateway is not reachable from the internet: %v", err)
	}
}
