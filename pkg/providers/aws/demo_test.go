package aws

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// loadSnapshot reads a fixture: what a provider would have collected.
func loadSnapshot(t *testing.T, name string) snapshot {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var s snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// The AgentCore demo: a support agent whose role has s3:* on a bucket, with its
// tools behind a gateway.
func TestAgentCoreDemoPaths(t *testing.T) {
	g, err := fake().build(loadSnapshot(t, "agentcore-demo.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range rules.AgentPaths(g) {
		var names []string
		for _, n := range p.Nodes {
			names = append(names, n.Name)
		}
		got = append(got, strings.Join(names, " > "))
	}
	slices.Sort(got)
	want := []string{
		"demo_support_agent > demo-agent-runtime > demo-artifacts-111111111111-us-east-1",
		"demo_support_agent > demo-agent-runtime > demo-customer-exports-111111111111-us-east-1",
		"demo_support_agent > demo-gateway > support-tools",
	}
	if !slices.Equal(got, want) {
		t.Errorf("paths:\n%s", strings.Join(got, "\n"))
	}
	exports := graph.NodeID("arn:aws:s3:::demo-customer-exports-111111111111-us-east-1")
	if k := kinds(g, "arn:aws:iam::111111111111:role/demo-agent-runtime", exports); !slices.Equal(k, []graph.EdgeKind{graph.EdgeCanDelete, graph.EdgeCanRead, graph.EdgeCanWrite}) {
		t.Errorf("on the exports bucket: %v", k)
	}
}

// The ticket's shape: a tool whose own role can read data.
func TestAgentToDataThroughAToolRole(t *testing.T) {
	s := loadSnapshot(t, "agentcore-demo.json")
	s.IAM.Roles[2].InlinePolicies = inline(`{"Statement":{"Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":"*"}}`)
	const secret = "arn:aws:secretsmanager:us-east-1:111111111111:secret:crm"
	s.Data.Secrets = append(s.Data.Secrets, secretNamed(secret))
	g, err := fake().build(s)
	if err != nil {
		t.Fatal(err)
	}
	found := slices.ContainsFunc(rules.AgentPaths(g), func(p graph.Path) bool {
		var k []graph.NodeKind
		for _, n := range p.Nodes {
			k = append(k, n.Kind)
		}
		return slices.Equal(k, []graph.NodeKind{graph.KindAgent, graph.KindGateway, graph.KindTool, graph.KindRole, graph.KindSecret})
	})
	if !found {
		t.Error("no path through the tool's role")
	}
}

func secretNamed(arn string) inventory.Secret { return inventory.Secret{ARN: arn, Name: "crm"} }
