package collect

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"

	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// Agents reads the AgentCore runtimes and gateways of the given regions, with
// the same handling of failures as Network. A region that has no AgentCore is
// passed over.
func (c *Collector) Agents(ctx context.Context, regions []string) (inventory.Agents, []cloud.Limitation, error) {
	c.expect(len(regions))
	parts, regional, err := perRegion(ctx, c, regions, func(region string, lim *limitations) inventory.Agents {
		var out inventory.Agents
		r := &reader{region: region, lim: lim}
		r.wg.Add(2)
		go func() { defer r.wg.Done(); out.Runtimes = runtimes(ctx, c.AgentCore(region), region, lim) }()
		go func() { defer r.wg.Done(); out.Gateways = gateways(ctx, c.AgentCore(region), region, lim) }()
		r.wg.Wait()
		return out
	})
	if err != nil {
		return inventory.Agents{}, nil, err
	}
	var out inventory.Agents
	for _, p := range parts {
		out.Runtimes = append(out.Runtimes, p.Runtimes...)
		out.Gateways = append(out.Gateways, p.Gateways...)
	}
	by(out.Runtimes, func(v inventory.Runtime) (string, string) { return v.Region, v.ARN })
	by(out.Gateways, func(v inventory.ToolGateway) (string, string) { return v.Region, v.ARN })
	return out, regional, nil
}

// notOffered reports whether the service has no endpoint in the region.
func notOffered(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

func runtimes(ctx context.Context, api AgentCoreAPI, region string, lim *limitations) []inventory.Runtime {
	var ids []string
	err := pages(ctx, bedrockagentcorecontrol.NewListAgentRuntimesPaginator(api, &bedrockagentcorecontrol.ListAgentRuntimesInput{}),
		func(page *bedrockagentcorecontrol.ListAgentRuntimesOutput) {
			for _, a := range page.AgentRuntimes {
				ids = append(ids, str(a.AgentRuntimeId))
			}
		})
	if err != nil && !notOffered(err) {
		lim.add(region, "bedrock-agentcore:ListAgentRuntimes", err)
	}
	var out []inventory.Runtime
	for _, id := range ids {
		a, err := api.GetAgentRuntime(ctx, &bedrockagentcorecontrol.GetAgentRuntimeInput{AgentRuntimeId: &id})
		if err != nil {
			lim.add(region, "bedrock-agentcore:GetAgentRuntime", err)
			continue
		}
		runtime := inventory.Runtime{
			Region: region, ARN: str(a.AgentRuntimeArn), ID: id, Name: str(a.AgentRuntimeName), RoleARN: str(a.RoleArn),
			Authorizer: "AWS_IAM",
		}
		if a.NetworkConfiguration != nil {
			runtime.NetworkMode = string(a.NetworkConfiguration.NetworkMode)
		}
		if _, ok := a.AuthorizerConfiguration.(*types.AuthorizerConfigurationMemberCustomJWTAuthorizer); ok {
			runtime.Authorizer = "CUSTOM_JWT"
		}
		out = append(out, runtime)
	}
	return out
}

func gateways(ctx context.Context, api AgentCoreAPI, region string, lim *limitations) []inventory.ToolGateway {
	var ids []string
	err := pages(ctx, bedrockagentcorecontrol.NewListGatewaysPaginator(api, &bedrockagentcorecontrol.ListGatewaysInput{}),
		func(page *bedrockagentcorecontrol.ListGatewaysOutput) {
			for _, g := range page.Items {
				ids = append(ids, str(g.GatewayId))
			}
		})
	if err != nil && !notOffered(err) {
		lim.add(region, "bedrock-agentcore:ListGateways", err)
	}
	var out []inventory.ToolGateway
	for _, id := range ids {
		g, err := api.GetGateway(ctx, &bedrockagentcorecontrol.GetGatewayInput{GatewayIdentifier: &id})
		if err != nil {
			lim.add(region, "bedrock-agentcore:GetGateway", err)
			continue
		}
		gateway := inventory.ToolGateway{
			Region: region, ARN: str(g.GatewayArn), ID: id, Name: str(g.Name), RoleARN: str(g.RoleArn),
			Authorizer: string(g.AuthorizerType),
		}
		var targets []string
		err = pages(ctx, bedrockagentcorecontrol.NewListGatewayTargetsPaginator(api, &bedrockagentcorecontrol.ListGatewayTargetsInput{GatewayIdentifier: &id}),
			func(page *bedrockagentcorecontrol.ListGatewayTargetsOutput) {
				for _, t := range page.Items {
					targets = append(targets, str(t.TargetId))
				}
			})
		if err != nil {
			lim.add(region, "bedrock-agentcore:ListGatewayTargets", err)
		}
		for _, targetID := range targets {
			t, err := api.GetGatewayTarget(ctx, &bedrockagentcorecontrol.GetGatewayTargetInput{GatewayIdentifier: &id, TargetId: &targetID})
			if err != nil {
				lim.add(region, "bedrock-agentcore:GetGatewayTarget", err)
				continue
			}
			target := toolTarget(t.TargetConfiguration)
			target.ID, target.Name = targetID, str(t.Name)
			gateway.Targets = append(gateway.Targets, target)
		}
		slices.SortFunc(gateway.Targets, func(a, b inventory.ToolTarget) int { return cmp.Compare(a.ID, b.ID) })
		out = append(out, gateway)
	}
	return out
}

func toolTarget(config types.TargetConfiguration) inventory.ToolTarget {
	out := inventory.ToolTarget{Type: "other"}
	mcp, ok := config.(*types.TargetConfigurationMemberMcp)
	if !ok {
		return out
	}
	switch v := mcp.Value.(type) {
	case *types.McpTargetConfigurationMemberLambda:
		out.Type, out.LambdaARN = "lambda", str(v.Value.LambdaArn)
		if inline, ok := v.Value.ToolSchema.(*types.ToolSchemaMemberInlinePayload); ok {
			for _, tool := range inline.Value {
				out.Tools = append(out.Tools, str(tool.Name))
			}
		}
	case *types.McpTargetConfigurationMemberMcpServer:
		out.Type, out.Endpoint = "mcp_server", str(v.Value.Endpoint)
	case *types.McpTargetConfigurationMemberOpenApiSchema:
		out.Type = "openapi"
	case *types.McpTargetConfigurationMemberSmithyModel:
		out.Type = "smithy"
	case *types.McpTargetConfigurationMemberApiGateway:
		out.Type = "api_gateway"
	}
	return out
}
