package collect

import (
	"context"
	"slices"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

func (c *Collector) loadBalancers(ctx context.Context, region string, lim *limitations) ([]inventory.LoadBalancer, []inventory.TargetGroup) {
	api := c.ELB(region)
	var balancers []inventory.LoadBalancer
	err := pages(ctx, elb.NewDescribeLoadBalancersPaginator(api, &elb.DescribeLoadBalancersInput{}), func(out *elb.DescribeLoadBalancersOutput) {
		for _, lb := range out.LoadBalancers {
			balancers = append(balancers, loadBalancer(region, lb))
		}
	})
	if err != nil {
		lim.add(region, "elasticloadbalancing:DescribeLoadBalancers", err)
	}
	for i := range balancers {
		balancers[i].Listeners = listeners(ctx, api, balancers[i], lim)
	}

	var groups []inventory.TargetGroup
	err = pages(ctx, elb.NewDescribeTargetGroupsPaginator(api, &elb.DescribeTargetGroupsInput{}), func(out *elb.DescribeTargetGroupsOutput) {
		for _, g := range out.TargetGroups {
			groups = append(groups, targetGroup(region, g))
		}
	})
	if err != nil {
		lim.add(region, "elasticloadbalancing:DescribeTargetGroups", err)
	}
	for i := range groups {
		out, err := api.DescribeTargetHealth(ctx, &elb.DescribeTargetHealthInput{TargetGroupArn: &groups[i].ARN})
		if err != nil {
			lim.add(region, "elasticloadbalancing:DescribeTargetHealth", err)
			continue
		}
		for _, d := range out.TargetHealthDescriptions {
			if d.Target == nil {
				continue
			}
			t := inventory.Target{ID: str(d.Target.Id), Port: awssdk.ToInt32(d.Target.Port)}
			if d.TargetHealth != nil {
				t.Health = string(d.TargetHealth.State)
			}
			groups[i].Targets = append(groups[i].Targets, t)
		}
	}
	return balancers, groups
}

func listeners(ctx context.Context, api ELBAPI, lb inventory.LoadBalancer, lim *limitations) []inventory.Listener {
	var out []inventory.Listener
	input := &elb.DescribeListenersInput{LoadBalancerArn: &lb.ARN}
	err := pages(ctx, elb.NewDescribeListenersPaginator(api, input), func(page *elb.DescribeListenersOutput) {
		for _, l := range page.Listeners {
			out = append(out, inventory.Listener{
				ARN: str(l.ListenerArn), Protocol: string(l.Protocol), Port: awssdk.ToInt32(l.Port),
				DefaultActions: actions(l.DefaultActions),
			})
		}
	})
	if err != nil {
		lim.add(lb.Region, "elasticloadbalancing:DescribeListeners", err)
	}
	// Only application load balancers have rules beyond the default.
	if lb.Type != string(elbtypes.LoadBalancerTypeEnumApplication) {
		return out
	}
	for i := range out {
		if out[i].RuleActions, err = ruleActions(ctx, api, out[i].ARN); err != nil {
			lim.add(lb.Region, "elasticloadbalancing:DescribeRules", err)
		}
	}
	return out
}

func ruleActions(ctx context.Context, api ELBAPI, listener string) ([]inventory.Action, error) {
	var out []inventory.Action
	input := &elb.DescribeRulesInput{ListenerArn: &listener}
	for {
		page, err := api.DescribeRules(ctx, input)
		if err != nil {
			return out, err
		}
		for _, r := range page.Rules {
			if !awssdk.ToBool(r.IsDefault) {
				out = append(out, actions(r.Actions)...)
			}
		}
		if str(page.NextMarker) == "" {
			return out, nil
		}
		input.Marker = page.NextMarker
	}
}

func actions(in []elbtypes.Action) []inventory.Action {
	var out []inventory.Action
	for _, a := range in {
		action := inventory.Action{Type: string(a.Type)}
		// A forward to one group is named in either place, or both.
		add := func(arn *string) {
			if arn != nil && !slices.Contains(action.TargetGroupARNs, *arn) {
				action.TargetGroupARNs = append(action.TargetGroupARNs, *arn)
			}
		}
		add(a.TargetGroupArn)
		if a.ForwardConfig != nil {
			for _, g := range a.ForwardConfig.TargetGroups {
				add(g.TargetGroupArn)
			}
		}
		out = append(out, action)
	}
	return out
}

func loadBalancer(region string, lb elbtypes.LoadBalancer) inventory.LoadBalancer {
	out := inventory.LoadBalancer{
		Region: region, ARN: str(lb.LoadBalancerArn), Name: str(lb.LoadBalancerName),
		Type: string(lb.Type), Scheme: string(lb.Scheme), DNSName: str(lb.DNSName), VPCID: str(lb.VpcId),
		SecurityGroupIDs: lb.SecurityGroups,
	}
	for _, z := range lb.AvailabilityZones {
		if z.SubnetId != nil {
			out.SubnetIDs = append(out.SubnetIDs, *z.SubnetId)
		}
	}
	return out
}

func targetGroup(region string, g elbtypes.TargetGroup) inventory.TargetGroup {
	return inventory.TargetGroup{
		Region: region, ARN: str(g.TargetGroupArn), Name: str(g.TargetGroupName),
		Protocol: string(g.Protocol), Port: awssdk.ToInt32(g.Port), TargetType: string(g.TargetType),
		VPCID: str(g.VpcId), LoadBalancerARNs: g.LoadBalancerArns,
	}
}
