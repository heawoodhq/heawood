package collect

import (
	"context"
	"errors"
	"slices"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// Compute reads the instances, functions and container services of the given
// regions, with the same handling of failures as Network.
func (c *Collector) Compute(ctx context.Context, regions []string) (inventory.Compute, []cloud.Limitation, error) {
	c.expect(len(regions))
	parts, limitations, err := perRegion(ctx, c, regions, func(region string, lim *limitations) inventory.Compute {
		var out inventory.Compute
		r := &reader{region: region, lim: lim}
		r.read("ec2:DescribeInstances", func() (err error) {
			out.Instances, err = instances(ctx, c.EC2(region), region)
			return err
		})
		r.wg.Add(2)
		go func() { defer r.wg.Done(); out.Functions = functions(ctx, c.Lambda(region), region, lim) }()
		go func() { defer r.wg.Done(); out.Services = services(ctx, c.ECS(region), region, lim) }()
		r.wg.Wait()
		return out
	})
	if err != nil {
		return inventory.Compute{}, nil, err
	}
	var out inventory.Compute
	for _, p := range parts {
		out.Instances = append(out.Instances, p.Instances...)
		out.Functions = append(out.Functions, p.Functions...)
		out.Services = append(out.Services, p.Services...)
	}
	by(out.Instances, func(v inventory.Instance) (string, string) { return v.Region, v.ID })
	by(out.Functions, func(v inventory.Function) (string, string) { return v.Region, v.ARN })
	by(out.Services, func(v inventory.ContainerService) (string, string) { return v.Region, v.ARN })
	return out, limitations, nil
}

func instances(ctx context.Context, api EC2API, region string) ([]inventory.Instance, error) {
	var out []inventory.Instance
	err := pages(ctx, ec2.NewDescribeInstancesPaginator(api, &ec2.DescribeInstancesInput{}), func(page *ec2.DescribeInstancesOutput) {
		for _, r := range page.Reservations {
			for _, i := range r.Instances {
				out = append(out, instance(region, i))
			}
		}
	})
	return out, err
}

func instance(region string, i ec2types.Instance) inventory.Instance {
	out := inventory.Instance{
		Region: region, ID: str(i.InstanceId), Name: tags(i.Tags)["Name"],
		VPCID: str(i.VpcId), SubnetID: str(i.SubnetId),
		PrivateIP: str(i.PrivateIpAddress), PublicIP: str(i.PublicIpAddress),
	}
	if i.State != nil {
		out.State = string(i.State.Name)
	}
	if i.IamInstanceProfile != nil {
		out.InstanceProfileARN = str(i.IamInstanceProfile.Arn)
	}
	if m := i.MetadataOptions; m != nil {
		out.IMDSv1 = m.HttpEndpoint != ec2types.InstanceMetadataEndpointStateDisabled && m.HttpTokens == ec2types.HttpTokensStateOptional
	}
	for _, g := range i.SecurityGroups {
		out.SecurityGroupIDs = append(out.SecurityGroupIDs, str(g.GroupId))
	}
	return out
}

func functions(ctx context.Context, api LambdaAPI, region string, lim *limitations) []inventory.Function {
	var out []inventory.Function
	err := pages(ctx, lambda.NewListFunctionsPaginator(api, &lambda.ListFunctionsInput{}), func(page *lambda.ListFunctionsOutput) {
		// The listing includes environment variables; they are not copied.
		for _, f := range page.Functions {
			fn := inventory.Function{
				Region: region, ARN: str(f.FunctionArn), Name: str(f.FunctionName),
				Runtime: string(f.Runtime), RoleARN: str(f.Role),
			}
			if v := f.VpcConfig; v != nil && str(v.VpcId) != "" {
				fn.VPCID, fn.SubnetIDs, fn.SecurityGroupIDs = str(v.VpcId), v.SubnetIds, v.SecurityGroupIds
			}
			out = append(out, fn)
		}
	})
	if err != nil {
		lim.add(region, "lambda:ListFunctions", err)
	}
	for i := range out {
		f := &out[i]
		input := &lambda.ListFunctionUrlConfigsInput{FunctionName: &f.Name}
		err := pages(ctx, lambda.NewListFunctionUrlConfigsPaginator(api, input), func(page *lambda.ListFunctionUrlConfigsOutput) {
			for _, u := range page.FunctionUrlConfigs {
				f.URLs = append(f.URLs, inventory.FunctionURL{URL: str(u.FunctionUrl), AuthType: string(u.AuthType)})
			}
		})
		if err != nil {
			lim.add(region, "lambda:ListFunctionUrlConfigs", err)
		}
		policy, err := api.GetPolicy(ctx, &lambda.GetPolicyInput{FunctionName: &f.Name})
		var none *lambdatypes.ResourceNotFoundException
		switch {
		case errors.As(err, &none):
		case err != nil:
			lim.add(region, "lambda:GetPolicy", err)
		default:
			f.Policy = str(policy.Policy)
		}
	}
	return out
}

func services(ctx context.Context, api ECSAPI, region string, lim *limitations) []inventory.ContainerService {
	var clusters []string
	err := pages(ctx, ecs.NewListClustersPaginator(api, &ecs.ListClustersInput{}), func(page *ecs.ListClustersOutput) {
		clusters = append(clusters, page.ClusterArns...)
	})
	if err != nil {
		lim.add(region, "ecs:ListClusters", err)
	}
	var out []inventory.ContainerService
	for _, cluster := range clusters {
		var arns []string
		err := pages(ctx, ecs.NewListServicesPaginator(api, &ecs.ListServicesInput{Cluster: &cluster}), func(page *ecs.ListServicesOutput) {
			arns = append(arns, page.ServiceArns...)
		})
		if err != nil {
			lim.add(region, "ecs:ListServices", err)
		}
		for batch := range slices.Chunk(arns, 10) { // the most one call takes
			page, err := api.DescribeServices(ctx, &ecs.DescribeServicesInput{Cluster: &cluster, Services: batch})
			if err != nil {
				lim.add(region, "ecs:DescribeServices", err)
				continue
			}
			for _, s := range page.Services {
				out = append(out, containerService(region, cluster, s))
			}
		}
	}

	roles := map[string][2]string{} // task definition to task and execution roles
	for i := range out {
		s := &out[i]
		found, ok := roles[s.TaskDefinitionARN]
		if !ok && s.TaskDefinitionARN != "" {
			// Container environment variables come back too; they are not copied.
			d, err := api.DescribeTaskDefinition(ctx, &ecs.DescribeTaskDefinitionInput{TaskDefinition: &s.TaskDefinitionARN})
			if err != nil {
				lim.add(region, "ecs:DescribeTaskDefinition", err)
				continue
			}
			if t := d.TaskDefinition; t != nil {
				found = [2]string{str(t.TaskRoleArn), str(t.ExecutionRoleArn)}
			}
			roles[s.TaskDefinitionARN] = found
		}
		s.TaskRoleARN, s.ExecutionRoleARN = found[0], found[1]
	}
	return out
}

func containerService(region, cluster string, s ecstypes.Service) inventory.ContainerService {
	out := inventory.ContainerService{
		Region: region, ARN: str(s.ServiceArn), Name: str(s.ServiceName), ClusterARN: cluster,
		TaskDefinitionARN: str(s.TaskDefinition), LaunchType: string(s.LaunchType), RunningCount: s.RunningCount,
	}
	if n := s.NetworkConfiguration; n != nil && n.AwsvpcConfiguration != nil {
		v := n.AwsvpcConfiguration
		out.SubnetIDs, out.SecurityGroupIDs = v.Subnets, v.SecurityGroups
		out.AssignPublicIP = v.AssignPublicIp == ecstypes.AssignPublicIpEnabled
	}
	for _, b := range s.LoadBalancers {
		if arn := awssdk.ToString(b.TargetGroupArn); arn != "" {
			out.TargetGroupARNs = append(out.TargetGroupARNs, arn)
		}
	}
	return out
}
