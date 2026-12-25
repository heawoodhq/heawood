package collect

import (
	"cmp"
	"context"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"slices"
	"strings"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// Network reads the network configuration of the given regions. A call that
// fails is reported as a limitation and the rest carry on; the error is non-nil
// only if ctx is done.
func (c *Collector) Network(ctx context.Context, regions []string) (inventory.Network, []cloud.Limitation, error) {
	limit := c.Concurrency
	if limit <= 0 {
		limit = 4
	}
	var (
		wg    sync.WaitGroup
		slots = make(chan struct{}, limit)
		parts = make([]inventory.Network, len(regions))
		lim   limitations
	)
	for i, region := range regions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			parts[i] = c.regionNetwork(ctx, region, &lim)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return inventory.Network{}, nil, err
	}

	var n inventory.Network
	for _, p := range parts {
		n.VPCs = append(n.VPCs, p.VPCs...)
		n.Subnets = append(n.Subnets, p.Subnets...)
		n.RouteTables = append(n.RouteTables, p.RouteTables...)
		n.InternetGateways = append(n.InternetGateways, p.InternetGateways...)
		n.EgressOnlyInternetGateways = append(n.EgressOnlyInternetGateways, p.EgressOnlyInternetGateways...)
		n.NATGateways = append(n.NATGateways, p.NATGateways...)
		n.SecurityGroups = append(n.SecurityGroups, p.SecurityGroups...)
		n.NetworkACLs = append(n.NetworkACLs, p.NetworkACLs...)
		n.NetworkInterfaces = append(n.NetworkInterfaces, p.NetworkInterfaces...)
		n.LoadBalancers = append(n.LoadBalancers, p.LoadBalancers...)
		n.TargetGroups = append(n.TargetGroups, p.TargetGroups...)
	}
	sortNetwork(&n)
	slices.SortFunc(lim.list, func(a, b cloud.Limitation) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.Operation, b.Operation))
	})
	return n, lim.list, nil
}

// regionNetwork reads one region. Each read fills its own field, so they can run
// at the same time.
func (c *Collector) regionNetwork(ctx context.Context, region string, lim *limitations) inventory.Network {
	var n inventory.Network
	api := c.EC2(region)
	var wg sync.WaitGroup
	read := func(operation string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil {
				lim.add(region, operation, err)
			}
		}()
	}

	read("ec2:DescribeVpcs", func() error {
		return pages(ctx, ec2.NewDescribeVpcsPaginator(api, &ec2.DescribeVpcsInput{}), func(out *ec2.DescribeVpcsOutput) {
			for _, v := range out.Vpcs {
				n.VPCs = append(n.VPCs, vpc(region, v))
			}
		})
	})
	read("ec2:DescribeSubnets", func() error {
		return pages(ctx, ec2.NewDescribeSubnetsPaginator(api, &ec2.DescribeSubnetsInput{}), func(out *ec2.DescribeSubnetsOutput) {
			for _, s := range out.Subnets {
				n.Subnets = append(n.Subnets, subnet(region, s))
			}
		})
	})
	read("ec2:DescribeRouteTables", func() error {
		return pages(ctx, ec2.NewDescribeRouteTablesPaginator(api, &ec2.DescribeRouteTablesInput{}), func(out *ec2.DescribeRouteTablesOutput) {
			for _, t := range out.RouteTables {
				n.RouteTables = append(n.RouteTables, routeTable(region, t))
			}
		})
	})
	read("ec2:DescribeInternetGateways", func() error {
		return pages(ctx, ec2.NewDescribeInternetGatewaysPaginator(api, &ec2.DescribeInternetGatewaysInput{}), func(out *ec2.DescribeInternetGatewaysOutput) {
			for _, g := range out.InternetGateways {
				n.InternetGateways = append(n.InternetGateways, gateway(region, g.InternetGatewayId, g.Attachments))
			}
		})
	})
	read("ec2:DescribeEgressOnlyInternetGateways", func() error {
		return pages(ctx, ec2.NewDescribeEgressOnlyInternetGatewaysPaginator(api, &ec2.DescribeEgressOnlyInternetGatewaysInput{}), func(out *ec2.DescribeEgressOnlyInternetGatewaysOutput) {
			for _, g := range out.EgressOnlyInternetGateways {
				n.EgressOnlyInternetGateways = append(n.EgressOnlyInternetGateways, gateway(region, g.EgressOnlyInternetGatewayId, g.Attachments))
			}
		})
	})
	read("ec2:DescribeNatGateways", func() error {
		return pages(ctx, ec2.NewDescribeNatGatewaysPaginator(api, &ec2.DescribeNatGatewaysInput{}), func(out *ec2.DescribeNatGatewaysOutput) {
			for _, g := range out.NatGateways {
				n.NATGateways = append(n.NATGateways, natGateway(region, g))
			}
		})
	})
	read("ec2:DescribeSecurityGroups", func() error {
		return pages(ctx, ec2.NewDescribeSecurityGroupsPaginator(api, &ec2.DescribeSecurityGroupsInput{}), func(out *ec2.DescribeSecurityGroupsOutput) {
			for _, g := range out.SecurityGroups {
				n.SecurityGroups = append(n.SecurityGroups, securityGroup(region, g))
			}
		})
	})
	read("ec2:DescribeNetworkAcls", func() error {
		return pages(ctx, ec2.NewDescribeNetworkAclsPaginator(api, &ec2.DescribeNetworkAclsInput{}), func(out *ec2.DescribeNetworkAclsOutput) {
			for _, a := range out.NetworkAcls {
				n.NetworkACLs = append(n.NetworkACLs, networkACL(region, a))
			}
		})
	})
	read("ec2:DescribeNetworkInterfaces", func() error {
		return pages(ctx, ec2.NewDescribeNetworkInterfacesPaginator(api, &ec2.DescribeNetworkInterfacesInput{}), func(out *ec2.DescribeNetworkInterfacesOutput) {
			for _, i := range out.NetworkInterfaces {
				n.NetworkInterfaces = append(n.NetworkInterfaces, networkInterface(region, i))
			}
		})
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		n.LoadBalancers, n.TargetGroups = c.loadBalancers(ctx, region, lim)
	}()
	wg.Wait()
	return n
}

func sortNetwork(n *inventory.Network) {
	by(n.VPCs, func(v inventory.VPC) (string, string) { return v.Region, v.ID })
	by(n.Subnets, func(v inventory.Subnet) (string, string) { return v.Region, v.ID })
	by(n.RouteTables, func(v inventory.RouteTable) (string, string) { return v.Region, v.ID })
	by(n.InternetGateways, func(v inventory.Gateway) (string, string) { return v.Region, v.ID })
	by(n.EgressOnlyInternetGateways, func(v inventory.Gateway) (string, string) { return v.Region, v.ID })
	by(n.NATGateways, func(v inventory.NATGateway) (string, string) { return v.Region, v.ID })
	by(n.SecurityGroups, func(v inventory.SecurityGroup) (string, string) { return v.Region, v.ID })
	by(n.NetworkACLs, func(v inventory.NetworkACL) (string, string) { return v.Region, v.ID })
	by(n.NetworkInterfaces, func(v inventory.NetworkInterface) (string, string) { return v.Region, v.ID })
	by(n.LoadBalancers, func(v inventory.LoadBalancer) (string, string) { return v.Region, v.ARN })
	by(n.TargetGroups, func(v inventory.TargetGroup) (string, string) { return v.Region, v.ARN })
}

// by sorts by region and then ID, so that two reads of the same account match.
func by[T any](s []T, key func(T) (string, string)) {
	slices.SortFunc(s, func(a, b T) int {
		ar, ai := key(a)
		br, bi := key(b)
		return cmp.Or(cmp.Compare(ar, br), cmp.Compare(ai, bi))
	})
}

var str = awssdk.ToString

func tags(in []ec2types.Tag) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, t := range in {
		if t.Key != nil {
			out[*t.Key] = str(t.Value)
		}
	}
	return out
}

func vpc(region string, v ec2types.Vpc) inventory.VPC {
	out := inventory.VPC{Region: region, ID: str(v.VpcId), IsDefault: awssdk.ToBool(v.IsDefault), Tags: tags(v.Tags)}
	for _, a := range v.CidrBlockAssociationSet {
		if a.CidrBlockState == nil || a.CidrBlockState.State == ec2types.VpcCidrBlockStateCodeAssociated {
			out.CIDRBlocks = append(out.CIDRBlocks, str(a.CidrBlock))
		}
	}
	if len(v.CidrBlockAssociationSet) == 0 && v.CidrBlock != nil {
		out.CIDRBlocks = []string{*v.CidrBlock}
	}
	for _, a := range v.Ipv6CidrBlockAssociationSet {
		if a.Ipv6CidrBlockState == nil || a.Ipv6CidrBlockState.State == ec2types.VpcCidrBlockStateCodeAssociated {
			out.IPv6CIDRBlocks = append(out.IPv6CIDRBlocks, str(a.Ipv6CidrBlock))
		}
	}
	return out
}

func subnet(region string, s ec2types.Subnet) inventory.Subnet {
	out := inventory.Subnet{
		Region: region, ID: str(s.SubnetId), VPCID: str(s.VpcId),
		AvailabilityZone: str(s.AvailabilityZone), CIDRBlock: str(s.CidrBlock),
		MapPublicIPOnLaunch:         awssdk.ToBool(s.MapPublicIpOnLaunch),
		AssignIPv6AddressOnCreation: awssdk.ToBool(s.AssignIpv6AddressOnCreation),
		Tags:                        tags(s.Tags),
	}
	for _, a := range s.Ipv6CidrBlockAssociationSet {
		if a.Ipv6CidrBlockState == nil || a.Ipv6CidrBlockState.State == ec2types.SubnetCidrBlockStateCodeAssociated {
			out.IPv6CIDRBlocks = append(out.IPv6CIDRBlocks, str(a.Ipv6CidrBlock))
		}
	}
	return out
}

func routeTable(region string, t ec2types.RouteTable) inventory.RouteTable {
	out := inventory.RouteTable{Region: region, ID: str(t.RouteTableId), VPCID: str(t.VpcId)}
	for _, a := range t.Associations {
		if awssdk.ToBool(a.Main) {
			out.IsMain = true
		}
		if a.SubnetId != nil {
			out.SubnetIDs = append(out.SubnetIDs, *a.SubnetId)
		}
	}
	for _, r := range t.Routes {
		kind, id := routeTarget(r)
		out.Routes = append(out.Routes, inventory.Route{
			DestinationCIDR:         str(r.DestinationCidrBlock),
			DestinationIPv6CIDR:     str(r.DestinationIpv6CidrBlock),
			DestinationPrefixListID: str(r.DestinationPrefixListId),
			TargetType:              kind,
			TargetID:                id,
			State:                   string(r.State),
		})
	}
	return out
}

func routeTarget(r ec2types.Route) (kind, id string) {
	gw := str(r.GatewayId)
	switch {
	case gw == "local":
		return inventory.TargetLocal, gw
	case strings.HasPrefix(gw, "igw-"):
		return inventory.TargetInternetGateway, gw
	case strings.HasPrefix(gw, "vgw-"):
		return inventory.TargetVirtualGateway, gw
	case strings.HasPrefix(gw, "vpce-"):
		return inventory.TargetVPCEndpoint, gw
	case r.EgressOnlyInternetGatewayId != nil:
		return inventory.TargetEgressOnly, *r.EgressOnlyInternetGatewayId
	case r.NatGatewayId != nil:
		return inventory.TargetNATGateway, *r.NatGatewayId
	case r.TransitGatewayId != nil:
		return inventory.TargetTransitGateway, *r.TransitGatewayId
	case r.VpcPeeringConnectionId != nil:
		return inventory.TargetPeering, *r.VpcPeeringConnectionId
	// A route to an instance also names its interface.
	case r.InstanceId != nil:
		return inventory.TargetInstance, *r.InstanceId
	case r.NetworkInterfaceId != nil:
		return inventory.TargetNetworkInterface, *r.NetworkInterfaceId
	}
	return inventory.TargetOther, gw
}

func gateway(region string, id *string, attachments []ec2types.InternetGatewayAttachment) inventory.Gateway {
	out := inventory.Gateway{Region: region, ID: str(id)}
	for _, a := range attachments {
		out.VPCIDs = append(out.VPCIDs, str(a.VpcId))
	}
	return out
}

func natGateway(region string, g ec2types.NatGateway) inventory.NATGateway {
	out := inventory.NATGateway{
		Region: region, ID: str(g.NatGatewayId), VPCID: str(g.VpcId), SubnetID: str(g.SubnetId),
		State: string(g.State), ConnectivityType: string(g.ConnectivityType),
	}
	for _, a := range g.NatGatewayAddresses {
		if a.PublicIp != nil {
			out.PublicIPs = append(out.PublicIPs, *a.PublicIp)
		}
	}
	return out
}

func securityGroup(region string, g ec2types.SecurityGroup) inventory.SecurityGroup {
	return inventory.SecurityGroup{
		Region: region, ID: str(g.GroupId), Name: str(g.GroupName), VPCID: str(g.VpcId),
		Ingress: rules(g.IpPermissions), Egress: rules(g.IpPermissionsEgress), Tags: tags(g.Tags),
	}
}

// rules splits AWS's grouped permissions into one rule per source.
func rules(permissions []ec2types.IpPermission) []inventory.SecurityGroupRule {
	var out []inventory.SecurityGroupRule
	for _, p := range permissions {
		rule := inventory.SecurityGroupRule{Protocol: cmp.Or(str(p.IpProtocol), "-1"), FromPort: p.FromPort, ToPort: p.ToPort}
		add := func(set func(*inventory.SecurityGroupRule)) {
			r := rule
			set(&r)
			out = append(out, r)
		}
		for _, x := range p.IpRanges {
			add(func(r *inventory.SecurityGroupRule) { r.CIDR = str(x.CidrIp) })
		}
		for _, x := range p.Ipv6Ranges {
			add(func(r *inventory.SecurityGroupRule) { r.IPv6CIDR = str(x.CidrIpv6) })
		}
		for _, x := range p.PrefixListIds {
			add(func(r *inventory.SecurityGroupRule) { r.PrefixListID = str(x.PrefixListId) })
		}
		for _, x := range p.UserIdGroupPairs {
			add(func(r *inventory.SecurityGroupRule) { r.GroupID = str(x.GroupId) })
		}
	}
	return out
}

func networkACL(region string, a ec2types.NetworkAcl) inventory.NetworkACL {
	out := inventory.NetworkACL{Region: region, ID: str(a.NetworkAclId), VPCID: str(a.VpcId), IsDefault: awssdk.ToBool(a.IsDefault)}
	for _, x := range a.Associations {
		if x.SubnetId != nil {
			out.SubnetIDs = append(out.SubnetIDs, *x.SubnetId)
		}
	}
	for _, e := range a.Entries {
		entry := inventory.ACLEntry{
			RuleNumber: awssdk.ToInt32(e.RuleNumber), Egress: awssdk.ToBool(e.Egress),
			Action: cmp.Or(string(e.RuleAction), "deny"), Protocol: cmp.Or(str(e.Protocol), "-1"),
			CIDR: str(e.CidrBlock), IPv6CIDR: str(e.Ipv6CidrBlock),
		}
		if e.PortRange != nil {
			entry.FromPort, entry.ToPort = e.PortRange.From, e.PortRange.To
		}
		out.Entries = append(out.Entries, entry)
	}
	slices.SortStableFunc(out.Entries, func(a, b inventory.ACLEntry) int { return cmp.Compare(a.RuleNumber, b.RuleNumber) })
	return out
}

func networkInterface(region string, i ec2types.NetworkInterface) inventory.NetworkInterface {
	out := inventory.NetworkInterface{
		Region: region, ID: str(i.NetworkInterfaceId), Type: string(i.InterfaceType),
		VPCID: str(i.VpcId), SubnetID: str(i.SubnetId), PrivateIP: str(i.PrivateIpAddress),
		RequesterID: str(i.RequesterId),
	}
	if i.Association != nil {
		out.PublicIP = str(i.Association.PublicIp)
	}
	if i.Attachment != nil {
		out.InstanceID = str(i.Attachment.InstanceId)
	}
	for _, a := range i.Ipv6Addresses {
		out.IPv6Addresses = append(out.IPv6Addresses, str(a.Ipv6Address))
	}
	for _, g := range i.Groups {
		out.SecurityGroupIDs = append(out.SecurityGroupIDs, str(g.GroupId))
	}
	return out
}
