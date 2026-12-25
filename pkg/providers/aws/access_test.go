package aws

import (
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

const bucketARN = "arn:aws:s3:::data"

func kinds(g *graph.Graph, from, to graph.NodeID) []graph.EdgeKind {
	var out []graph.EdgeKind
	for _, e := range g.Out(from) {
		if e.To == to {
			out = append(out, e.Kind)
		}
	}
	return out
}

func TestInternetToComputeToData(t *testing.T) {
	const profile = "arn:aws:iam::111111111111:instance-profile/web"
	port := int32(443)
	g, err := fake().build(snapshot{
		IAM: inventory.IAM{Roles: []inventory.Role{{ARN: roleARN, Name: "web", InstanceProfileARNs: []string{profile},
			// Permission on one prefix is still permission to read the bucket's data.
			InlinePolicies: inline(`{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/reports/*"}}`)}}},
		Compute: inventory.Compute{Instances: []inventory.Instance{{Region: "eu-west-1", ID: "i-1", State: "running", SubnetID: "s", PublicIP: "198.51.100.1", SecurityGroupIDs: []string{"sg"}, InstanceProfileARN: profile}}},
		Network: inventory.Network{
			Subnets:        []inventory.Subnet{{ID: "s", VPCID: "v"}},
			RouteTables:    []inventory.RouteTable{{ID: "r", VPCID: "v", IsMain: true, Routes: []inventory.Route{{DestinationCIDR: "0.0.0.0/0", TargetType: "igw", TargetID: "igw"}}}},
			SecurityGroups: []inventory.SecurityGroup{{ID: "sg", Ingress: []inventory.SecurityGroupRule{{Protocol: "tcp", FromPort: &port, ToPort: &port, CIDR: "0.0.0.0/0"}}}},
		},
		Data: inventory.Data{Buckets: []inventory.Bucket{{Name: "data", ARN: bucketARN}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []graph.NodeID{graph.Internet, "arn:aws:ec2:eu-west-1:111111111111:instance/i-1", roleARN, bucketARN}
	if got := path(t, g, graph.Internet, bucketARN); !slices.Equal(got, want) {
		t.Errorf("path %v", got)
	}
	if got := kinds(g, roleARN, bucketARN); !slices.Equal(got, []graph.EdgeKind{graph.EdgeCanRead}) {
		t.Errorf("access %v", got)
	}
}

func TestPublicBuckets(t *testing.T) {
	policy := `{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`
	on := &inventory.PublicAccessBlock{IgnorePublicACLs: true, RestrictPublicBuckets: true}
	for name, c := range map[string]struct {
		data inventory.Data
		want []graph.EdgeKind
	}{
		"policy":          {inventory.Data{Buckets: []inventory.Bucket{{ARN: bucketARN, Policy: policy}}}, []graph.EdgeKind{graph.EdgeCanRead}},
		"ACL":             {inventory.Data{Buckets: []inventory.Bucket{{ARN: bucketARN, PublicACL: []string{"WRITE"}}}}, []graph.EdgeKind{graph.EdgeCanWrite}},
		"bucket's block":  {inventory.Data{Buckets: []inventory.Bucket{{ARN: bucketARN, Policy: policy, PublicACL: []string{"READ"}, PublicAccessBlock: on}}}, nil},
		"account's block": {inventory.Data{Buckets: []inventory.Bucket{{ARN: bucketARN, Policy: policy}}, AccountPublicAccessBlock: on}, nil},
	} {
		g, err := fake().build(snapshot{Data: c.data})
		if err != nil {
			t.Fatal(err)
		}
		if got := kinds(g, graph.Internet, bucketARN); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}
