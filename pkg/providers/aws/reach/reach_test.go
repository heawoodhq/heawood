// These cases are ported from the .NET reachability tests.
package reach

import (
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

const (
	account = "111122223333"
	app     = "arn:aws:ec2:us-east-1:111122223333:instance/i-1"
	lbARN   = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/1"
)

func p(v int32) *int32 { return &v }

func allow(rule int32, protocol string, from, to *int32, egress bool) inventory.ACLEntry {
	return inventory.ACLEntry{RuleNumber: rule, Action: "allow", Protocol: protocol, CIDR: "0.0.0.0/0", FromPort: from, ToPort: to, Egress: egress}
}

func allowAll() []inventory.ACLEntry {
	return []inventory.ACLEntry{allow(100, "-1", nil, nil, false), allow(100, "-1", nil, nil, true)}
}

func tcp(port int32, cidr string) inventory.SecurityGroupRule {
	return inventory.SecurityGroupRule{Protocol: "tcp", FromPort: p(port), ToPort: p(port), CIDR: cidr}
}

var anything = inventory.SecurityGroupRule{Protocol: "-1", CIDR: "0.0.0.0/0"}

// network is one VPC, one subnet and one instance, to vary a thing at a time.
func network(change ...func(*Input)) Input {
	in := Input{
		Account: account,
		Network: inventory.Network{
			Subnets: []inventory.Subnet{{Region: "us-east-1", ID: "subnet-1", VPCID: "vpc-1", CIDRBlock: "10.0.1.0/24"}},
			RouteTables: []inventory.RouteTable{{ID: "rtb-1", VPCID: "vpc-1", SubnetIDs: []string{"subnet-1"}, Routes: []inventory.Route{
				{DestinationCIDR: "10.0.0.0/16", TargetType: "local"},
				{DestinationCIDR: "0.0.0.0/0", TargetType: "igw", TargetID: "igw-1", State: "active"},
			}}},
			NetworkACLs:    []inventory.NetworkACL{{ID: "acl-1", SubnetIDs: []string{"subnet-1"}, Entries: allowAll()}},
			SecurityGroups: []inventory.SecurityGroup{{ID: "sg-1", Ingress: []inventory.SecurityGroupRule{tcp(22, "0.0.0.0/0")}}},
		},
		Compute: inventory.Compute{Instances: []inventory.Instance{{
			Region: "us-east-1", ID: "i-1", State: "running", SubnetID: "subnet-1", PublicIP: "198.51.100.10", SecurityGroupIDs: []string{"sg-1"},
		}}},
	}
	for _, c := range change {
		c(&in)
	}
	return in
}

func find(in Input, from, to string) (Link, bool) {
	for _, l := range Links(in) {
		if l.From == from && l.To == to {
			return l, true
		}
	}
	return Link{}, false
}

func ingress(rules ...inventory.SecurityGroupRule) func(*Input) {
	return func(in *Input) { in.Network.SecurityGroups[0].Ingress = rules }
}

func acl(entries ...inventory.ACLEntry) func(*Input) {
	return func(in *Input) { in.Network.NetworkACLs[0].Entries = entries }
}

func ipv6Only(in *Input) {
	in.Compute.Instances[0].PublicIP = ""
	in.Network.NetworkInterfaces = []inventory.NetworkInterface{{ID: "eni-6", SubnetID: "subnet-1", InstanceID: "i-1", IPv6Addresses: []string{"2600:1f18::1"}, SecurityGroupIDs: []string{"sg-1"}}}
}

func TestDirect(t *testing.T) {
	deny := inventory.ACLEntry{RuleNumber: 90, Action: "deny", Protocol: "6", CIDR: "0.0.0.0/0", FromPort: p(22), ToPort: p(22)}
	late := deny
	late.RuleNumber = 110
	route := func(r inventory.Route) func(*Input) {
		return func(in *Input) { in.Network.RouteTables[0].Routes = []inventory.Route{r} }
	}
	cases := []struct {
		name   string
		change []func(*Input)
		ports  string // empty when not reachable
	}{
		{"open ssh", nil, "22/tcp"},
		{"no public address", []func(*Input){func(in *Input) { in.Compute.Instances[0].PublicIP = "" }}, ""},
		{"a NAT route is not inbound", []func(*Input){route(inventory.Route{DestinationCIDR: "0.0.0.0/0", TargetType: "nat"})}, ""},
		{"no default route", []func(*Input){route(inventory.Route{DestinationCIDR: "10.0.0.0/16", TargetType: "local"})}, ""},
		{"the main table applies", []func(*Input){func(in *Input) {
			in.Network.RouteTables[0].IsMain, in.Network.RouteTables[0].SubnetIDs = true, nil
		}}, "22/tcp"},
		{"stopped", []func(*Input){func(in *Input) { in.Compute.Instances[0].State = "stopped" }}, ""},
		{"narrow source", []func(*Input){ingress(tcp(22, "10.0.0.0/8"))}, ""},
		{"ACL deny before allow", []func(*Input){acl(append(allowAll(), deny)...)}, ""},
		{"ACL deny after allow", []func(*Input){acl(append(allowAll(), late)...)}, "22/tcp"},
		{"ACL and group intersect", []func(*Input){acl(allow(100, "6", p(443), p(443), false), allowAll()[1]), ingress(anything)}, "443/tcp"},
		{"all traffic", []func(*Input){ingress(anything)}, "all tcp ports and all udp ports"},
		{"groups union", []func(*Input){func(in *Input) {
			in.Network.SecurityGroups = append(in.Network.SecurityGroups, inventory.SecurityGroup{ID: "sg-2", Ingress: []inventory.SecurityGroupRule{tcp(443, "0.0.0.0/0")}})
			in.Compute.Instances[0].SecurityGroupIDs = []string{"sg-1", "sg-2"}
		}}, "22, 443/tcp"},
		{"IPv6 only", []func(*Input){ipv6Only,
			ingress(inventory.SecurityGroupRule{Protocol: "tcp", FromPort: p(22), ToPort: p(22), IPv6CIDR: "::/0"}),
			acl(inventory.ACLEntry{RuleNumber: 100, Action: "allow", Protocol: "-1", IPv6CIDR: "::/0"}),
			func(in *Input) {
				in.Network.RouteTables[0].Routes = append(in.Network.RouteTables[0].Routes, inventory.Route{DestinationIPv6CIDR: "::/0", TargetType: "igw", TargetID: "igw-1"})
			}}, "22/tcp"},
		{"egress-only gateway", []func(*Input){ipv6Only, route(inventory.Route{DestinationIPv6CIDR: "::/0", TargetType: "eigw"})}, ""},
		{"address on a second interface", []func(*Input){func(in *Input) {
			in.Compute.Instances[0].PublicIP = ""
			eni := inventory.NetworkInterface{ID: "eni-a", SubnetID: "subnet-1", InstanceID: "i-1", SecurityGroupIDs: []string{"sg-1"}}
			second := eni
			second.ID, second.PublicIP = "eni-b", "203.0.113.9"
			in.Network.NetworkInterfaces = []inventory.NetworkInterface{eni, second}
		}}, "22/tcp"},
	}
	for _, c := range cases {
		l, ok := find(network(c.change...), Internet, app)
		if ok != (c.ports != "") || l.Ports != c.ports {
			t.Errorf("%s: %v %q, want %q", c.name, ok, l.Ports, c.ports)
		}
	}
}

func TestLinkSaysWhatItPasses(t *testing.T) {
	l, _ := find(network(), Internet, app)
	if want := []string{"igw-1", "rtb-1", "acl-1", "sg-1"}; !slices.Equal(l.Through, want) || l.RepliesMayBeBlocked {
		t.Errorf("%+v", l)
	}
	l, _ = find(network(acl(allow(100, "-1", nil, nil, false), allow(100, "6", p(443), p(443), true))), Internet, app)
	if l.Ports != "22/tcp" || !l.RepliesMayBeBlocked {
		t.Errorf("blocked replies: %+v", l)
	}
}

// balanced puts the instance, with no public address, behind a load balancer.
func balanced(scheme, lbType string, lbGroup bool, rule inventory.SecurityGroupRule) Input {
	return network(ingress(rule), func(in *Input) {
		in.Compute.Instances[0].PublicIP = ""
		lb := inventory.LoadBalancer{
			Region: "us-east-1", ARN: lbARN, Name: "web", Type: lbType, Scheme: scheme, SubnetIDs: []string{"subnet-1"},
			Listeners: []inventory.Listener{{Protocol: "HTTP", Port: 80, DefaultActions: []inventory.Action{{Type: "forward", TargetGroupARNs: []string{"tg-1"}}}}},
		}
		if lbGroup {
			lb.SecurityGroupIDs = []string{"sg-lb"}
			in.Network.SecurityGroups = append(in.Network.SecurityGroups, inventory.SecurityGroup{ID: "sg-lb", Ingress: []inventory.SecurityGroupRule{tcp(80, "0.0.0.0/0")}})
		}
		in.Network.LoadBalancers = []inventory.LoadBalancer{lb}
		in.Network.TargetGroups = []inventory.TargetGroup{{Region: "us-east-1", ARN: "tg-1", Port: 8080, TargetType: "instance", Targets: []inventory.Target{{ID: "i-1", Port: 8080}}}}
	})
}

func fromLB() inventory.SecurityGroupRule {
	return inventory.SecurityGroupRule{Protocol: "tcp", FromPort: p(8080), ToPort: p(8080), GroupID: "sg-lb"}
}

func TestLoadBalancer(t *testing.T) {
	other := fromLB()
	other.GroupID = "sg-other"
	cases := []struct {
		name    string
		in      Input
		exposed bool
	}{
		{"internet-facing", balanced("internet-facing", "application", true, fromLB()), true},
		{"internal", balanced("internal", "application", true, fromLB()), false},
		{"target closed to the balancer", balanced("internet-facing", "application", true, other), false},
		{"target open to its subnets", balanced("internet-facing", "application", true, tcp(8080, "10.0.0.0/16")), true},
		{"NLB without groups, subnet rule", balanced("internet-facing", "network", false, tcp(8080, "10.0.0.0/16")), false},
		{"NLB without groups, open rule", balanced("internet-facing", "network", false, tcp(8080, "0.0.0.0/0")), true},
	}
	for _, c := range cases {
		l, ok := find(c.in, lbARN, app)
		_, outside := find(c.in, Internet, lbARN)
		if ok != c.exposed || outside != c.exposed || (ok && l.Ports != "8080/tcp") {
			t.Errorf("%s: %v %v %+v", c.name, ok, outside, l)
		}
	}
	redirect := balanced("internet-facing", "application", true, fromLB())
	redirect.Network.LoadBalancers[0].Listeners[0].DefaultActions[0] = inventory.Action{Type: "redirect"}
	if _, ok := find(redirect, lbARN, app); ok {
		t.Error("a redirect forwards nothing")
	}
}

func TestIPTargets(t *testing.T) {
	ip := func(instance, address string, services ...inventory.ContainerService) Input {
		in := balanced("internet-facing", "application", true, fromLB())
		in.Network.TargetGroups[0].TargetType, in.Network.TargetGroups[0].VPCID = "ip", "vpc-1"
		in.Network.TargetGroups[0].Targets = []inventory.Target{{ID: address, Port: 8080}}
		in.Network.NetworkInterfaces = []inventory.NetworkInterface{{Region: "us-east-1", ID: "eni-task", SubnetID: "subnet-1", VPCID: "vpc-1", PrivateIP: "10.0.1.50", InstanceID: instance, SecurityGroupIDs: []string{"sg-1"}}}
		in.Compute.Services = services
		return in
	}
	const eni = "arn:aws:ec2:us-east-1:111122223333:network-interface/eni-task"
	const service = "arn:aws:ecs:us-east-1:111122223333:service/c/s"
	for name, c := range map[string]struct {
		in Input
		to string
	}{
		"bare interface":   {ip("", "10.0.1.50"), eni},
		"instance's":       {ip("i-1", "10.0.1.50"), app},
		"a service's task": {ip("", "10.0.1.50", inventory.ContainerService{ARN: service, TargetGroupARNs: []string{"tg-1"}}), service},
	} {
		if _, ok := find(c.in, lbARN, c.to); !ok {
			t.Errorf("%s: %+v", name, Links(c.in))
		}
	}
	for _, l := range Links(ip("", "192.168.9.9")) {
		if l.From == lbARN {
			t.Errorf("an address outside the inventory was followed: %+v", l)
		}
	}
}

func TestDatabases(t *testing.T) {
	const db = "arn:aws:rds:us-east-1:111122223333:db:orders"
	with := func(public bool, rule inventory.SecurityGroupRule) Input {
		return network(func(in *Input) {
			in.Network.SecurityGroups = append(in.Network.SecurityGroups, inventory.SecurityGroup{ID: "sg-db", Ingress: []inventory.SecurityGroupRule{rule}})
			in.Data.Databases = []inventory.Database{{ARN: db, Port: 5432, PubliclyAccessible: public, SubnetIDs: []string{"subnet-1"}, SecurityGroupIDs: []string{"sg-db"}}}
		})
	}
	fromApp := inventory.SecurityGroupRule{Protocol: "tcp", FromPort: p(5432), ToPort: p(5432), GroupID: "sg-1"}
	if _, ok := find(with(false, fromApp), app, db); !ok {
		t.Error("the instance can't reach the database its group admits")
	}
	if _, ok := find(with(false, anything), Internet, db); ok {
		t.Error("a private database is reachable")
	}
	if l, ok := find(with(true, anything), Internet, db); !ok || l.Ports != "5432/tcp" {
		t.Errorf("public database: %v %+v", ok, l)
	}
}

func TestFunctionURLs(t *testing.T) {
	const fn = "arn:aws:lambda:us-east-1:111122223333:function:api"
	with := func(auth, condition string) Input {
		return Input{Compute: inventory.Compute{Functions: []inventory.Function{{ARN: fn, URLs: []inventory.FunctionURL{{AuthType: auth}},
			Policy: `{"Statement":{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl"` + condition + `}}`}}}}
	}
	own := `,"Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}`
	org := `,"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}`
	for name, c := range map[string]struct {
		in   Input
		open bool
	}{
		"open": {with("NONE", ""), true}, "Lambda's own condition": {with("NONE", own), true},
		"one organisation": {with("NONE", org), false}, "IAM auth": {with("AWS_IAM", ""), false},
	} {
		if _, ok := find(c.in, Internet, fn); ok != c.open {
			t.Errorf("%s: %v", name, ok)
		}
	}
}

func TestPortsAndCIDRs(t *testing.T) {
	a := PortRange(20, 30).Union(PortRange(31, 40)).Union(PortRange(443, 443))
	for got, want := range map[string]string{
		a.String():                                 "20-40, 443",
		a.Intersect(PortRange(25, 100)).String():   "25-40",
		a.Except(PortRange(22, 22)).String():       "20-21, 23-40, 443",
		AllPorts.String():                          "all",
		PortRange(0, 10).Except(AllPorts).String(): "",
	} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if !a.Contains(443) || a.Contains(41) {
		t.Error("contains")
	}
	if !Contains("10.0.0.0/16", "10.0.1.0/24") || Contains("10.0.0.0/16", "10.1.0.0/24") || Contains("10.0.1.0/24", "10.0.0.0/16") || !Contains("0.0.0.0/0", "10.1.0.0/24") || Contains("", "10.0.0.0/8") {
		t.Error("CIDR containment")
	}
}

func TestAnywhere(t *testing.T) {
	for cidr, want := range map[string]bool{
		"0.0.0.0/0": true, "0.0.0.0/1": true, "128.0.0.0/1": true, "52.0.0.0/8": true, "::/0": true, "2000::/3": true,
		"10.0.0.0/8": false, "172.16.0.0/12": false, "192.168.0.0/16": false, "203.0.113.7/32": false, "52.95.0.0/16": false,
		"fd00::/8": false, "2001:db8::/32": false, "": false,
	} {
		if Anywhere(cidr) != want {
			t.Error(cidr, !want)
		}
	}
}
