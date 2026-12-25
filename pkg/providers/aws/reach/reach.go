// Package reach works out, from configuration alone, what the internet can
// connect to and what workloads can connect to. It reads no network traffic.
package reach

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/providers/aws/iam"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// Internet is the source of a link from outside.
const Internet = "internet"

// Link says that From can open a connection to To.
type Link struct {
	From, To string // ARNs, or Internet
	// Ports is such as "22/tcp" or "all tcp ports".
	Ports string
	// Through lists what the connection passes: gateway, ACL, security groups.
	Through []string
	// RepliesMayBeBlocked means the network ACL doesn't let replies out.
	RepliesMayBeBlocked bool
}

// Input is what reachability needs of an account.
type Input struct {
	Account string
	Network inventory.Network
	Compute inventory.Compute
	Data    inventory.Data
}

type index struct {
	in      Input
	subnets map[string]inventory.Subnet
	groups  map[string]inventory.SecurityGroup
	tables  map[string]inventory.RouteTable // by subnet
	main    map[string]inventory.RouteTable // by VPC
	acls    map[string]inventory.NetworkACL // by subnet
}

func newIndex(in Input) *index {
	x := &index{
		in: in, subnets: map[string]inventory.Subnet{}, groups: map[string]inventory.SecurityGroup{},
		tables: map[string]inventory.RouteTable{}, main: map[string]inventory.RouteTable{}, acls: map[string]inventory.NetworkACL{},
	}
	for _, s := range in.Network.Subnets {
		x.subnets[s.ID] = s
	}
	for _, g := range in.Network.SecurityGroups {
		x.groups[g.ID] = g
	}
	for _, t := range in.Network.RouteTables {
		if t.IsMain {
			x.main[t.VPCID] = t
		}
		for _, s := range t.SubnetIDs {
			x.tables[s] = t
		}
	}
	for _, a := range in.Network.NetworkACLs {
		for _, s := range a.SubnetIDs {
			x.acls[s] = a
		}
	}
	return x
}

// InstanceARN returns the ARN of an instance.
func InstanceARN(account string, i inventory.Instance) string {
	return ec2ARN(i.Region, account, "instance", i.ID)
}

func ec2ARN(region, account, kind, id string) string {
	return "arn:aws:ec2:" + region + ":" + account + ":" + kind + "/" + id
}

// Links returns every connection found, in a stable order with one link for
// each source and destination.
func Links(in Input) []Link {
	x := newIndex(in)
	var links []Link
	links = append(links, x.instances()...)
	links = append(links, x.services()...)
	links = append(links, x.databases()...)
	links = append(links, x.loadBalancers()...)
	links = append(links, x.functionURLs()...)
	links = append(links, x.toDatabases()...)
	return merge(links)
}

// merge joins links between the same two things.
func merge(links []Link) []Link {
	slices.SortStableFunc(links, func(a, b Link) int { return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To)) })
	var out []Link
	for _, l := range links {
		if n := len(out); n > 0 && out[n-1].From == l.From && out[n-1].To == l.To {
			last := &out[n-1]
			if !slices.Contains(strings.Split(last.Ports, " and "), l.Ports) {
				last.Ports += " and " + l.Ports
			}
			for _, t := range l.Through {
				if !slices.Contains(last.Through, t) {
					last.Through = append(last.Through, t)
				}
			}
			last.RepliesMayBeBlocked = last.RepliesMayBeBlocked && l.RepliesMayBeBlocked
			continue
		}
		out = append(out, l)
	}
	return out
}

// ---- from the internet to something with its own address --------------------

// address is one place in a subnet that may be reachable.
type address struct {
	subnetID   string
	ipv4, ipv6 bool // has a public address of this family
	groupIDs   []string
	only       Ports // the ports something listens on; nil for any
}

// open returns the link from the internet to an address, if there is one.
func (x *index) open(to string, a address) (Link, bool) {
	subnet, ok := x.subnets[a.subnetID]
	if !ok {
		return Link{}, false
	}
	var families []bool // ipv6?
	gateway, table := "", ""
	for _, ipv6 := range []bool{false, true} {
		if (ipv6 && !a.ipv6) || (!ipv6 && !a.ipv4) {
			continue
		}
		t, route, ok := x.defaultRoute(subnet, ipv6)
		if !ok {
			continue
		}
		families = append(families, ipv6)
		if gateway == "" {
			gateway, table = route.TargetID, t.ID
		}
	}
	if len(families) == 0 {
		return Link{}, false
	}

	acl, hasACL := x.acls[a.subnetID]
	found := map[string]Ports{}
	var groups []string
	for _, ipv6 := range families {
		for _, protocol := range []string{"tcp", "udp"} {
			allowed := AllPorts
			if hasACL {
				allowed, _ = aclAllows(acl, false, protocol, ipv6)
			}
			if a.only != nil && protocol != "tcp" {
				continue // a named port is a TCP one
			}
			if a.only != nil {
				allowed = allowed.Intersect(a.only)
			}
			for _, id := range a.groupIDs {
				for _, rule := range x.groups[id].Ingress {
					if !fromAnywhere(rule, ipv6) || !matches(rule.Protocol, protocol) {
						continue
					}
					ports := rulePorts(rule.Protocol, rule.FromPort, rule.ToPort).Intersect(allowed)
					if len(ports) == 0 {
						continue
					}
					found[protocol] = found[protocol].Union(ports)
					if !slices.Contains(groups, id) {
						groups = append(groups, id)
					}
				}
			}
		}
	}
	if len(found) == 0 {
		return Link{}, false
	}
	l := Link{From: Internet, To: to, Ports: describe(found), Through: []string{gateway, table}}
	if hasACL {
		l.Through = append(l.Through, acl.ID)
		out, _ := aclAllows(acl, true, "tcp", !slices.Contains(families, false))
		l.RepliesMayBeBlocked = len(PortRange(1024, 65535).Except(out)) > 0
	}
	slices.Sort(groups)
	l.Through = append(l.Through, groups...)
	return l, true
}

func describe(ports map[string]Ports) string {
	var parts []string
	for _, protocol := range []string{"tcp", "udp"} {
		p, ok := ports[protocol]
		switch {
		case !ok:
		case slices.Equal(p, AllPorts):
			parts = append(parts, "all "+protocol+" ports")
		default:
			parts = append(parts, p.String()+"/"+protocol)
		}
	}
	return strings.Join(parts, " and ")
}

// defaultRoute returns the subnet's route to everywhere, if it goes to an
// internet gateway. NAT and egress-only gateways don't let connections in.
func (x *index) defaultRoute(s inventory.Subnet, ipv6 bool) (inventory.RouteTable, inventory.Route, bool) {
	table, ok := x.tables[s.ID]
	if !ok {
		table = x.main[s.VPCID]
	}
	for _, r := range table.Routes {
		everywhere := r.DestinationCIDR == "0.0.0.0/0"
		if ipv6 {
			everywhere = r.DestinationIPv6CIDR == "::/0"
		}
		if everywhere && r.TargetType == inventory.TargetInternetGateway && r.State != "blackhole" {
			return table, r, true
		}
	}
	return table, inventory.Route{}, false
}

// aclAllows gives the ports a network ACL passes to or from anywhere. Entries
// are read in number order and the first match decides.
func aclAllows(acl inventory.NetworkACL, egress bool, protocol string, ipv6 bool) (Ports, []int32) {
	entries := slices.Clone(acl.Entries)
	slices.SortStableFunc(entries, func(a, b inventory.ACLEntry) int { return cmp.Compare(a.RuleNumber, b.RuleNumber) })
	remaining := AllPorts
	var allowed Ports
	var rules []int32
	for _, e := range entries {
		cidr, everywhere := e.CIDR, "0.0.0.0/0"
		if ipv6 {
			cidr, everywhere = e.IPv6CIDR, "::/0"
		}
		if e.Egress != egress || cidr != everywhere || !matches(e.Protocol, protocol) {
			continue
		}
		covered := rulePorts(e.Protocol, e.FromPort, e.ToPort).Intersect(remaining)
		if len(covered) == 0 {
			continue
		}
		if e.Action == "allow" {
			allowed = allowed.Union(covered)
			rules = append(rules, e.RuleNumber)
		}
		remaining = remaining.Except(covered)
	}
	return allowed, rules
}

func matches(rule, protocol string) bool {
	switch rule {
	case "-1":
		return true
	case "tcp", "6":
		return protocol == "tcp"
	case "udp", "17":
		return protocol == "udp"
	}
	return false
}

func rulePorts(protocol string, from, to *int32) Ports {
	if protocol == "-1" || from == nil || to == nil || *from == -1 {
		return AllPorts
	}
	return PortRange(int(*from), int(*to))
}

func fromAnywhere(r inventory.SecurityGroupRule, ipv6 bool) bool {
	if ipv6 {
		return Anywhere(r.IPv6CIDR)
	}
	return Anywhere(r.CIDR)
}

// Anywhere reports whether a source is, for practical purposes, the whole
// internet: not only /0, but any block so wide that nobody chose who is in it,
// such as the two halves 0.0.0.0/1 and 128.0.0.0/1.
func Anywhere(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	switch {
	case err != nil:
		return false
	case p.Addr().Is4():
		return p.Bits() <= 8 && !Contains("10.0.0.0/8", cidr)
	}
	return p.Bits() <= 16 && !Contains("fc00::/7", cidr)
}

// ---- kinds of workload -----------------------------------------------------

func (x *index) instances() []Link {
	var links []Link
	interfaces := map[string][]inventory.NetworkInterface{}
	for _, n := range x.in.Network.NetworkInterfaces {
		if n.InstanceID != "" {
			interfaces[n.InstanceID] = append(interfaces[n.InstanceID], n)
		}
	}
	for _, i := range x.in.Compute.Instances {
		if i.State != "running" {
			continue
		}
		enis := interfaces[i.ID]
		if len(enis) == 0 { // a partial read: use what the instance says
			enis = []inventory.NetworkInterface{{SubnetID: i.SubnetID, PublicIP: i.PublicIP, SecurityGroupIDs: i.SecurityGroupIDs}}
		}
		for _, n := range enis {
			public := n.PublicIP
			if public == "" && len(enis) == 1 {
				public = i.PublicIP
			}
			groups := n.SecurityGroupIDs
			if len(groups) == 0 {
				groups = i.SecurityGroupIDs
			}
			if l, ok := x.open(InstanceARN(x.in.Account, i), address{
				subnetID: cmp.Or(n.SubnetID, i.SubnetID), ipv4: public != "", ipv6: len(n.IPv6Addresses) > 0, groupIDs: groups,
			}); ok {
				links = append(links, l)
			}
		}
	}
	return links
}

func (x *index) services() []Link {
	var links []Link
	for _, s := range x.in.Compute.Services {
		if !s.AssignPublicIP || s.RunningCount == 0 {
			continue
		}
		for _, subnet := range s.SubnetIDs {
			if l, ok := x.open(s.ARN, address{subnetID: subnet, ipv4: true, groupIDs: s.SecurityGroupIDs}); ok {
				links = append(links, l)
			}
		}
	}
	return links
}

func (x *index) databases() []Link {
	var links []Link
	for _, d := range x.in.Data.Databases {
		if !d.PubliclyAccessible || d.Port == 0 {
			continue
		}
		for _, subnet := range d.SubnetIDs {
			if l, ok := x.open(d.ARN, address{subnetID: subnet, ipv4: true, groupIDs: d.SecurityGroupIDs, only: PortRange(int(d.Port), int(d.Port))}); ok {
				links = append(links, l)
			}
		}
	}
	return links
}

// functionURLs finds functions that anyone can call over HTTPS.
func (x *index) functionURLs() []Link {
	var links []Link
	for _, f := range x.in.Compute.Functions {
		open := slices.ContainsFunc(f.URLs, func(u inventory.FunctionURL) bool { return u.AuthType == "NONE" })
		if !open || !public(f.Policy, "lambda:InvokeFunctionUrl") {
			continue
		}
		links = append(links, Link{From: Internet, To: f.ARN, Ports: "443/tcp", Through: []string{"function URL with no authentication"}})
	}
	return links
}

// public reports whether a resource policy lets anyone do action, with no
// condition that could narrow who.
func public(document, action string) bool {
	statements, err := iam.ParsePolicy(document)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(statements, func(s iam.Statement) bool {
		return s.Effect == iam.Allow && s.Principal != nil && s.Principal.Wildcard && !narrowed(s) && s.MatchesAction(action)
	})
}

// narrowed reports whether a condition limits who the statement admits. Lambda
// adds one of its own to public function URLs, which limits nothing.
func narrowed(s iam.Statement) bool {
	for _, c := range s.Conditions {
		if !strings.EqualFold(c.Key, "lambda:FunctionUrlAuthType") {
			return true
		}
	}
	return false
}

// ---- through internet-facing load balancers ---------------------------------

// target is something a load balancer forwards to.
type target struct {
	arn      string
	groupIDs []string
}

func (x *index) loadBalancers() []Link {
	targetGroups := map[string]inventory.TargetGroup{}
	for _, t := range x.in.Network.TargetGroups {
		targetGroups[t.ARN] = t
	}
	var links []Link
	for _, lb := range x.in.Network.LoadBalancers {
		if lb.Scheme != "internet-facing" || !slices.ContainsFunc(lb.SubnetIDs, x.routed) {
			continue
		}
		var cidrs []string
		for _, id := range lb.SubnetIDs {
			cidrs = append(cidrs, x.subnets[id].CIDRBlock)
		}
		// A network load balancer with no security group passes on the client's
		// own address, so targets must be open to clients themselves.
		preservesClient := len(lb.SecurityGroupIDs) == 0 && lb.Type == "network"

		for _, listener := range lb.Listeners {
			port := int(listener.Port)
			if len(lb.SecurityGroupIDs) > 0 && !slices.ContainsFunc(lb.SecurityGroupIDs, func(id string) bool {
				return slices.ContainsFunc(x.groups[id].Ingress, func(r inventory.SecurityGroupRule) bool {
					return (fromAnywhere(r, false) || fromAnywhere(r, true)) && matches(r.Protocol, "tcp") && rulePorts(r.Protocol, r.FromPort, r.ToPort).Contains(port)
				})
			}) {
				continue
			}
			for _, action := range append(slices.Clone(listener.DefaultActions), listener.RuleActions...) {
				if action.Type != "forward" {
					continue
				}
				for _, arn := range action.TargetGroupARNs {
					tg, ok := targetGroups[arn]
					if !ok {
						continue
					}
					for _, t := range tg.Targets {
						if tg.TargetType == "lambda" {
							links = append(links, lbLinks(lb, port, port, t.ID, nil)...)
							continue
						}
						found, ok := x.resolve(tg, t.ID)
						if !ok {
							continue
						}
						to := int(cmp.Or(t.Port, tg.Port, listener.Port))
						var allowing []string
						for _, id := range found.groupIDs {
							if slices.ContainsFunc(x.groups[id].Ingress, func(r inventory.SecurityGroupRule) bool {
								if !matches(r.Protocol, "tcp") || !rulePorts(r.Protocol, r.FromPort, r.ToPort).Contains(to) {
									return false
								}
								if fromAnywhere(r, false) || fromAnywhere(r, true) {
									return true
								}
								return !preservesClient && (slices.Contains(lb.SecurityGroupIDs, r.GroupID) ||
									slices.ContainsFunc(cidrs, func(s string) bool { return Contains(r.CIDR, s) }))
							}) {
								allowing = append(allowing, id)
							}
						}
						if len(allowing) > 0 {
							links = append(links, lbLinks(lb, port, to, found.arn, allowing)...)
						}
					}
				}
			}
		}
	}
	return links
}

func lbLinks(lb inventory.LoadBalancer, from, to int, targetARN string, groups []string) []Link {
	return []Link{
		{From: Internet, To: lb.ARN, Ports: describe(map[string]Ports{"tcp": PortRange(from, from)}), Through: slices.Clone(lb.SecurityGroupIDs)},
		{From: lb.ARN, To: targetARN, Ports: describe(map[string]Ports{"tcp": PortRange(to, to)}), Through: groups},
	}
}

func (x *index) routed(subnetID string) bool {
	s, ok := x.subnets[subnetID]
	if !ok {
		return false
	}
	_, _, v4 := x.defaultRoute(s, false)
	_, _, v6 := x.defaultRoute(s, true)
	return v4 || v6
}

// resolve finds what a target ID means: an instance, or whatever holds the
// private address. Addresses outside the inventory can't be followed.
func (x *index) resolve(tg inventory.TargetGroup, id string) (target, bool) {
	instance := func(id string, groups []string) (target, bool) {
		for _, i := range x.in.Compute.Instances {
			if i.ID == id && i.State == "running" {
				if groups == nil {
					groups = i.SecurityGroupIDs
				}
				return target{InstanceARN(x.in.Account, i), groups}, true
			}
		}
		return target{}, false
	}
	if tg.TargetType != "ip" {
		return instance(id, nil)
	}
	for _, n := range x.in.Network.NetworkInterfaces {
		if n.Region != tg.Region || n.PrivateIP != id || (tg.VPCID != "" && n.VPCID != tg.VPCID) {
			continue
		}
		if n.InstanceID != "" {
			return instance(n.InstanceID, n.SecurityGroupIDs)
		}
		for _, s := range x.in.Compute.Services {
			if slices.Contains(s.TargetGroupARNs, tg.ARN) {
				return target{s.ARN, n.SecurityGroupIDs}, true
			}
		}
		return target{ec2ARN(n.Region, x.in.Account, "network-interface", n.ID), n.SecurityGroupIDs}, true
	}
	return target{}, false
}

// ---- from workloads to databases -------------------------------------------

// toDatabases finds the workloads a database's security groups let in.
func (x *index) toDatabases() []Link {
	type workload struct {
		arn       string
		subnetIDs []string
		groupIDs  []string
	}
	var workloads []workload
	for _, i := range x.in.Compute.Instances {
		if i.State == "running" {
			workloads = append(workloads, workload{InstanceARN(x.in.Account, i), []string{i.SubnetID}, i.SecurityGroupIDs})
		}
	}
	for _, f := range x.in.Compute.Functions {
		workloads = append(workloads, workload{f.ARN, f.SubnetIDs, f.SecurityGroupIDs})
	}
	for _, s := range x.in.Compute.Services {
		workloads = append(workloads, workload{s.ARN, s.SubnetIDs, s.SecurityGroupIDs})
	}

	var links []Link
	for _, d := range x.in.Data.Databases {
		if d.Port == 0 || len(d.SubnetIDs) == 0 {
			continue
		}
		vpc := x.subnets[d.SubnetIDs[0]].VPCID
		for _, w := range workloads {
			if len(w.subnetIDs) == 0 || vpc == "" || x.subnets[w.subnetIDs[0]].VPCID != vpc {
				continue
			}
			var through []string
			for _, id := range d.SecurityGroupIDs {
				if slices.ContainsFunc(x.groups[id].Ingress, func(r inventory.SecurityGroupRule) bool {
					if !matches(r.Protocol, "tcp") || !rulePorts(r.Protocol, r.FromPort, r.ToPort).Contains(int(d.Port)) {
						return false
					}
					return fromAnywhere(r, false) || slices.Contains(w.groupIDs, r.GroupID) ||
						slices.ContainsFunc(w.subnetIDs, func(s string) bool { return Contains(r.CIDR, x.subnets[s].CIDRBlock) })
				}) {
					through = append(through, id)
				}
			}
			if len(through) > 0 {
				p := int(d.Port)
				links = append(links, Link{From: w.arn, To: d.ARN, Ports: describe(map[string]Ports{"tcp": PortRange(p, p)}), Through: through})
			}
		}
	}
	return links
}

// Contains reports whether the CIDR block outer covers all of inner.
func Contains(outer, inner string) bool {
	o, err1 := netip.ParsePrefix(outer)
	i, err2 := netip.ParsePrefix(inner)
	return err1 == nil && err2 == nil && o.Bits() <= i.Bits() && o.Contains(i.Addr())
}
