package aws

import (
	"fmt"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/iam"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
	"github.com/heawoodhq/heawood/pkg/providers/aws/reach"
	"github.com/heawoodhq/heawood/pkg/rules"
)

// found collects findings from one account.
type found struct {
	b      *builder
	s      snapshot
	access map[graph.NodeID]iam.Access
	out    []rules.Finding
}

func (f *found) add(rule string, severity rules.Severity, resource graph.NodeID, title, detail, fix string, commands ...string) *rules.Finding {
	name := string(resource)
	if n, ok := f.b.g.Node(resource); ok && n.Name != "" {
		name = n.Name
	}
	f.out = append(f.out, rules.Finding{
		Rule: rule, Severity: severity, Title: title, Resource: resource, Name: name, Detail: detail,
		Fix: rules.Fix{Summary: fix, Commands: commands},
	})
	return &f.out[len(f.out)-1]
}

func findings(b *builder, s snapshot) []rules.Finding {
	f := &found{b: b, s: s, access: map[graph.NodeID]iam.Access{}}
	for _, a := range iam.Analyze(b.iam) {
		f.access[graph.NodeID(a.ARN)] = a
	}
	f.exposure()
	f.securityGroups()
	f.compute()
	f.data()
	f.identities()
	f.agents()
	return rules.Sort(f.out)
}

// last is the name at the end of an ARN.
func last(arn string) string { return arn[strings.LastIndexAny(arn, "/:")+1:] }

// ---- attack paths -----------------------------------------------------------

// riskyPorts are remote administration and database ports.
var riskyPorts = []int{22, 3389, 1433, 1521, 3306, 5432, 5439, 6379, 9200, 27017}

func (f *found) exposure() {
	g := f.b.g
	imdsv1 := map[graph.NodeID]inventory.Instance{}
	for _, i := range f.s.Compute.Instances {
		if i.IMDSv1 {
			imdsv1[f.b.instanceID(i)] = i
		}
	}
	// What the internet can open a connection to, through load balancers too.
	paths := g.Paths(graph.Query{
		From: []graph.NodeID{graph.Internet},
		Target: func(n graph.Node) bool {
			return n.Kind == graph.KindInstance || n.Kind == graph.KindContainer || n.Kind == graph.KindFunction
		},
		Follow: func(e graph.Edge) bool { return e.Kind == graph.EdgeReaches },
	})
	for _, p := range paths {
		target := p.Nodes[len(p.Nodes)-1]
		ports := p.Edges[len(p.Edges)-1].Props["ports"]
		if target.Kind != graph.KindFunction { // public functions have a rule of their own
			severity := rules.Medium
			if risky(p.Edges[len(p.Edges)-1].Props["ports"]) {
				severity = rules.High
			}
			f.add("HW-EXP-001", severity, target.ID, "Workload reachable from the internet",
				"Open on "+ports+".", "Close the port to the internet, or take away the public address.",
				"aws ec2 revoke-security-group-ingress --group-id <group-id> --security-group-rule-ids <rule-id> --region "+target.Region).Path = &p
		}
		for _, e := range g.Out(target.ID) {
			if e.Kind == graph.EdgeRunsAs {
				f.exposedRole(p, e, imdsv1)
			}
		}
	}
}

// exposedRole reports what taking over an exposed workload would give.
func (f *found) exposedRole(p graph.Path, runsAs graph.Edge, imdsv1 map[graph.NodeID]inventory.Instance) {
	g := f.b.g
	target := p.Nodes[len(p.Nodes)-1]
	role, _ := g.Node(runsAs.To)
	through := extend(p, runsAs, role)
	access := f.access[role.ID]

	detach := "Give the workload a role with only what it needs, and close it to the internet."
	command := "aws iam list-attached-role-policies --role-name " + last(string(role.ID))
	powerful := access.Admin || access.NearAdmin || access.AdminVia != ""
	if access.Admin || access.AdminVia != "" {
		f.add("HW-EXP-010", rules.Critical, target.ID, "Internet-exposed workload can take over the account",
			"Runs as "+role.Name+", which has or can reach administrator access.", detach, command).Path = &through
	}
	data := g.Paths(graph.Query{
		From:   []graph.NodeID{role.ID},
		Target: rules.IsData,
		Follow: func(e graph.Edge) bool { return e.Kind == graph.EdgeCanRead || e.Kind == graph.EdgeCanAssume },
	})
	if len(data) > 0 {
		to := through
		for i, e := range data[0].Edges {
			to = extend(to, e, data[0].Nodes[i+1])
		}
		f.add("HW-EXP-012", rules.High, target.ID, "Internet-exposed workload can read data",
			fmt.Sprintf("Runs as %s, which can read %s.", role.Name, plural(len(data), "data store")), detach, command).Path = &to
	}
	if i, ok := imdsv1[target.ID]; ok && (powerful || len(data) > 0) {
		f.add("HW-EXP-011", rules.Critical, target.ID, "Credential-theft path from the internet",
			"The instance answers metadata requests with no token, so a request-forgery flaw in anything it serves gives away the credentials of "+role.Name+".",
			"Require IMDSv2.",
			"aws ec2 modify-instance-metadata-options --instance-id "+i.ID+" --http-tokens required --region "+i.Region).Path = &through
	}
}

// extend returns a copy of p with one more step.
func extend(p graph.Path, e graph.Edge, n graph.Node) graph.Path {
	return graph.Path{Nodes: append(slices.Clone(p.Nodes), n), Edges: append(slices.Clone(p.Edges), e)}
}

// risky reports whether a description of open ports includes a risky one.
func risky(ports string) bool {
	if strings.Contains(ports, "all tcp") {
		return true
	}
	for _, part := range strings.Split(ports, " and ") {
		numbers, ok := strings.CutSuffix(part, "/tcp")
		if !ok {
			continue
		}
		for _, r := range strings.Split(numbers, ", ") {
			var from, to int
			if n, _ := fmt.Sscanf(r, "%d-%d", &from, &to); n == 1 {
				to = from
			}
			if slices.ContainsFunc(riskyPorts, func(p int) bool { return from <= p && p <= to }) {
				return true
			}
		}
	}
	return false
}

// ---- security groups ---------------------------------------------------------

func (f *found) securityGroups() {
	for _, g := range f.s.Network.SecurityGroups {
		var open reach.Ports
		source := "0.0.0.0/0"
		for _, r := range g.Ingress {
			if (reach.Anywhere(r.CIDR) || reach.Anywhere(r.IPv6CIDR)) && (r.Protocol == "tcp" || r.Protocol == "6" || r.Protocol == "-1") {
				if reach.Anywhere(r.CIDR) {
					source = r.CIDR
				}
				if r.Protocol == "-1" || r.FromPort == nil || r.ToPort == nil || *r.FromPort == -1 {
					open = reach.AllPorts
				} else {
					open = open.Union(reach.PortRange(int(*r.FromPort), int(*r.ToPort)))
				}
			}
		}
		id := graph.NodeID("arn:aws:ec2:" + g.Region + ":" + f.b.account + ":security-group/" + g.ID)
		revoke := func(port int) string {
			return fmt.Sprintf("aws ec2 revoke-security-group-ingress --group-id %s --protocol tcp --port %d --cidr %s --region %s", g.ID, port, source, g.Region)
		}
		report := func(rule, what string, port int) {
			finding := f.add(rule, rules.High, id, "Security group opens "+what+" to the internet",
				"Anyone can try to connect.", "Allow only the addresses that need it.", revoke(port))
			finding.Name = g.Name + " (" + g.ID + ")"
		}
		if open.Contains(22) {
			report("HW-NET-001", "SSH", 22)
		}
		if open.Contains(3389) {
			report("HW-NET-002", "RDP", 3389)
		}
		for _, port := range riskyPorts[2:] {
			if open.Contains(port) {
				report("HW-NET-003", "a database port", port)
				break
			}
		}
	}
}

// ---- compute and data --------------------------------------------------------

func (f *found) compute() {
	for _, i := range f.s.Compute.Instances {
		if i.IMDSv1 && i.State != "terminated" && i.State != "shutting-down" {
			f.add("HW-EC2-003", rules.Medium, f.b.instanceID(i), "Instance allows IMDSv1",
				"Metadata requests need no token.", "Require IMDSv2.",
				"aws ec2 modify-instance-metadata-options --instance-id "+i.ID+" --http-tokens required --region "+i.Region)
		}
	}
	for _, fn := range f.s.Compute.Functions {
		id := graph.NodeID(fn.ARN)
		if f.linked(graph.Internet, id, graph.EdgeReaches) {
			f.add("HW-RP-002", rules.High, id, "Lambda function URL needs no authentication",
				"Anyone with the URL can call the function.", "Require IAM authentication on the URL.",
				"aws lambda update-function-url-config --function-name "+fn.Name+" --auth-type AWS_IAM --region "+fn.Region)
		}
	}
}

func (f *found) linked(from, to graph.NodeID, kind graph.EdgeKind) bool {
	return slices.ContainsFunc(f.b.g.Out(from), func(e graph.Edge) bool { return e.To == to && e.Kind == kind })
}

const blockAll = "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

func (f *found) data() {
	all := inventory.PublicAccessBlock{BlockPublicACLs: true, IgnorePublicACLs: true, BlockPublicPolicy: true, RestrictPublicBuckets: true}
	if block := f.s.Data.AccountPublicAccessBlock; block != nil && *block != all && len(f.s.Data.Buckets) > 0 {
		id := graph.NodeID("arn:aws:iam::" + f.b.account + ":root")
		f.add("HW-S3-001", rules.Medium, id, "S3 Block Public Access is off for the account",
			"Any bucket policy or ACL can make data public.", "Turn on all four settings, after moving anything meant to be public behind CloudFront.",
			"aws s3control put-public-access-block --account-id "+f.b.account+" --public-access-block-configuration "+blockAll).Name = "account " + f.b.account
	}
	for _, b := range f.s.Data.Buckets {
		id := graph.NodeID(b.ARN)
		fix := "aws s3api put-public-access-block --bucket " + b.Name + " --public-access-block-configuration " + blockAll
		if f.linked(graph.Internet, id, graph.EdgeCanRead) {
			f.add("HW-S3-003", rules.Critical, id, "Bucket is readable by anyone", "", "Block public access on the bucket.", fix)
		}
		if f.linked(graph.Internet, id, graph.EdgeCanWrite) || f.linked(graph.Internet, id, graph.EdgeCanDelete) {
			f.add("HW-S3-004", rules.Critical, id, "Bucket is writable by anyone", "", "Block public access on the bucket.", fix)
		}
	}
	for _, d := range f.s.Data.Databases {
		if !d.PubliclyAccessible {
			continue
		}
		severity, detail := rules.High, "It has a public endpoint."
		id := graph.NodeID(d.ARN)
		if f.linked(graph.Internet, id, graph.EdgeReaches) {
			severity, detail = rules.Critical, "Anyone on the internet can open a connection to it."
		}
		f.add("HW-DB-001", severity, id, "Database is publicly accessible", detail, "Make it private.",
			"aws rds modify-db-instance --db-instance-identifier "+d.ID+" --no-publicly-accessible --apply-immediately --region "+d.Region)
	}
}

// ---- identities ---------------------------------------------------------------

func (f *found) identities() {
	for _, identity := range f.b.iam.Identities {
		id := graph.NodeID(identity.ARN)
		a := f.access[id]
		kind := "role"
		if identity.User != nil {
			kind = "user"
		}
		list := "aws iam list-attached-" + kind + "-policies --" + kind + "-name " + identity.Name
		if identity.Role != nil {
			statements, err := iam.ParsePolicy(identity.Role.TrustPolicy)
			if err == nil && (iam.AnyoneMay(statements, "sts:AssumeRole") || iam.AnyoneMay(statements, "sts:AssumeRoleWithWebIdentity")) {
				f.add("HW-IAM-010", rules.Critical, id, "Role can be assumed by anyone",
					"Its trust policy admits every principal with no condition.", "Name the principals that may assume it.",
					"aws iam update-assume-role-policy --role-name "+identity.Name+" --policy-document file://trust.json")
			}
		}
		if a.ServiceLinked {
			continue
		}
		switch {
		case a.Admin:
			f.add("HW-IAM-005", rules.High, id, "Admin-equivalent "+kind, "It can do anything in the account.",
				"Replace administrator access with the permissions it uses.", list)
		case len(a.Escalations) > 0:
			f.add("HW-IAM-007", rules.High, id, "Privilege escalation path", fmt.Sprintf("It can give itself more access: %v.", a.Escalations),
				"Remove the permissions that allow it, or limit them to named resources.", list)
		}
		if !a.Admin && a.AdminVia != "" {
			f.add("HW-IAM-013", rules.High, id, "Admin reachable through role chaining", "It can assume "+last(a.AdminVia)+", which is an administrator.",
				"Stop it assuming that role.", list)
		}
	}
}

// ---- agents -------------------------------------------------------------------

func (f *found) agents() {
	g := f.b.g
	for _, gw := range f.s.Agents.Gateways {
		if gw.Authorizer == "NONE" {
			f.add("HW-AGT-101", rules.Critical, graph.NodeID(gw.ARN), "Tool gateway needs no authentication",
				"Anyone who knows its address can call its tools.", "Recreate the gateway with AWS_IAM or JWT authorization.",
				"aws bedrock-agentcore-control get-gateway --gateway-identifier "+gw.ID+" --region "+gw.Region)
		}
	}
	for _, p := range rules.AgentPaths(g) {
		agent, end := p.Nodes[0], p.Nodes[len(p.Nodes)-1]
		changes := slices.ContainsFunc(g.In(end.ID), func(e graph.Edge) bool {
			return e.From == p.Nodes[len(p.Nodes)-2].ID && (e.Kind == graph.EdgeCanWrite || e.Kind == graph.EdgeCanDelete)
		})
		if changes {
			f.add("HW-AGT-102", rules.High, agent.ID, "Agent can change or delete data",
				"Text the agent reads could be used to make it damage "+end.Name+".",
				"Give the agent's role read access only, or only to what it must change.",
				"aws iam list-role-policies --role-name "+last(string(p.Nodes[len(p.Nodes)-2].ID))).Path = &p
		}
	}
	for _, r := range f.s.Agents.Runtimes {
		if a := f.access[graph.NodeID(r.RoleARN)]; a.Admin || a.AdminVia != "" {
			f.add("HW-AGT-103", rules.Critical, graph.NodeID(r.ARN), "Agent has administrator access",
				"Text the agent reads could be used to take over the account.", "Give the agent's role only what its tools need.",
				"aws iam list-attached-role-policies --role-name "+last(r.RoleARN))
		}
	}
}

func plural(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}
