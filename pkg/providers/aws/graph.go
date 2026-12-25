package aws

import (
	"strings"

	"github.com/heawoodhq/heawood/pkg/cloud"
	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/iam"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// snapshot is everything read from one account.
type snapshot struct {
	IAM     inventory.IAM     `json:"iam"`
	Compute inventory.Compute `json:"compute"`
	Network inventory.Network `json:"network"`
	Data    inventory.Data    `json:"data"`
	Agents  inventory.Agents  `json:"agents"`
}

// builder adds to a graph and remembers the first failure, so that the code
// that describes the account can be read without error handling on every line.
type builder struct {
	g       *graph.Graph
	account string
	iam     *iam.Graph
	err     error
}

func (b *builder) node(n graph.Node) {
	if n.ID != graph.Internet {
		n.Provider = cloud.AWS
		if n.Account == "" {
			n.Account = b.account
		}
	}
	if b.err == nil {
		b.err = b.g.AddNode(n)
	}
}

func (b *builder) edge(e graph.Edge) {
	if b.err == nil {
		b.err = b.g.AddEdge(e)
	}
}

// role returns the node of a role, adding one if IAM did not list it, as when it
// could not be read.
func (b *builder) role(arn string) graph.NodeID {
	id := graph.NodeID(arn)
	if _, ok := b.g.Node(id); !ok {
		b.node(graph.Node{ID: id, Kind: graph.KindRole, Name: arn[strings.LastIndex(arn, "/")+1:], Account: arnAccount(arn)})
	}
	return id
}

func arnAccount(arn string) string {
	if parts := strings.SplitN(arn, ":", 6); len(parts) == 6 {
		return parts[4]
	}
	return ""
}

func (p *Provider) build(s snapshot) (*graph.Graph, error) {
	b, err := p.builder(s)
	return b.g, err
}

// builder builds the graph and keeps what was worked out on the way.
func (p *Provider) builder(s snapshot) (*builder, error) {
	b := &builder{g: graph.New(), account: p.account}
	b.identities(s.IAM)
	b.workloads(s)
	b.stores(s.Data)
	b.network(s)
	b.publicBuckets(s.Data)
	b.access(s.Data)
	b.agents(s)
	return b, b.err
}

func (b *builder) identities(in inventory.IAM) {
	b.iam = iam.Build(b.account, in)
	for _, id := range b.iam.Identities {
		kind := graph.KindRole
		if id.User != nil {
			kind = graph.KindUser
		}
		b.node(graph.Node{ID: graph.NodeID(id.ARN), Kind: kind, Name: id.Name})
	}
	for _, e := range b.iam.Edges {
		edge := graph.Edge{From: graph.NodeID(e.From), To: graph.NodeID(e.To), Kind: graph.EdgeCanAssume}
		if e.Conditional {
			edge.Props = map[string]string{"conditional": "true"}
		}
		b.edge(edge)
	}
}

func (b *builder) identityOf(arn string) (*iam.Identity, bool) { return b.iam.Identity(arn) }

// conditional marks an edge that holds only if a condition is met.
func conditional(d iam.Decision) map[string]string {
	if d == iam.ConditionalAllow {
		return map[string]string{"conditional": "true"}
	}
	return nil
}

// workloads adds what runs code, and the role each one acts as.
func (b *builder) workloads(s snapshot) {
	profiles := map[string]string{} // instance profile to role
	for _, r := range s.IAM.Roles {
		for _, profile := range r.InstanceProfileARNs {
			profiles[profile] = r.ARN
		}
	}
	add := func(n graph.Node, role string) {
		b.node(n)
		if role != "" {
			b.edge(graph.Edge{From: n.ID, To: b.role(role), Kind: graph.EdgeRunsAs})
		}
	}
	for _, i := range s.Compute.Instances {
		if i.State == "terminated" || i.State == "shutting-down" {
			continue
		}
		name := i.Name
		if name == "" {
			name = i.ID
		}
		add(graph.Node{ID: b.instanceID(i), Kind: graph.KindInstance, Name: name, Region: i.Region}, profiles[i.InstanceProfileARN])
	}
	for _, f := range s.Compute.Functions {
		add(graph.Node{ID: graph.NodeID(f.ARN), Kind: graph.KindFunction, Name: f.Name, Region: f.Region}, f.RoleARN)
	}
	for _, c := range s.Compute.Services {
		add(graph.Node{ID: graph.NodeID(c.ARN), Kind: graph.KindContainer, Name: c.Name, Region: c.Region}, c.TaskRoleARN)
	}
}

func (b *builder) instanceID(i inventory.Instance) graph.NodeID {
	return graph.NodeID("arn:aws:ec2:" + i.Region + ":" + b.account + ":instance/" + i.ID)
}

// stores adds where data is kept.
func (b *builder) stores(d inventory.Data) {
	for _, s := range d.Buckets {
		b.node(graph.Node{ID: graph.NodeID(s.ARN), Kind: graph.KindBucket, Name: s.Name, Region: s.Region})
	}
	for _, s := range d.Databases {
		b.node(graph.Node{ID: graph.NodeID(s.ARN), Kind: graph.KindDatabase, Name: s.ID, Region: s.Region})
	}
	for _, s := range d.Secrets {
		b.node(graph.Node{ID: graph.NodeID(s.ARN), Kind: graph.KindSecret, Name: s.Name, Region: s.Region})
	}
	for _, s := range d.Parameters {
		b.node(graph.Node{ID: graph.NodeID(s.ARN), Kind: graph.KindParameter, Name: s.Name, Region: s.Region})
	}
}
