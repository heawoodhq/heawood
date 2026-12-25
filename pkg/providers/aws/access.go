package aws

import (
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/graph"
	"github.com/heawoodhq/heawood/pkg/providers/aws/iam"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
	"github.com/heawoodhq/heawood/pkg/providers/aws/reach"
)

// internet adds the internet node, the first time something links from it.
func (b *builder) internet() graph.NodeID {
	if _, ok := b.g.Node(graph.Internet); !ok {
		b.node(graph.Node{ID: graph.Internet, Kind: graph.KindInternet, Name: "internet"})
	}
	return graph.Internet
}

// network adds what can open a connection to what.
func (b *builder) network(s snapshot) {
	for _, lb := range s.Network.LoadBalancers {
		b.node(graph.Node{ID: graph.NodeID(lb.ARN), Kind: graph.KindLoadBalancer, Name: lb.Name, Region: lb.Region, Props: map[string]string{"scheme": lb.Scheme}})
	}
	for _, l := range reach.Links(reach.Input{Account: b.account, Network: s.Network, Compute: s.Compute, Data: s.Data}) {
		from := graph.NodeID(l.From)
		if l.From == reach.Internet {
			from = b.internet()
		}
		to := graph.NodeID(l.To)
		if _, ok := b.g.Node(to); !ok {
			// A bare network interface behind a load balancer.
			b.node(graph.Node{ID: to, Kind: graph.KindInstance, Name: l.To[strings.LastIndex(l.To, "/")+1:]})
		}
		props := map[string]string{"ports": l.Ports}
		if len(l.Through) > 0 {
			props["through"] = strings.Join(l.Through, ", ")
		}
		if l.RepliesMayBeBlocked {
			props["replies_may_be_blocked"] = "true"
		}
		b.edge(graph.Edge{From: from, To: to, Kind: graph.EdgeReaches, Props: props})
	}
}

// A grant is one way of reading, writing or deleting something: an action, and
// whether it applies to the store itself or to what is inside it.
type grant struct {
	kind   graph.EdgeKind
	action string
	inside bool
}

var grants = map[graph.NodeKind][]grant{
	graph.KindBucket: {
		{graph.EdgeCanRead, "s3:GetObject", true},
		{graph.EdgeCanWrite, "s3:PutObject", true},
		{graph.EdgeCanWrite, "s3:PutBucketPolicy", false},
		{graph.EdgeCanDelete, "s3:DeleteObject", true},
		{graph.EdgeCanDelete, "s3:DeleteBucket", false},
	},
	graph.KindSecret: {
		{graph.EdgeCanRead, "secretsmanager:GetSecretValue", false},
		{graph.EdgeCanWrite, "secretsmanager:PutSecretValue", false},
		{graph.EdgeCanDelete, "secretsmanager:DeleteSecret", false},
	},
	graph.KindParameter: {
		{graph.EdgeCanRead, "ssm:GetParameter", false},
		{graph.EdgeCanRead, "ssm:GetParameters", false},
		{graph.EdgeCanWrite, "ssm:PutParameter", false},
		{graph.EdgeCanDelete, "ssm:DeleteParameter", false},
	},
	graph.KindDatabase: {
		{graph.EdgeCanWrite, "rds:ModifyDBInstance", false},
		{graph.EdgeCanDelete, "rds:DeleteDBInstance", false},
	},
}

type store struct {
	id   graph.NodeID
	kind graph.NodeKind
}

func stores(d inventory.Data) []store {
	var out []store
	for _, s := range d.Buckets {
		out = append(out, store{graph.NodeID(s.ARN), graph.KindBucket})
	}
	for _, s := range d.Databases {
		out = append(out, store{graph.NodeID(s.ARN), graph.KindDatabase})
	}
	for _, s := range d.Secrets {
		out = append(out, store{graph.NodeID(s.ARN), graph.KindSecret})
	}
	for _, s := range d.Parameters {
		out = append(out, store{graph.NodeID(s.ARN), graph.KindParameter})
	}
	return out
}

// access adds what each user and role may read, write and delete.
func (b *builder) access(d inventory.Data) {
	all := stores(d)
	for _, identity := range b.iam.Identities {
		for _, s := range all {
			found := map[graph.EdgeKind]iam.Decision{}
			actions := map[graph.EdgeKind][]string{}
			for _, g := range grants[s.kind] {
				decision := may(identity, g, string(s.id))
				if !decision.Allows() {
					continue
				}
				// Unconditional beats conditional.
				found[g.kind] = max(found[g.kind], decision)
				actions[g.kind] = append(actions[g.kind], g.action)
			}
			for kind, decision := range found {
				props := map[string]string{"actions": strings.Join(actions[kind], ", ")}
				if decision == iam.ConditionalAllow {
					props["conditional"] = "true"
				}
				b.edge(graph.Edge{From: graph.NodeID(identity.ARN), To: s.id, Kind: kind, Props: props})
			}
		}
	}
}

// may asks whether an identity can use a grant on a store. For what is inside a
// bucket, permission on any part of it counts.
func may(identity *iam.Identity, g grant, arn string) iam.Decision {
	if !g.inside {
		return identity.Policies.Evaluate(g.action, arn).Decision
	}
	resources := []string{arn + "/*"}
	for _, s := range identity.Policies.Identity {
		for _, r := range s.Statement.Resources {
			if strings.HasPrefix(r, arn+"/") && !slices.Contains(resources, r) {
				resources = append(resources, r)
			}
		}
	}
	best := iam.ImplicitDeny
	for _, r := range resources {
		if d := identity.Policies.Evaluate(g.action, r).Decision; d.Allows() {
			best = max(best, d)
		}
	}
	return best
}

// publicBuckets links the internet to buckets that anyone may use.
func (b *builder) publicBuckets(d inventory.Data) {
	for _, bucket := range d.Buckets {
		found := map[graph.EdgeKind]string{}
		var block inventory.PublicAccessBlock
		for _, p := range []*inventory.PublicAccessBlock{d.AccountPublicAccessBlock, bucket.PublicAccessBlock} {
			if p != nil {
				block.IgnorePublicACLs = block.IgnorePublicACLs || p.IgnorePublicACLs
				block.RestrictPublicBuckets = block.RestrictPublicBuckets || p.RestrictPublicBuckets
			}
		}
		if !block.RestrictPublicBuckets && bucket.Policy != "" {
			for kind, action := range map[graph.EdgeKind]string{
				graph.EdgeCanRead: "s3:GetObject", graph.EdgeCanWrite: "s3:PutObject", graph.EdgeCanDelete: "s3:DeleteObject",
			} {
				if anyoneMay(bucket.Policy, action) {
					found[kind] = "bucket policy"
				}
			}
		}
		if !block.IgnorePublicACLs {
			for _, permission := range bucket.PublicACL {
				switch permission {
				case "READ":
					found[graph.EdgeCanRead] = "ACL"
				case "WRITE":
					found[graph.EdgeCanWrite] = "ACL"
				case "FULL_CONTROL":
					found[graph.EdgeCanRead], found[graph.EdgeCanWrite] = "ACL", "ACL"
				}
			}
		}
		for kind, through := range found {
			b.edge(graph.Edge{From: b.internet(), To: graph.NodeID(bucket.ARN), Kind: kind, Props: map[string]string{"through": through}})
		}
	}
}

func anyoneMay(document, action string) bool {
	statements, err := iam.ParsePolicy(document)
	return err == nil && iam.AnyoneMay(statements, action)
}
