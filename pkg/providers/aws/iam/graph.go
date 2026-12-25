package iam

import (
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// Identity is a user or role with every statement that applies to it.
type Identity struct {
	ARN      string
	Name     string
	Policies Policies
	// Role is set for roles and User for users.
	Role *inventory.Role
	User *inventory.User
	// Unresolved lists policies that could not be read or parsed. The identity
	// may have more access than shown.
	Unresolved []string
}

// ServiceLinked reports whether AWS manages the role.
func (i *Identity) ServiceLinked() bool {
	return i.Role != nil && strings.HasPrefix(i.Role.Path, "/aws-service-role/")
}

// Edge says that From can assume To.
type Edge struct {
	From        string
	To          string
	Conditional bool
	Trust       Sourced
}

// Graph holds an account's identities and who can assume which role.
type Graph struct {
	AccountID string
	// Identities are users then roles, in inventory order.
	Identities []*Identity
	Edges      []Edge
	byARN      map[string]*Identity
	from       map[string][]Edge
}

// Identity returns the identity with an ARN.
func (g *Graph) Identity(arn string) (*Identity, bool) {
	i, ok := g.byARN[arn]
	return i, ok
}

// Reachable is a role that can be reached, and the hops that get there.
type Reachable struct {
	ARN  string
	Path []Edge
}

// Reachable returns the roles reachable from an identity through one or more
// hops, nearest first.
func (g *Graph) Reachable(from string) []Reachable {
	var out []Reachable
	seen := map[string]bool{from: true}
	queue := []Reachable{{ARN: from}}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, e := range g.from[current.ARN] {
			if seen[e.To] {
				continue
			}
			seen[e.To] = true
			next := Reachable{ARN: e.To, Path: append(slices.Clone(current.Path), e)}
			out = append(out, next)
			queue = append(queue, next)
		}
	}
	return out
}

// Build resolves every identity's policies and finds the assume-role edges. An
// edge from P to role R exists when P's policies allow sts:AssumeRole on R and
// R's trust policy admits P, directly or through the account.
func Build(accountID string, in inventory.IAM) *Graph {
	g := &Graph{AccountID: accountID, byARN: map[string]*Identity{}, from: map[string][]Edge{}}
	managed := map[string]string{}
	for _, p := range in.Policies {
		managed[p.ARN] = p.Document
	}
	groups := map[string]inventory.Group{}
	for _, group := range in.Groups {
		groups[group.Name] = group
	}

	// add parses a document into a list, noting it as unresolved if it can't.
	add := func(id *Identity, into *[]Sourced, source, document string) bool {
		statements, err := ParsePolicy(document)
		if err != nil {
			id.Unresolved = append(id.Unresolved, source)
			return false
		}
		for i := range statements {
			*into = append(*into, Sourced{source, &statements[i]})
		}
		return true
	}
	resolve := func(id *Identity, owner, via string, attached []string, inline []inventory.InlinePolicy) {
		for _, arn := range attached {
			add(id, &id.Policies.Identity, via+arn, managed[arn]) // a missing policy fails to parse
		}
		for _, p := range inline {
			add(id, &id.Policies.Identity, owner+" (inline: "+p.Name+")", p.Document)
		}
	}
	// An unknown boundary is treated as absent, the worst case.
	bound := func(id *Identity, arn string) {
		if arn != "" {
			id.Policies.HasBoundary = add(id, &id.Policies.Boundary, "boundary → "+arn, managed[arn])
		}
	}
	insert := func(id *Identity) {
		if _, ok := g.byARN[id.ARN]; !ok {
			g.Identities = append(g.Identities, id)
			g.byARN[id.ARN] = id
		}
	}

	for _, u := range in.Users {
		id := &Identity{ARN: u.ARN, Name: u.Name, User: &u}
		resolve(id, "user/"+u.Name, "", u.AttachedPolicyARNs, u.InlinePolicies)
		for _, name := range u.GroupNames {
			group, ok := groups[name]
			if !ok {
				id.Unresolved = append(id.Unresolved, "group/"+name)
				continue
			}
			resolve(id, "group/"+name, "group/"+name+" → ", group.AttachedPolicyARNs, group.InlinePolicies)
		}
		bound(id, u.PermissionsBoundaryARN)
		insert(id)
	}

	trust := map[string][]Statement{}
	for _, r := range in.Roles {
		id := &Identity{ARN: r.ARN, Name: r.Name, Role: &r}
		resolve(id, "role/"+r.Name, "", r.AttachedPolicyARNs, r.InlinePolicies)
		bound(id, r.PermissionsBoundaryARN)
		insert(id)
		trust[r.ARN], _ = ParsePolicy(r.TrustPolicy) // unreadable trust admits no one
	}

	for _, r := range in.Roles {
		for _, id := range g.Identities {
			if id.ARN == r.ARN {
				continue
			}
			statement := TrustAdmits(trust[r.ARN], id.ARN, accountID)
			if statement == nil {
				continue
			}
			decision := id.Policies.Evaluate("sts:AssumeRole", r.ARN).Decision
			if !decision.Allows() {
				continue
			}
			e := Edge{
				From: id.ARN, To: r.ARN,
				Conditional: decision == ConditionalAllow || statement.Conditional(),
				Trust:       Sourced{"trust/" + r.Name, statement},
			}
			g.Edges = append(g.Edges, e)
			g.from[e.From] = append(g.from[e.From], e)
		}
	}
	return g
}

// TrustAdmits returns the trust statement that admits a principal of the same
// account, or nil.
func TrustAdmits(trust []Statement, principalARN, accountID string) *Statement {
	for i := range trust {
		s := &trust[i]
		if s.Effect != Allow || s.Principal == nil || !s.MatchesAction("sts:AssumeRole") {
			continue
		}
		if s.Principal.Wildcard {
			return s
		}
		for _, p := range s.Principal.Get("AWS") {
			if p == principalARN || p == accountID || p == "arn:aws:iam::"+accountID+":root" {
				return s
			}
		}
	}
	return nil
}
