package iam

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

//go:embed catalog.json
var catalogJSON string

type probe struct{ Action, Resource string }

type escalation struct {
	ID      string
	Actions []string
}

// catalog is the list of high-risk actions. Its probe resources have names that
// no real resource would, so an allow means any resource can be acted on.
type catalog struct {
	AdminProbe          probe
	IAMAdminProbe       probe
	PrivilegeEscalation []escalation
	ProbeResources      map[string]string
	Destructive         []probe
	SensitiveRead       []probe
}

func loadCatalog(accountID string) catalog {
	var c catalog
	// The file is embedded and covered by tests.
	if err := json.Unmarshal([]byte(strings.ReplaceAll(catalogJSON, "{account}", accountID)), &c); err != nil {
		panic("iam: embedded catalog: " + err.Error())
	}
	return c
}

// Access is what one identity can do.
type Access struct {
	ARN string
	// BlastRadius is 0 to 100, counting roles that can be assumed.
	BlastRadius   int
	Admin         bool
	NearAdmin     bool
	ServiceLinked bool
	// Escalations are ways to become admin, and Destructive and SensitiveRead
	// the risky actions allowed. All are empty for an admin.
	Escalations   []string
	Destructive   []string
	SensitiveRead []string
	// Reachable lists assumable roles, sorted. AdminVia is the nearest of them
	// that is an admin.
	Reachable []string
	AdminVia  string
}

// score is the blast radius of an identity's own policies.
func (a *Access) score() int {
	switch {
	case a.Admin:
		return 100
	case len(a.Escalations) > 0:
		return 90
	case a.NearAdmin:
		return 85
	}
	return min(80, len(a.Destructive)*6+len(a.SensitiveRead)*4)
}

func (c *catalog) access(id *Identity) *Access {
	p := &id.Policies
	allows := func(x probe) bool { return p.Evaluate(x.Action, x.Resource).Decision.Allows() }
	anyAction := allows(c.AdminProbe)
	a := &Access{ARN: id.ARN, ServiceLinked: id.ServiceLinked()}
	a.Admin = anyAction && allows(c.IAMAdminProbe)
	if a.Admin {
		return a
	}
	a.NearAdmin = anyAction
	for _, e := range c.PrivilegeEscalation {
		all := !slices.ContainsFunc(e.Actions, func(action string) bool {
			resource, ok := c.ProbeResources[action]
			if !ok {
				resource = "*"
			}
			return !allows(probe{action, resource})
		})
		if all {
			a.Escalations = append(a.Escalations, e.ID)
		}
	}
	for _, x := range c.Destructive {
		if allows(x) {
			a.Destructive = append(a.Destructive, x.Action)
		}
	}
	for _, x := range c.SensitiveRead {
		if allows(x) {
			a.SensitiveRead = append(a.SensitiveRead, x.Action)
		}
	}
	return a
}

// Analyze works out what every identity can do, ordered by ARN.
func Analyze(g *Graph) []Access {
	c := loadCatalog(g.AccountID)
	own := map[string]*Access{}
	for _, id := range g.Identities {
		own[id.ARN] = c.access(id)
	}
	out := make([]Access, 0, len(g.Identities))
	for _, id := range g.Identities {
		a := *own[id.ARN]
		blast, hops := a.score(), 0
		for _, r := range g.Reachable(id.ARN) {
			a.Reachable = append(a.Reachable, r.ARN)
			other := own[r.ARN]
			blast = max(blast, other.score())
			if other.Admin && (a.AdminVia == "" || len(r.Path) < hops) {
				a.AdminVia, hops = r.ARN, len(r.Path)
			}
		}
		slices.Sort(a.Reachable)
		// A service-linked role can't be taken over, so only its own reach counts.
		a.BlastRadius = blast
		if a.ServiceLinked {
			a.BlastRadius = own[id.ARN].score()
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b Access) int { return strings.Compare(a.ARN, b.ARN) })
	return out
}
