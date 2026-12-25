package iam

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// The *.gaad.json files are accounts in the shape of
// `aws iam get-account-authorization-details`. Each *.expected.json holds what
// the .NET engine, which this package was ported from, made of one.

const account = "111122223333"

type gaadPolicy struct {
	PolicyName     string
	PolicyDocument json.RawMessage
}

type gaadIdentity struct {
	Arn, UserName, GroupName, RoleName, Path string
	GroupList                                []string
	AttachedManagedPolicies                  []struct{ PolicyArn string }
	UserPolicyList                           []gaadPolicy
	GroupPolicyList                          []gaadPolicy
	RolePolicyList                           []gaadPolicy
	AssumeRolePolicyDocument                 json.RawMessage
	PermissionsBoundary                      struct{ PermissionsBoundaryArn string }
}

func load(t *testing.T, file string) inventory.IAM {
	t.Helper()
	var in struct {
		UserDetailList, GroupDetailList, RoleDetailList []gaadIdentity
		Policies                                        []struct {
			Arn, PolicyName   string
			PolicyVersionList []struct {
				IsDefaultVersion bool
				Document         json.RawMessage
			}
		}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &in); err != nil {
		t.Fatal(err)
	}
	// Documents are objects, as the CLI prints them, or URL-encoded strings.
	document := func(raw json.RawMessage) string {
		var encoded string
		if json.Unmarshal(raw, &encoded) != nil {
			return string(raw)
		}
		decoded, err := url.PathUnescape(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	attached := func(i gaadIdentity) (out []string) {
		for _, p := range i.AttachedManagedPolicies {
			out = append(out, p.PolicyArn)
		}
		return out
	}
	inline := func(policies []gaadPolicy) (out []inventory.InlinePolicy) {
		for _, p := range policies {
			out = append(out, inventory.InlinePolicy{Name: p.PolicyName, Document: document(p.PolicyDocument)})
		}
		return out
	}

	var out inventory.IAM
	for _, u := range in.UserDetailList {
		out.Users = append(out.Users, inventory.User{ARN: u.Arn, Name: u.UserName, Path: u.Path, GroupNames: u.GroupList,
			AttachedPolicyARNs: attached(u), InlinePolicies: inline(u.UserPolicyList),
			PermissionsBoundaryARN: u.PermissionsBoundary.PermissionsBoundaryArn})
	}
	for _, g := range in.GroupDetailList {
		out.Groups = append(out.Groups, inventory.Group{ARN: g.Arn, Name: g.GroupName,
			AttachedPolicyARNs: attached(g), InlinePolicies: inline(g.GroupPolicyList)})
	}
	for _, r := range in.RoleDetailList {
		out.Roles = append(out.Roles, inventory.Role{ARN: r.Arn, Name: r.RoleName, Path: r.Path,
			TrustPolicy: document(r.AssumeRolePolicyDocument), AttachedPolicyARNs: attached(r),
			InlinePolicies: inline(r.RolePolicyList), PermissionsBoundaryARN: r.PermissionsBoundary.PermissionsBoundaryArn})
	}
	for _, p := range in.Policies {
		policy := inventory.ManagedPolicy{ARN: p.Arn, Name: p.PolicyName}
		for _, v := range p.PolicyVersionList {
			if v.IsDefaultVersion {
				policy.Document = document(v.Document)
			}
		}
		out.Policies = append(out.Policies, policy)
	}
	return out
}

type parity struct {
	Access    []parityAccess `json:"access"`
	Edges     []string       `json:"edges"`
	Decisions []string       `json:"decisions"`
}

type parityAccess struct {
	ARN           string   `json:"arn"`
	BlastRadius   int      `json:"blastRadius"`
	Admin         bool     `json:"admin"`
	NearAdmin     bool     `json:"nearAdmin"`
	ServiceLinked bool     `json:"serviceLinked"`
	Escalations   []string `json:"escalations"`
	Destructive   []string `json:"destructive"`
	SensitiveRead []string `json:"sensitiveRead"`
	Reachable     []string `json:"reachable"`
	AdminVia      string   `json:"adminVia"`
	Unresolved    []string `json:"unresolved"`
}

func TestMatchesDotNetEngine(t *testing.T) {
	var requests struct{ Actions, Resources []string }
	read(t, "testdata/requests.json", &requests)
	files, err := filepath.Glob("testdata/*.gaad.json")
	if err != nil || len(files) < 4 {
		t.Fatalf("fixtures: %v %v", files, err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			var want parity
			read(t, strings.Replace(file, ".gaad.json", ".expected.json", 1), &want)
			g := Build(account, load(t, file))

			access := Analyze(g)
			if len(access) != len(want.Access) {
				t.Fatalf("%d identities, want %d", len(access), len(want.Access))
			}
			for i, a := range access {
				id, _ := g.Identity(a.ARN)
				got := parityAccess{a.ARN, a.BlastRadius, a.Admin, a.NearAdmin, a.ServiceLinked,
					list(a.Escalations), list(a.Destructive), list(a.SensitiveRead), list(a.Reachable), a.AdminVia, list(id.Unresolved)}
				if !reflect.DeepEqual(got, want.Access[i]) {
					t.Errorf("access\n got %+v\nwant %+v", got, want.Access[i])
				}
			}

			var edges []string
			for _, e := range g.Edges {
				line := e.From + " > " + e.To
				if e.Conditional {
					line += " ?"
				}
				edges = append(edges, line)
			}
			slices.Sort(edges)
			if !slices.Equal(edges, want.Edges) {
				t.Errorf("edges\n got %v\nwant %v", edges, want.Edges)
			}

			var decisions []string
			for _, a := range access {
				id, _ := g.Identity(a.ARN)
				var results []string
				for _, action := range requests.Actions {
					for _, resource := range requests.Resources {
						r := id.Policies.Evaluate(action, resource)
						results = append(results, fmt.Sprintf("%c%d", "IECA"[r.Decision], len(r.Evidence)))
					}
				}
				decisions = append(decisions, a.ARN+" "+strings.Join(results, ","))
			}
			for i, line := range decisions {
				if i < len(want.Decisions) && line != want.Decisions[i] {
					t.Errorf("decisions\n got %s\nwant %s", line, want.Decisions[i])
				}
			}
			if len(decisions) != len(want.Decisions) {
				t.Errorf("%d decision lines, want %d", len(decisions), len(want.Decisions))
			}
		})
	}
}

func read(t *testing.T, file string, into any) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

// list matches the expected files, which write an empty list as [].
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
