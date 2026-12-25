package iam

import (
	"slices"
	"testing"

	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

func TestMatch(t *testing.T) {
	for _, tt := range []struct {
		pattern, action string
		want            bool
	}{
		{"*", "s3:GetObject", true}, {"s3:*", "s3:GetObject", true}, {"s3:Get*", "s3:GetObject", true},
		{"s3:get*", "S3:GETOBJECT", true}, {"s3:Get*", "s3:PutObject", false}, {"s3:?etObject", "s3:GetObject", true},
		{"iam:*Policy", "iam:PutRolePolicy", true}, {"iam:*Policy", "iam:PutRolePolicyX", false},
	} {
		if got := MatchAction(tt.pattern, tt.action); got != tt.want {
			t.Errorf("MatchAction(%q, %q) = %v", tt.pattern, tt.action, got)
		}
	}
	for _, tt := range []struct {
		pattern, resource string
		want              bool
	}{
		{"arn:aws:s3:::reports/*", "arn:aws:s3:::reports/2026/q3.csv", true},
		{"arn:aws:s3:::reports/*", "arn:aws:s3:::Reports/2026/q3.csv", false},
		{"arn:aws:iam::*:role/ops-*", "arn:aws:iam::111122223333:role/ops-admin", true},
	} {
		if got := MatchResource(tt.pattern, tt.resource); got != tt.want {
			t.Errorf("MatchResource(%q, %q) = %v", tt.pattern, tt.resource, got)
		}
	}
}

func TestParsePolicy(t *testing.T) {
	s, err := ParsePolicy(`{"statement":{"effect":"deny","Principal":"*","Action":"sts:AssumeRole",
		"Condition":{"StringEquals":{"aws:SourceVpc":["vpc-1","vpc-2"],"aws:PrincipalOrgID":"o-1"},"Bool":{"aws:SecureTransport":false}}}}`)
	if err != nil || len(s) != 1 {
		t.Fatal(s, err)
	}
	if s[0].Effect != Deny || !s[0].Principal.Wildcard || !s[0].MatchesResource("anything") {
		t.Errorf("%+v", s[0])
	}
	if c := s[0].Conditions; len(c) != 3 || !slices.Equal(c[0].Values, []string{"false"}) || len(c[2].Values) != 2 {
		t.Errorf("conditions %+v", c)
	}
	// An empty list and a missing element differ: the first matches nothing.
	s, err = ParsePolicy(`{"Statement":[null,{"Effect":"Allow","Action":[],"Resource":[]}]}`)
	if err != nil || len(s) != 1 || s[0].MatchesAction("s3:GetObject") || s[0].MatchesResource("x") {
		t.Errorf("empty lists: %+v %v", s, err)
	}
	for _, bad := range []string{
		"", "not json", "[1,2]", "{", `{"Statement":1}`, `{"Statement":["x"]}`, `{"Statement":{"Effect":1}}`,
		`{"Statement":{"Sid":{}}}`, `{"Statement":{"Action":{}}}`, `{"Statement":{"Principal":[]}}`,
		`{"Statement":{"Principal":{"AWS":{}}}}`, `{"Statement":{"NotPrincipal":1}}`, `{"Statement":{"Condition":{"Bool":{"k":{}}}}}`,
	} {
		if _, err := ParsePolicy(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestUnreadablePoliciesAreRecorded(t *testing.T) {
	g := Build(account, inventory.IAM{Roles: []inventory.Role{{
		ARN: "arn:aws:iam::111122223333:role/a", Name: "a", TrustPolicy: "broken",
		AttachedPolicyARNs: []string{"gone"}, InlinePolicies: []inventory.InlinePolicy{{Name: "bad", Document: "{"}},
		PermissionsBoundaryARN: "gone-too",
	}}})
	id := g.Identities[0]
	want := []string{"gone", "role/a (inline: bad)", "boundary → gone-too"}
	if !slices.Equal(id.Unresolved, want) || id.Policies.HasBoundary || len(g.Edges) != 0 {
		t.Errorf("%v, boundary %v, edges %v", id.Unresolved, id.Policies.HasBoundary, g.Edges)
	}
}

func TestDecisionNames(t *testing.T) {
	if Allowed.String() != "Allow" || ImplicitDeny.String() != "ImplicitDeny" {
		t.Error(Allowed, ImplicitDeny)
	}
}
