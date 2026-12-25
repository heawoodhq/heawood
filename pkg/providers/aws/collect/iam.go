package collect

import (
	"cmp"
	"context"
	"errors"
	"github.com/heawoodhq/heawood/pkg/cloud"
	"net/url"
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// IAMAPI is the part of IAM the collector uses.
type IAMAPI interface {
	iam.GetAccountAuthorizationDetailsAPIClient
}

// Limitations for IAM have this in place of a region.
const global = "global"

// IAM reads the account's users, groups, roles and policies. As with Network, a
// failure is reported as a limitation, what was read is kept, and the error is
// non-nil only if ctx is done.
func (c *Collector) IAM(ctx context.Context) (inventory.IAM, []cloud.Limitation, error) {
	var (
		out inventory.IAM
		lim limitations
	)
	const operation = "iam:GetAccountAuthorizationDetails"
	// document decodes a policy document, which IAM returns URL-encoded.
	document := func(in *string) string {
		s := str(in)
		if !strings.HasPrefix(s, "%") {
			return s
		}
		decoded, err := url.PathUnescape(s) // unlike QueryUnescape, leaves + alone
		if err != nil {
			lim.add(global, operation, errors.New("a policy document could not be decoded"))
			return ""
		}
		return decoded
	}
	inline := func(in []iamtypes.PolicyDetail) []inventory.InlinePolicy {
		var out []inventory.InlinePolicy
		for _, p := range in {
			out = append(out, inventory.InlinePolicy{Name: str(p.PolicyName), Document: document(p.PolicyDocument)})
		}
		slices.SortFunc(out, func(a, b inventory.InlinePolicy) int { return cmp.Compare(a.Name, b.Name) })
		return out
	}

	paginator := iam.NewGetAccountAuthorizationDetailsPaginator(c.Identity(),
		&iam.GetAccountAuthorizationDetailsInput{MaxItems: awssdk.Int32(1000)})
	err := pages(ctx, paginator, func(page *iam.GetAccountAuthorizationDetailsOutput) {
		for _, u := range page.UserDetailList {
			out.Users = append(out.Users, inventory.User{
				ARN: str(u.Arn), Name: str(u.UserName), Path: cmp.Or(str(u.Path), "/"), CreatedAt: u.CreateDate,
				AttachedPolicyARNs: attached(u.AttachedManagedPolicies), InlinePolicies: inline(u.UserPolicyList),
				GroupNames: u.GroupList, PermissionsBoundaryARN: boundary(u.PermissionsBoundary),
			})
		}
		for _, g := range page.GroupDetailList {
			out.Groups = append(out.Groups, inventory.Group{
				ARN: str(g.Arn), Name: str(g.GroupName), Path: cmp.Or(str(g.Path), "/"),
				AttachedPolicyARNs: attached(g.AttachedManagedPolicies), InlinePolicies: inline(g.GroupPolicyList),
			})
		}
		for _, r := range page.RoleDetailList {
			role := inventory.Role{
				ARN: str(r.Arn), Name: str(r.RoleName), Path: cmp.Or(str(r.Path), "/"), CreatedAt: r.CreateDate,
				TrustPolicy:        document(r.AssumeRolePolicyDocument),
				AttachedPolicyARNs: attached(r.AttachedManagedPolicies), InlinePolicies: inline(r.RolePolicyList),
				PermissionsBoundaryARN: boundary(r.PermissionsBoundary),
			}
			if r.RoleLastUsed != nil {
				role.LastUsedAt = r.RoleLastUsed.LastUsedDate
			}
			for _, p := range r.InstanceProfileList {
				role.InstanceProfileARNs = append(role.InstanceProfileARNs, str(p.Arn))
			}
			slices.Sort(role.InstanceProfileARNs)
			out.Roles = append(out.Roles, role)
		}
		for _, p := range page.Policies {
			policy := inventory.ManagedPolicy{ARN: str(p.Arn), Name: str(p.PolicyName), Path: cmp.Or(str(p.Path), "/")}
			for _, v := range p.PolicyVersionList {
				if v.IsDefaultVersion {
					policy.Document = document(v.Document)
				}
			}
			out.Policies = append(out.Policies, policy)
		}
	})
	if err != nil {
		lim.add(global, operation, err)
	}
	if err := ctx.Err(); err != nil {
		return inventory.IAM{}, nil, err
	}

	slices.SortFunc(out.Users, func(a, b inventory.User) int { return cmp.Compare(a.ARN, b.ARN) })
	slices.SortFunc(out.Groups, func(a, b inventory.Group) int { return cmp.Compare(a.ARN, b.ARN) })
	slices.SortFunc(out.Roles, func(a, b inventory.Role) int { return cmp.Compare(a.ARN, b.ARN) })
	slices.SortFunc(out.Policies, func(a, b inventory.ManagedPolicy) int { return cmp.Compare(a.ARN, b.ARN) })
	return out, lim.list, nil
}

func attached(in []iamtypes.AttachedPolicy) []string {
	var out []string
	for _, p := range in {
		out = append(out, str(p.PolicyArn))
	}
	slices.Sort(out)
	return out
}

func boundary(b *iamtypes.AttachedPermissionsBoundary) string {
	if b == nil {
		return ""
	}
	return str(b.PermissionsBoundaryArn)
}
