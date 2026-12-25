package inventory

import "time"

// IAM is the identity configuration of an account. IAM is global, so it has no
// regions. Policy documents are JSON, already decoded.
type IAM struct {
	Users    []User          `json:"users,omitempty"`
	Groups   []Group         `json:"groups,omitempty"`
	Roles    []Role          `json:"roles,omitempty"`
	Policies []ManagedPolicy `json:"policies,omitempty"`
}

// InlinePolicy is a policy that belongs to one user, group or role.
type InlinePolicy struct {
	Name     string `json:"name"`
	Document string `json:"document"`
}

// User is an IAM user.
type User struct {
	ARN                    string         `json:"arn"`
	Name                   string         `json:"name"`
	Path                   string         `json:"path"`
	CreatedAt              *time.Time     `json:"createdAt,omitempty"`
	AttachedPolicyARNs     []string       `json:"attachedPolicyArns,omitempty"`
	InlinePolicies         []InlinePolicy `json:"inlinePolicies,omitempty"`
	GroupNames             []string       `json:"groupNames,omitempty"`
	PermissionsBoundaryARN string         `json:"permissionsBoundaryArn,omitempty"`
}

// Group is an IAM group.
type Group struct {
	ARN                string         `json:"arn"`
	Name               string         `json:"name"`
	Path               string         `json:"path"`
	AttachedPolicyARNs []string       `json:"attachedPolicyArns,omitempty"`
	InlinePolicies     []InlinePolicy `json:"inlinePolicies,omitempty"`
}

// Role is an IAM role.
type Role struct {
	ARN       string     `json:"arn"`
	Name      string     `json:"name"`
	Path      string     `json:"path"`
	CreatedAt *time.Time `json:"createdAt,omitempty"`
	// TrustPolicy says who may assume the role.
	TrustPolicy            string         `json:"trustPolicy,omitempty"`
	AttachedPolicyARNs     []string       `json:"attachedPolicyArns,omitempty"`
	InlinePolicies         []InlinePolicy `json:"inlinePolicies,omitempty"`
	PermissionsBoundaryARN string         `json:"permissionsBoundaryArn,omitempty"`
	LastUsedAt             *time.Time     `json:"lastUsedAt,omitempty"`
	// InstanceProfileARNs are the profiles that hand this role to EC2 instances.
	InstanceProfileARNs []string `json:"instanceProfileArns,omitempty"`
}

// ManagedPolicy is a policy that can be attached to many identities.
type ManagedPolicy struct {
	ARN  string `json:"arn"`
	Name string `json:"name"`
	Path string `json:"path"`
	// Document is the default version, the one in force.
	Document string `json:"document,omitempty"`
}
