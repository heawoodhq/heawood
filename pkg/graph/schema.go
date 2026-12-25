// Package graph holds the node and edge model and finds paths through it.
package graph

import "github.com/heawoodhq/heawood/pkg/cloud"

// NodeID identifies a node. It is the provider's globally unique name for the
// resource, such as an AWS ARN, so that it stays the same from one snapshot to
// the next. Things with no such name, such as the internet, use a fixed one.
type NodeID string

// Internet is the ID of the node that stands for anyone on the internet.
const Internet NodeID = "internet"

// NodeKind says what a node is, in terms that hold for any cloud.
type NodeKind string

const (
	KindInternet     NodeKind = "internet"
	KindLoadBalancer NodeKind = "load_balancer"
	KindInstance     NodeKind = "instance"
	KindFunction     NodeKind = "function"
	KindContainer    NodeKind = "container"
	KindRole         NodeKind = "role"
	KindUser         NodeKind = "user"
	KindAgent        NodeKind = "agent"
	KindGateway      NodeKind = "gateway"
	KindTool         NodeKind = "tool"
	KindBucket       NodeKind = "bucket"
	KindDatabase     NodeKind = "database"
	KindSecret       NodeKind = "secret"
	KindParameter    NodeKind = "parameter"
)

// EdgeKind says what the source of an edge can do to its target.
type EdgeKind string

const (
	EdgeReaches   EdgeKind = "reaches"    // can open a network connection to
	EdgeRunsAs    EdgeKind = "runs_as"    // uses the permissions of
	EdgeCanAssume EdgeKind = "can_assume" // can take on the identity
	EdgeInvokes   EdgeKind = "invokes"    // can call
	EdgeCanRead   EdgeKind = "can_read"
	EdgeCanWrite  EdgeKind = "can_write"
	EdgeCanDelete EdgeKind = "can_delete"
)

// Node is a resource or principal.
type Node struct {
	ID   NodeID   `json:"id"`
	Kind NodeKind `json:"kind"`
	Name string   `json:"name,omitempty"`
	// Provider is empty for nodes that belong to no cloud, such as the internet.
	Provider cloud.Name `json:"provider,omitempty"`
	// Account is an AWS account, Azure subscription or GCP project.
	Account string            `json:"account,omitempty"`
	Region  string            `json:"region,omitempty"`
	Props   map[string]string `json:"props,omitempty"`
}

// Edge is a directed relationship. There is at most one edge for a given source,
// target and kind; details such as ports or conditions go in Props.
type Edge struct {
	From  NodeID            `json:"from"`
	To    NodeID            `json:"to"`
	Kind  EdgeKind          `json:"kind"`
	Props map[string]string `json:"props,omitempty"`
}
