// Package graph holds the node and edge model and finds paths through it.
package graph

// NodeID identifies a node. For AWS resources it is the ARN, so that it stays the
// same from one snapshot to the next. Things with no ARN, such as the internet,
// use a fixed name.
type NodeID string

// Internet is the ID of the node that stands for anyone on the internet.
const Internet NodeID = "internet"

// NodeKind says what a node is.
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
	EdgeCanAssume EdgeKind = "can_assume" // can assume the role
	EdgeInvokes   EdgeKind = "invokes"    // can call
	EdgeCanRead   EdgeKind = "can_read"
	EdgeCanWrite  EdgeKind = "can_write"
	EdgeCanDelete EdgeKind = "can_delete"
)

// Node is a resource or principal.
type Node struct {
	ID      NodeID
	Kind    NodeKind
	Name    string
	Account string
	Region  string
	Props   map[string]string
}

// Edge is a directed relationship. There is at most one edge for a given source,
// target and kind; details such as ports or conditions go in Props.
type Edge struct {
	From  NodeID
	To    NodeID
	Kind  EdgeKind
	Props map[string]string
}
