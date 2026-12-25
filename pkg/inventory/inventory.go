// Package inventory describes what was read from a cloud account. It is plain
// data with no cloud SDK, so that analysis can be tested without one.
package inventory

// Limitation records something that could not be read. Nothing in that scope can
// be assumed absent.
type Limitation struct {
	Region    string `json:"region"`
	Operation string `json:"operation"` // for example ec2:DescribeVpcs
	Reason    string `json:"reason"`
}

func (l Limitation) String() string {
	return l.Region + " " + l.Operation + ": " + l.Reason
}
