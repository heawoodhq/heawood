// Package cloud holds what every cloud provider has in common. Anything that is
// particular to one provider belongs under pkg/providers.
package cloud

// Name identifies a cloud.
type Name string

// The clouds that are supported.
const AWS Name = "aws"

// Limitation records something that could not be read. Nothing in that scope can
// be assumed absent.
type Limitation struct {
	// Region is the provider's region or location, or "global".
	Region    string `json:"region"`
	Operation string `json:"operation"` // for example ec2:DescribeVpcs
	Reason    string `json:"reason"`
}

func (l Limitation) String() string {
	return l.Region + " " + l.Operation + ": " + l.Reason
}
