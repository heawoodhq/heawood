package inventory

// Data is where an account keeps things. Only names and configuration are
// collected: never rows, objects, secret values or parameter values.
type Data struct {
	Buckets []Bucket `json:"buckets,omitempty"`
	// AccountPublicAccessBlock applies to every bucket in the account.
	AccountPublicAccessBlock *PublicAccessBlock `json:"accountPublicAccessBlock,omitempty"`
	Databases                []Database         `json:"databases,omitempty"`
	Secrets                  []Secret           `json:"secrets,omitempty"`
	Parameters               []Parameter        `json:"parameters,omitempty"`
}

// PublicAccessBlock is S3's switch against public access.
type PublicAccessBlock struct {
	BlockPublicACLs       bool `json:"blockPublicAcls,omitempty"`
	IgnorePublicACLs      bool `json:"ignorePublicAcls,omitempty"`
	BlockPublicPolicy     bool `json:"blockPublicPolicy,omitempty"`
	RestrictPublicBuckets bool `json:"restrictPublicBuckets,omitempty"`
}

// Bucket is an S3 bucket.
type Bucket struct {
	Name              string             `json:"name"`
	ARN               string             `json:"arn"`
	Region            string             `json:"region,omitempty"`
	PublicAccessBlock *PublicAccessBlock `json:"publicAccessBlock,omitempty"`
	Policy            string             `json:"policy,omitempty"`
	// PublicACL lists the permissions the ACL gives to everyone, or to anyone
	// with an AWS account.
	PublicACL []string `json:"publicAcl,omitempty"`
}

// Database is an RDS instance, including a member of an Aurora cluster.
type Database struct {
	Region             string   `json:"region"`
	ARN                string   `json:"arn"`
	ID                 string   `json:"id"`
	ClusterID          string   `json:"clusterId,omitempty"`
	Engine             string   `json:"engine,omitempty"`
	Port               int32    `json:"port,omitempty"`
	PubliclyAccessible bool     `json:"publiclyAccessible,omitempty"`
	Encrypted          bool     `json:"encrypted,omitempty"`
	SubnetIDs          []string `json:"subnetIds,omitempty"`
	SecurityGroupIDs   []string `json:"securityGroupIds,omitempty"`
}

// Secret is a Secrets Manager secret, without its value.
type Secret struct {
	Region          string `json:"region"`
	ARN             string `json:"arn"`
	Name            string `json:"name"`
	RotationEnabled bool   `json:"rotationEnabled,omitempty"`
}

// Parameter is an SSM parameter, without its value.
type Parameter struct {
	Region string `json:"region"`
	ARN    string `json:"arn"`
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"` // String, StringList or SecureString
}
