package inventory

// Compute is what runs code in an account. Environment variables and user data
// are never collected: they often hold secrets.
type Compute struct {
	Instances []Instance         `json:"instances,omitempty"`
	Functions []Function         `json:"functions,omitempty"`
	Services  []ContainerService `json:"services,omitempty"`
}

// Instance is an EC2 instance.
type Instance struct {
	Region             string   `json:"region"`
	ID                 string   `json:"id"`
	Name               string   `json:"name,omitempty"`
	State              string   `json:"state"`
	VPCID              string   `json:"vpcId,omitempty"`
	SubnetID           string   `json:"subnetId,omitempty"`
	PrivateIP          string   `json:"privateIp,omitempty"`
	PublicIP           string   `json:"publicIp,omitempty"`
	SecurityGroupIDs   []string `json:"securityGroupIds,omitempty"`
	InstanceProfileARN string   `json:"instanceProfileArn,omitempty"`
	// IMDSv1 is set if the metadata service answers requests with no token.
	IMDSv1 bool `json:"imdsv1,omitempty"`
}

// Function is a Lambda function.
type Function struct {
	Region           string        `json:"region"`
	ARN              string        `json:"arn"`
	Name             string        `json:"name"`
	Runtime          string        `json:"runtime,omitempty"`
	RoleARN          string        `json:"roleArn,omitempty"`
	VPCID            string        `json:"vpcId,omitempty"`
	SubnetIDs        []string      `json:"subnetIds,omitempty"`
	SecurityGroupIDs []string      `json:"securityGroupIds,omitempty"`
	URLs             []FunctionURL `json:"urls,omitempty"`
	// Policy says who else may invoke the function.
	Policy string `json:"policy,omitempty"`
}

// FunctionURL is an HTTPS address for a function.
type FunctionURL struct {
	URL      string `json:"url"`
	AuthType string `json:"authType"` // NONE or AWS_IAM
}

// ContainerService is an ECS service.
type ContainerService struct {
	Region            string `json:"region"`
	ARN               string `json:"arn"`
	Name              string `json:"name"`
	ClusterARN        string `json:"clusterArn"`
	TaskDefinitionARN string `json:"taskDefinitionArn,omitempty"`
	// TaskRoleARN is what the containers act as. ExecutionRoleARN is what ECS
	// uses to start them.
	TaskRoleARN      string   `json:"taskRoleArn,omitempty"`
	ExecutionRoleARN string   `json:"executionRoleArn,omitempty"`
	LaunchType       string   `json:"launchType,omitempty"`
	SubnetIDs        []string `json:"subnetIds,omitempty"`
	SecurityGroupIDs []string `json:"securityGroupIds,omitempty"`
	AssignPublicIP   bool     `json:"assignPublicIp,omitempty"`
	TargetGroupARNs  []string `json:"targetGroupArns,omitempty"`
	RunningCount     int32    `json:"runningCount,omitempty"`
}
