package inventory

// Agents is what an account has in Amazon Bedrock AgentCore. Environment
// variables are never collected.
type Agents struct {
	Runtimes []Runtime     `json:"runtimes,omitempty"`
	Gateways []ToolGateway `json:"gateways,omitempty"`
}

// Runtime is an agent hosted on AgentCore Runtime.
type Runtime struct {
	Region      string `json:"region"`
	ARN         string `json:"arn"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	RoleARN     string `json:"roleArn,omitempty"`
	NetworkMode string `json:"networkMode,omitempty"` // PUBLIC or VPC
	// Authorizer is who may invoke it: AWS_IAM or CUSTOM_JWT.
	Authorizer string `json:"authorizer,omitempty"`
}

// ToolGateway is an AgentCore gateway: it offers tools to agents.
type ToolGateway struct {
	Region  string `json:"region"`
	ARN     string `json:"arn"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	RoleARN string `json:"roleArn,omitempty"`
	// Authorizer is who may call it: AWS_IAM, CUSTOM_JWT or NONE.
	Authorizer string       `json:"authorizer,omitempty"`
	Targets    []ToolTarget `json:"targets,omitempty"`
}

// ToolTarget is something a gateway calls to carry out a tool.
type ToolTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Type is lambda, mcp_server, openapi, smithy, api_gateway or other.
	Type      string   `json:"type"`
	LambdaARN string   `json:"lambdaArn,omitempty"`
	Endpoint  string   `json:"endpoint,omitempty"`
	Tools     []string `json:"tools,omitempty"`
}
