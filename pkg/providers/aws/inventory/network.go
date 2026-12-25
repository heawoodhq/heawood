// Package inventory describes what was read from an AWS account. It is plain
// data with no SDK, so that analysis can be tested without one.
package inventory

// Network is the network configuration of an account, across regions.
type Network struct {
	VPCs                       []VPC              `json:"vpcs,omitempty"`
	Subnets                    []Subnet           `json:"subnets,omitempty"`
	RouteTables                []RouteTable       `json:"routeTables,omitempty"`
	InternetGateways           []Gateway          `json:"internetGateways,omitempty"`
	EgressOnlyInternetGateways []Gateway          `json:"egressOnlyInternetGateways,omitempty"`
	NATGateways                []NATGateway       `json:"natGateways,omitempty"`
	SecurityGroups             []SecurityGroup    `json:"securityGroups,omitempty"`
	NetworkACLs                []NetworkACL       `json:"networkAcls,omitempty"`
	NetworkInterfaces          []NetworkInterface `json:"networkInterfaces,omitempty"`
	LoadBalancers              []LoadBalancer     `json:"loadBalancers,omitempty"`
	TargetGroups               []TargetGroup      `json:"targetGroups,omitempty"`
}

// VPC is a virtual network.
type VPC struct {
	Region         string            `json:"region"`
	ID             string            `json:"id"`
	IsDefault      bool              `json:"isDefault,omitempty"`
	CIDRBlocks     []string          `json:"cidrBlocks,omitempty"`
	IPv6CIDRBlocks []string          `json:"ipv6CidrBlocks,omitempty"`
	Tags           map[string]string `json:"tags,omitempty"`
}

// Subnet is part of a VPC.
type Subnet struct {
	Region                      string            `json:"region"`
	ID                          string            `json:"id"`
	VPCID                       string            `json:"vpcId"`
	AvailabilityZone            string            `json:"availabilityZone,omitempty"`
	CIDRBlock                   string            `json:"cidrBlock,omitempty"`
	IPv6CIDRBlocks              []string          `json:"ipv6CidrBlocks,omitempty"`
	MapPublicIPOnLaunch         bool              `json:"mapPublicIpOnLaunch,omitempty"`
	AssignIPv6AddressOnCreation bool              `json:"assignIpv6AddressOnCreation,omitempty"`
	Tags                        map[string]string `json:"tags,omitempty"`
}

// RouteTable says where traffic leaving its subnets goes.
type RouteTable struct {
	Region string `json:"region"`
	ID     string `json:"id"`
	VPCID  string `json:"vpcId"`
	// IsMain marks the table used by every subnet with no association of its own.
	IsMain    bool     `json:"isMain,omitempty"`
	SubnetIDs []string `json:"subnetIds,omitempty"`
	Routes    []Route  `json:"routes,omitempty"`
}

// Route target types.
const (
	TargetLocal            = "local"
	TargetInternetGateway  = "igw"
	TargetEgressOnly       = "eigw"
	TargetNATGateway       = "nat"
	TargetVirtualGateway   = "vgw"
	TargetTransitGateway   = "tgw"
	TargetPeering          = "pcx"
	TargetNetworkInterface = "eni"
	TargetInstance         = "instance"
	TargetVPCEndpoint      = "vpce"
	TargetOther            = "other"
)

// Route is one entry in a route table.
type Route struct {
	DestinationCIDR         string `json:"destinationCidr,omitempty"`
	DestinationIPv6CIDR     string `json:"destinationIpv6Cidr,omitempty"`
	DestinationPrefixListID string `json:"destinationPrefixListId,omitempty"`
	TargetType              string `json:"targetType"`
	TargetID                string `json:"targetId,omitempty"`
	State                   string `json:"state,omitempty"` // active or blackhole
}

// Gateway is an internet gateway, of either kind.
type Gateway struct {
	Region string   `json:"region"`
	ID     string   `json:"id"`
	VPCIDs []string `json:"vpcIds,omitempty"`
}

// NATGateway lets private subnets open connections outwards.
type NATGateway struct {
	Region           string   `json:"region"`
	ID               string   `json:"id"`
	VPCID            string   `json:"vpcId,omitempty"`
	SubnetID         string   `json:"subnetId,omitempty"`
	State            string   `json:"state,omitempty"`
	ConnectivityType string   `json:"connectivityType,omitempty"` // public or private
	PublicIPs        []string `json:"publicIps,omitempty"`
}

// SecurityGroup is a stateful firewall around network interfaces.
type SecurityGroup struct {
	Region  string              `json:"region"`
	ID      string              `json:"id"`
	Name    string              `json:"name"`
	VPCID   string              `json:"vpcId,omitempty"`
	Ingress []SecurityGroupRule `json:"ingress,omitempty"`
	Egress  []SecurityGroupRule `json:"egress,omitempty"`
	Tags    map[string]string   `json:"tags,omitempty"`
}

// SecurityGroupRule allows one source or destination; exactly one of CIDR,
// IPv6CIDR, PrefixListID and GroupID is set. Protocol "-1" means every protocol
// and port. Ports are nil when the protocol has none or all are allowed.
type SecurityGroupRule struct {
	Protocol     string `json:"protocol"`
	FromPort     *int32 `json:"fromPort,omitempty"`
	ToPort       *int32 `json:"toPort,omitempty"`
	CIDR         string `json:"cidr,omitempty"`
	IPv6CIDR     string `json:"ipv6Cidr,omitempty"`
	PrefixListID string `json:"prefixListId,omitempty"`
	GroupID      string `json:"groupId,omitempty"`
}

// NetworkACL is a stateless firewall around subnets.
type NetworkACL struct {
	Region    string     `json:"region"`
	ID        string     `json:"id"`
	VPCID     string     `json:"vpcId,omitempty"`
	IsDefault bool       `json:"isDefault,omitempty"`
	SubnetIDs []string   `json:"subnetIds,omitempty"`
	Entries   []ACLEntry `json:"entries,omitempty"`
}

// ACLEntry is one rule. Entries are evaluated in number order and the first
// match wins.
type ACLEntry struct {
	RuleNumber int32  `json:"ruleNumber"`
	Egress     bool   `json:"egress,omitempty"`
	Action     string `json:"action"` // allow or deny
	Protocol   string `json:"protocol"`
	CIDR       string `json:"cidr,omitempty"`
	IPv6CIDR   string `json:"ipv6Cidr,omitempty"`
	FromPort   *int32 `json:"fromPort,omitempty"`
	ToPort     *int32 `json:"toPort,omitempty"`
}

// NetworkInterface connects something to a subnet, and carries its addresses.
type NetworkInterface struct {
	Region           string   `json:"region"`
	ID               string   `json:"id"`
	Type             string   `json:"type,omitempty"`
	VPCID            string   `json:"vpcId,omitempty"`
	SubnetID         string   `json:"subnetId,omitempty"`
	PrivateIP        string   `json:"privateIp,omitempty"`
	PublicIP         string   `json:"publicIp,omitempty"`
	IPv6Addresses    []string `json:"ipv6Addresses,omitempty"`
	SecurityGroupIDs []string `json:"securityGroupIds,omitempty"`
	InstanceID       string   `json:"instanceId,omitempty"`
	// RequesterID names the AWS service that manages the interface, if one does.
	RequesterID string `json:"requesterId,omitempty"`
}

// LoadBalancer is an application, network or gateway load balancer.
type LoadBalancer struct {
	Region           string     `json:"region"`
	ARN              string     `json:"arn"`
	Name             string     `json:"name"`
	Type             string     `json:"type"`
	Scheme           string     `json:"scheme"` // internet-facing or internal
	DNSName          string     `json:"dnsName,omitempty"`
	VPCID            string     `json:"vpcId,omitempty"`
	SubnetIDs        []string   `json:"subnetIds,omitempty"`
	SecurityGroupIDs []string   `json:"securityGroupIds,omitempty"`
	Listeners        []Listener `json:"listeners,omitempty"`
}

// Listener accepts connections on a port of a load balancer.
type Listener struct {
	ARN            string   `json:"arn"`
	Protocol       string   `json:"protocol,omitempty"`
	Port           int32    `json:"port,omitempty"`
	DefaultActions []Action `json:"defaultActions,omitempty"`
	// RuleActions come from the listener's other rules (application load
	// balancers only). Each applies only to requests that match its rule.
	RuleActions []Action `json:"ruleActions,omitempty"`
}

// Action is what a listener does with a connection.
type Action struct {
	Type            string   `json:"type"`
	TargetGroupARNs []string `json:"targetGroupArns,omitempty"`
}

// TargetGroup is a set of backends.
type TargetGroup struct {
	Region           string   `json:"region"`
	ARN              string   `json:"arn"`
	Name             string   `json:"name"`
	Protocol         string   `json:"protocol,omitempty"`
	Port             int32    `json:"port,omitempty"`
	TargetType       string   `json:"targetType,omitempty"` // instance, ip, lambda or alb
	VPCID            string   `json:"vpcId,omitempty"`
	LoadBalancerARNs []string `json:"loadBalancerArns,omitempty"`
	Targets          []Target `json:"targets,omitempty"`
}

// Target is one backend: an instance ID, IP address or ARN.
type Target struct {
	ID     string `json:"id"`
	Port   int32  `json:"port,omitempty"`
	Health string `json:"health,omitempty"`
}
