package aws

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/heawoodhq/heawood/pkg/providers/aws/inventory"
)

// attrs are a resource's attributes as a plan gives them.
type attrs map[string]any

func (a attrs) str(key string) string {
	s, _ := a[key].(string)
	return s
}

func (a attrs) truth(key string) bool {
	b, _ := a[key].(bool)
	return b
}

func (a attrs) num(key string) (int32, bool) {
	f, ok := a[key].(float64)
	return int32(f), ok
}

func (a attrs) strings(key string) []string {
	list, _ := a[key].([]any)
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// blocks returns a nested block, which a plan gives as a list.
func (a attrs) blocks(key string) []attrs {
	list, _ := a[key].([]any)
	var out []attrs
	for _, v := range list {
		if m, ok := v.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

type tfPlan struct {
	FormatVersion   string     `json:"format_version"`
	ResourceChanges []tfChange `json:"resource_changes"`
	Configuration   struct {
		ProviderConfig map[string]struct {
			Name        string `json:"name"`
			Expressions struct {
				Region struct {
					Constant string `json:"constant_value"`
				} `json:"region"`
			} `json:"expressions"`
		} `json:"provider_config"`
		RootModule tfModule `json:"root_module"`
	} `json:"configuration"`
}

type tfChange struct {
	Address string `json:"address"`
	Module  string `json:"module_address"`
	Mode    string `json:"mode"`
	Type    string `json:"type"`
	Change  struct {
		Actions      []string       `json:"actions"`
		Before       attrs          `json:"before"`
		After        attrs          `json:"after"`
		AfterUnknown map[string]any `json:"after_unknown"`
	} `json:"change"`
}

type tfModule struct {
	Resources []struct {
		Address     string                     `json:"address"`
		Expressions map[string]json.RawMessage `json:"expressions"`
	} `json:"resources"`
	ModuleCalls map[string]struct {
		Module tfModule `json:"module"`
	} `json:"module_calls"`
}

// references maps each resource's address to the references of each attribute.
func (m tfModule) references(prefix string, into map[string]map[string][]string) {
	for _, r := range m.Resources {
		byAttr := map[string][]string{}
		for name, raw := range r.Expressions {
			var e struct {
				References []string `json:"references"`
			}
			if json.Unmarshal(raw, &e) == nil {
				for _, ref := range e.References {
					byAttr[name] = append(byAttr[name], prefix+ref)
				}
			}
		}
		into[prefix+r.Address] = byAttr
	}
	for name, call := range m.ModuleCalls {
		call.Module.references(prefix+"module."+name+".", into)
	}
}

// unindexed drops count and for_each keys from an address.
func unindexed(address string) string {
	for {
		open := strings.IndexByte(address, '[')
		if open < 0 {
			return address
		}
		end := strings.IndexByte(address[open:], ']')
		if end < 0 {
			return address
		}
		address = address[:open] + address[open+end+1:]
	}
}

// The resource types that are modelled, in the order they are applied, so that
// what is referred to exists first.
var tfTypes = []string{
	"aws_internet_gateway", "aws_nat_gateway", "aws_subnet", "aws_route_table", "aws_route", "aws_route_table_association",
	"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
	"aws_iam_policy", "aws_iam_role", "aws_iam_user", "aws_iam_instance_profile",
	"aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment",
	"aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_policy", "aws_s3_bucket_acl", "aws_s3_account_public_access_block",
	"aws_db_subnet_group", "aws_db_instance", "aws_instance",
	"aws_lambda_function", "aws_lambda_function_url", "aws_lambda_permission",
}

// Types that can't open a path on their own, so there is nothing to say.
var tfHarmless = []string{"aws_cloudwatch_", "aws_s3_bucket_versioning", "aws_s3_bucket_server_side_encryption", "aws_s3_bucket_logging", "aws_s3_bucket_lifecycle", "aws_s3_object", "aws_ecr_lifecycle", "aws_vpc_security_group_egress_rule"}

type terraform struct {
	*editor
	region       string
	refs         map[string]map[string][]string
	changes      []tfChange
	subnetGroups map[string][]string
}

func (e *editor) terraform(data []byte) error {
	var plan tfPlan
	if err := json.Unmarshal(data, &plan); err != nil || plan.FormatVersion == "" {
		return errors.New("not a Terraform plan in JSON: make one with terraform show -json <planfile>")
	}
	t := &terraform{editor: e, refs: map[string]map[string][]string{}, subnetGroups: map[string][]string{}}
	plan.Configuration.RootModule.references("", t.refs)
	for _, p := range plan.Configuration.ProviderConfig {
		if p.Name == "aws" && t.region == "" {
			t.region = p.Expressions.Region.Constant
		}
	}
	if t.region == "" && len(e.s.Network.Subnets) > 0 {
		t.region = e.s.Network.Subnets[0].Region
	}
	t.region = cmp.Or(t.region, "us-east-1")

	for _, c := range plan.ResourceChanges {
		if c.Mode != "" && c.Mode != "managed" {
			continue
		}
		t.changes = append(t.changes, c)
	}
	slices.SortStableFunc(t.changes, func(a, b tfChange) int {
		return cmp.Compare(slices.Index(tfTypes, a.Type), slices.Index(tfTypes, b.Type))
	})
	for _, c := range t.changes {
		if slices.Contains(c.Change.Actions, "no-op") || slices.Contains(c.Change.Actions, "read") {
			continue
		}
		if !slices.Contains(tfTypes, c.Type) {
			if strings.HasPrefix(c.Type, "aws_") && !slices.ContainsFunc(tfHarmless, func(p string) bool { return strings.HasPrefix(c.Type, p) }) {
				t.skip("%s: %s is not modelled", c.Address, c.Type)
			}
			continue
		}
		t.fill(&c)
		t.apply(c)
	}
	return nil
}

// identity is how other resources refer to one: its ID, name and ARN. Values
// AWS only picks on creation are stood in for by the resource's address.
func (t *terraform) identity(c tfChange) (id, name, arn string) {
	a := c.Change.After
	if a == nil {
		a = c.Change.Before
	}
	region := cmp.Or(a.str("region"), t.region)
	iamARN := func(kind string) string {
		return "arn:aws:iam::" + t.account + ":" + kind + cmp.Or(a.str("path"), "/") + name
	}
	switch c.Type {
	case "aws_iam_role":
		name = cmp.Or(a.str("name"), c.Address)
		return name, name, iamARN("role")
	case "aws_iam_user":
		name = cmp.Or(a.str("name"), c.Address)
		return name, name, iamARN("user")
	case "aws_iam_policy":
		name = cmp.Or(a.str("name"), c.Address)
		arn = cmp.Or(a.str("arn"), iamARN("policy"))
		return arn, name, arn
	case "aws_iam_instance_profile":
		name = cmp.Or(a.str("name"), c.Address)
		return name, name, iamARN("instance-profile")
	case "aws_s3_bucket":
		name = cmp.Or(a.str("bucket"), a.str("id"), c.Address)
		return name, name, "arn:aws:s3:::" + name
	case "aws_db_instance":
		name = cmp.Or(a.str("identifier"), c.Address)
		return name, name, "arn:aws:rds:" + region + ":" + t.account + ":db:" + name
	case "aws_lambda_function":
		name = cmp.Or(a.str("function_name"), c.Address)
		return name, name, "arn:aws:lambda:" + region + ":" + t.account + ":function:" + name
	case "aws_internet_gateway":
		id = cmp.Or(a.str("id"), "igw-new:"+c.Address)
		return id, id, id
	case "aws_nat_gateway":
		id = cmp.Or(a.str("id"), "nat-new:"+c.Address)
		return id, id, id
	}
	id = cmp.Or(a.str("id"), "new:"+c.Address)
	return id, cmp.Or(a.str("name"), id), cmp.Or(a.str("arn"), id)
}

// fill gives values to attributes that are unknown until apply because they
// come from another resource in the plan.
func (t *terraform) fill(c *tfChange) {
	after := c.Change.After
	if after == nil {
		return
	}
	for key, unknown := range c.Change.AfterUnknown {
		if unknown == false {
			continue
		}
		var values []any
		seen := map[string]bool{}
		for _, ref := range t.refs[unindexed(c.Address)][key] {
			target, attr := t.resolve(c.Module, ref)
			if target == nil || seen[target.Address] {
				continue
			}
			seen[target.Address] = true
			id, name, arn := t.identity(*target)
			switch attr {
			case "arn":
				values = append(values, arn)
			case "name":
				values = append(values, name)
			default:
				values = append(values, id)
			}
		}
		switch {
		case len(values) == 0:
		case strings.HasSuffix(key, "_ids") || strings.HasSuffix(key, "_arns"):
			after[key] = values
		default:
			after[key] = values[0]
		}
	}
}

// resolve finds the planned resource a reference names, and which attribute of
// it is meant.
func (t *terraform) resolve(module, ref string) (*tfChange, string) {
	if module != "" && !strings.HasPrefix(ref, "module.") {
		ref = unindexed(module) + "." + ref
	}
	for i := range t.changes {
		address := unindexed(t.changes[i].Address)
		if ref == address {
			return &t.changes[i], ""
		}
		if attr, ok := strings.CutPrefix(ref, address+"."); ok {
			return &t.changes[i], attr
		}
	}
	return nil, ""
}

// apply edits the snapshot for one change.
func (t *terraform) apply(c tfChange) {
	before, after := c.Change.Before, c.Change.After
	id, name, arn := t.identity(c)
	region := cmp.Or(after.str("region"), before.str("region"), t.region)
	// Unknown means it comes from somewhere that could not be followed.
	unknown := func(key string) bool {
		u, _ := c.Change.AfterUnknown[key].(bool)
		return u && after[key] == nil
	}
	s := t.s
	switch c.Type {
	case "aws_internet_gateway", "aws_nat_gateway":
		// Only their IDs matter, which routes take from identity.

	case "aws_subnet":
		s.Network.Subnets = drop(s.Network.Subnets, func(v inventory.Subnet) bool { return v.ID == id })
		if after != nil {
			s.Network.Subnets = append(s.Network.Subnets, inventory.Subnet{Region: region, ID: id, VPCID: after.str("vpc_id"), CIDRBlock: after.str("cidr_block"), MapPublicIPOnLaunch: after.truth("map_public_ip_on_launch")})
		}
	case "aws_route_table":
		old := take(&s.Network.RouteTables, func(v inventory.RouteTable) bool { return v.ID == id })
		if after != nil {
			table := inventory.RouteTable{Region: region, ID: id, VPCID: after.str("vpc_id"), IsMain: old.IsMain, SubnetIDs: old.SubnetIDs, Routes: old.Routes}
			if routes := after.blocks("route"); len(routes) > 0 {
				table.Routes = nil
				for _, r := range routes {
					table.Routes = append(table.Routes, route(r, "cidr_block", "ipv6_cidr_block"))
				}
			}
			s.Network.RouteTables = append(s.Network.RouteTables, table)
		}
	case "aws_route":
		for i := range s.Network.RouteTables {
			table := &s.Network.RouteTables[i]
			if before != nil && table.ID == before.str("route_table_id") {
				old := route(before, "destination_cidr_block", "destination_ipv6_cidr_block")
				table.Routes = drop(table.Routes, func(r inventory.Route) bool { return r == old })
			}
			if after != nil && table.ID == after.str("route_table_id") {
				table.Routes = append(table.Routes, route(after, "destination_cidr_block", "destination_ipv6_cidr_block"))
			}
		}
	case "aws_route_table_association":
		subnet := cmp.Or(after.str("subnet_id"), before.str("subnet_id"))
		for i := range s.Network.RouteTables {
			table := &s.Network.RouteTables[i]
			table.SubnetIDs = drop(table.SubnetIDs, func(v string) bool { return v == subnet })
			if after != nil && table.ID == after.str("route_table_id") {
				table.SubnetIDs = append(table.SubnetIDs, subnet)
			}
		}

	case "aws_security_group":
		old := take(&s.Network.SecurityGroups, func(v inventory.SecurityGroup) bool { return v.ID == id })
		if after != nil {
			g := inventory.SecurityGroup{Region: cmp.Or(old.Region, region), ID: id, Name: name, VPCID: after.str("vpc_id"), Ingress: old.Ingress, Egress: old.Egress}
			if _, given := after["ingress"].([]any); given {
				g.Ingress = nil
				for _, r := range after.blocks("ingress") {
					g.Ingress = append(g.Ingress, inlineRules(r, id)...)
				}
			}
			s.Network.SecurityGroups = append(s.Network.SecurityGroups, g)
		}
	case "aws_security_group_rule":
		for _, side := range []struct {
			values attrs
			add    bool
		}{{before, false}, {after, true}} {
			v := side.values
			if v == nil || v.str("type") != "ingress" {
				continue
			}
			rules := inlineRules(attrs{"protocol": v["protocol"], "from_port": v["from_port"], "to_port": v["to_port"],
				"cidr_blocks": v["cidr_blocks"], "ipv6_cidr_blocks": v["ipv6_cidr_blocks"], "self": v["self"]}, v.str("security_group_id"))
			if source := v.str("source_security_group_id"); source != "" {
				from, _ := v.num("from_port")
				to, _ := v.num("to_port")
				rules = append(rules, inventory.SecurityGroupRule{Protocol: v.str("protocol"), FromPort: &from, ToPort: &to, GroupID: source})
			}
			t.ingress(c.Address, v.str("security_group_id"), rules, side.add)
		}
	case "aws_vpc_security_group_ingress_rule":
		for _, side := range []struct {
			values attrs
			add    bool
		}{{before, false}, {after, true}} {
			v := side.values
			if v == nil {
				continue
			}
			r := inventory.SecurityGroupRule{Protocol: v.str("ip_protocol"), CIDR: v.str("cidr_ipv4"), IPv6CIDR: v.str("cidr_ipv6"),
				PrefixListID: v.str("prefix_list_id"), GroupID: v.str("referenced_security_group_id")}
			if from, ok := v.num("from_port"); ok {
				r.FromPort = &from
			}
			if to, ok := v.num("to_port"); ok {
				r.ToPort = &to
			}
			t.ingress(c.Address, v.str("security_group_id"), []inventory.SecurityGroupRule{r}, side.add)
		}

	case "aws_iam_policy":
		old := take(&s.IAM.Policies, func(v inventory.ManagedPolicy) bool { return v.ARN == arn })
		if after != nil {
			if unknown("policy") {
				t.skip("%s: the policy is not known until apply", c.Address)
			}
			s.IAM.Policies = append(s.IAM.Policies, inventory.ManagedPolicy{ARN: arn, Name: name, Path: cmp.Or(after.str("path"), "/"), Document: cmp.Or(after.str("policy"), old.Document)})
		}
	case "aws_iam_role":
		old := take(&s.IAM.Roles, func(v inventory.Role) bool { return v.Name == name })
		if after == nil {
			return
		}
		r := old
		r.ARN, r.Name, r.Path = cmp.Or(old.ARN, arn), name, cmp.Or(after.str("path"), "/")
		r.TrustPolicy = cmp.Or(after.str("assume_role_policy"), old.TrustPolicy)
		r.PermissionsBoundaryARN = after.str("permissions_boundary")
		if unknown("assume_role_policy") {
			t.skip("%s: the trust policy is not known until apply", c.Address)
		}
		for _, p := range after.blocks("inline_policy") {
			if p.str("name") != "" {
				setInline(&r.InlinePolicies, p.str("name"), p.str("policy"))
			}
		}
		for _, policy := range after.strings("managed_policy_arns") {
			t.attach(c.Address, &r.AttachedPolicyARNs, policy)
		}
		s.IAM.Roles = append(s.IAM.Roles, r)
	case "aws_iam_user":
		old := take(&s.IAM.Users, func(v inventory.User) bool { return v.Name == name })
		if after != nil {
			old.ARN, old.Name, old.Path = cmp.Or(old.ARN, arn), name, cmp.Or(after.str("path"), "/")
			s.IAM.Users = append(s.IAM.Users, old)
		}
	case "aws_iam_instance_profile":
		for i := range s.IAM.Roles {
			r := &s.IAM.Roles[i]
			r.InstanceProfileARNs = drop(r.InstanceProfileARNs, func(v string) bool { return v == arn })
			if after != nil && r.Name == after.str("role") {
				r.InstanceProfileARNs = append(r.InstanceProfileARNs, arn)
			}
		}
	case "aws_iam_role_policy", "aws_iam_user_policy":
		for _, side := range []struct {
			values attrs
			add    bool
		}{{before, false}, {after, true}} {
			if side.values == nil {
				continue
			}
			owner := side.values.str("role")
			if c.Type == "aws_iam_user_policy" {
				owner = side.values.str("user")
			}
			policies := t.inline(c.Type == "aws_iam_user_policy", owner)
			if policies == nil {
				t.skip("%s: %q is not in the snapshot", c.Address, owner)
				continue
			}
			policy := cmp.Or(side.values.str("name"), c.Address)
			*policies = drop(*policies, func(p inventory.InlinePolicy) bool { return p.Name == policy })
			if side.add {
				if unknown("policy") {
					t.skip("%s: the policy is not known until apply", c.Address)
					continue
				}
				setInline(policies, policy, side.values.str("policy"))
			}
		}
	case "aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment":
		for _, side := range []struct {
			values attrs
			add    bool
		}{{before, false}, {after, true}} {
			if side.values == nil {
				continue
			}
			var attached *[]string
			for i := range s.IAM.Roles {
				if c.Type == "aws_iam_role_policy_attachment" && s.IAM.Roles[i].Name == side.values.str("role") {
					attached = &s.IAM.Roles[i].AttachedPolicyARNs
				}
			}
			for i := range s.IAM.Users {
				if c.Type == "aws_iam_user_policy_attachment" && s.IAM.Users[i].Name == side.values.str("user") {
					attached = &s.IAM.Users[i].AttachedPolicyARNs
				}
			}
			switch policy := side.values.str("policy_arn"); {
			case attached == nil || policy == "":
				t.skip("%s: what it attaches to is not known", c.Address)
			case side.add:
				t.attach(c.Address, attached, policy)
			default:
				*attached = drop(*attached, func(v string) bool { return v == policy })
			}
		}

	case "aws_s3_bucket":
		old := take(&s.Data.Buckets, func(v inventory.Bucket) bool { return v.Name == name })
		if after != nil {
			if old.Name == "" {
				// S3 blocks public access on a new bucket unless told otherwise.
				old = inventory.Bucket{Name: name, ARN: arn, Region: region, PublicAccessBlock: &inventory.PublicAccessBlock{BlockPublicACLs: true, IgnorePublicACLs: true, BlockPublicPolicy: true, RestrictPublicBuckets: true}}
			}
			s.Data.Buckets = append(s.Data.Buckets, old)
		}
	case "aws_s3_bucket_public_access_block", "aws_s3_bucket_policy", "aws_s3_bucket_acl":
		values := either(after, before)
		bucket := find(s.Data.Buckets, func(v inventory.Bucket) bool { return v.Name == values.str("bucket") })
		if bucket == nil {
			t.skip("%s: the bucket is not known", c.Address)
			return
		}
		switch c.Type {
		case "aws_s3_bucket_public_access_block":
			bucket.PublicAccessBlock = nil
			if after != nil {
				bucket.PublicAccessBlock = accessBlock(after)
			}
		case "aws_s3_bucket_policy":
			bucket.Policy = after.str("policy")
			if after != nil && unknown("policy") {
				t.skip("%s: the policy is not known until apply", c.Address)
			}
		default:
			bucket.PublicACL = map[string][]string{"public-read": {"READ"}, "public-read-write": {"READ", "WRITE"}, "authenticated-read": {"READ"}}[after.str("acl")]
		}
	case "aws_s3_account_public_access_block":
		s.Data.AccountPublicAccessBlock = &inventory.PublicAccessBlock{}
		if after != nil {
			s.Data.AccountPublicAccessBlock = accessBlock(after)
		}

	case "aws_db_subnet_group":
		if after != nil {
			t.subnetGroups[cmp.Or(after.str("name"), id)] = after.strings("subnet_ids")
			t.subnetGroups[id] = after.strings("subnet_ids")
		}
	case "aws_db_instance":
		old := take(&s.Data.Databases, func(v inventory.Database) bool { return v.ID == name })
		if after == nil {
			return
		}
		d := old
		d.Region, d.ID, d.ARN = cmp.Or(old.Region, region), name, cmp.Or(old.ARN, arn)
		d.Engine = cmp.Or(after.str("engine"), old.Engine)
		d.PubliclyAccessible, d.Encrypted = after.truth("publicly_accessible"), after.truth("storage_encrypted")
		if port, ok := after.num("port"); ok {
			d.Port = port
		}
		if d.Port == 0 {
			d.Port = defaultPort(d.Engine)
		}
		if ids := after.strings("vpc_security_group_ids"); len(ids) > 0 {
			d.SecurityGroupIDs = ids
		}
		if ids, ok := t.subnetGroups[after.str("db_subnet_group_name")]; ok {
			d.SubnetIDs = ids
		}
		if len(d.SubnetIDs) == 0 {
			d.SubnetIDs = t.defaultSubnets()
		}
		if len(d.SecurityGroupIDs) == 0 {
			d.SecurityGroupIDs = t.defaultGroup(d.SubnetIDs)
		}
		s.Data.Databases = append(s.Data.Databases, d)

	case "aws_instance":
		t.instance(c, id, region)

	case "aws_lambda_function":
		old := take(&s.Compute.Functions, func(v inventory.Function) bool { return v.Name == name })
		if after != nil {
			old.Region, old.ARN, old.Name = cmp.Or(old.Region, region), cmp.Or(old.ARN, arn), name
			old.RoleARN = cmp.Or(after.str("role"), old.RoleARN)
			for _, v := range after.blocks("vpc_config") {
				old.SubnetIDs, old.SecurityGroupIDs = v.strings("subnet_ids"), v.strings("security_group_ids")
			}
			s.Compute.Functions = append(s.Compute.Functions, old)
		}
	case "aws_lambda_function_url", "aws_lambda_permission":
		values := either(after, before)
		wanted := values.str("function_name")
		f := find(s.Compute.Functions, func(v inventory.Function) bool { return v.Name == wanted || v.ARN == wanted })
		if f == nil {
			t.skip("%s: the function is not known", c.Address)
			return
		}
		if c.Type == "aws_lambda_function_url" {
			f.URLs = nil
			if after != nil {
				f.URLs = []inventory.FunctionURL{{URL: after.str("function_url"), AuthType: after.str("authorization_type")}}
			}
			return
		}
		if after != nil {
			f.Policy = addPermission(f.Policy, after)
		}
	}
}

func (t *terraform) instance(c tfChange, id, region string) {
	s, after := t.s, c.Change.After
	old := take(&s.Compute.Instances, func(v inventory.Instance) bool { return v.ID == id })
	if after == nil {
		return
	}
	i := old
	isNew := old.ID == ""
	i.Region, i.ID, i.State = cmp.Or(old.Region, region), id, cmp.Or(old.State, "running")
	if tags, ok := after["tags"].(map[string]any); ok {
		i.Name = cmp.Or(attrs(tags).str("Name"), i.Name)
	}
	i.SubnetID = cmp.Or(after.str("subnet_id"), old.SubnetID)
	if i.SubnetID == "" {
		if subnets := t.defaultSubnets(); len(subnets) > 0 {
			i.SubnetID = subnets[0]
		}
	}
	if ids := after.strings("vpc_security_group_ids"); len(ids) > 0 {
		i.SecurityGroupIDs = ids
	}
	if len(i.SecurityGroupIDs) == 0 {
		i.SecurityGroupIDs = t.defaultGroup([]string{i.SubnetID})
	}
	if profile := after.str("iam_instance_profile"); profile != "" {
		i.InstanceProfileARN = "arn:aws:iam::" + t.account + ":instance-profile/" + profile
		for _, r := range s.IAM.Roles {
			for _, arn := range r.InstanceProfileARNs {
				if strings.HasSuffix(arn, "/"+profile) {
					i.InstanceProfileARN = arn
				}
			}
		}
	}
	public, set := after["associate_public_ip_address"].(bool)
	if !set && isNew {
		public = slices.ContainsFunc(s.Network.Subnets, func(v inventory.Subnet) bool { return v.ID == i.SubnetID && v.MapPublicIPOnLaunch })
	}
	if (set || isNew) && public && i.PublicIP == "" {
		i.PublicIP = "(new)"
	} else if set && !public {
		i.PublicIP = ""
	}
	if options := after.blocks("metadata_options"); len(options) > 0 && options[0].str("http_tokens") != "" {
		i.IMDSv1 = options[0].str("http_tokens") != "required" && options[0].str("http_endpoint") != "disabled"
	} else if isNew {
		i.IMDSv1 = true
	}
	s.Compute.Instances = append(s.Compute.Instances, i)
	for n := range s.Network.NetworkInterfaces {
		eni := &s.Network.NetworkInterfaces[n]
		if eni.InstanceID == id {
			eni.SecurityGroupIDs, eni.PublicIP = i.SecurityGroupIDs, i.PublicIP
		}
	}
}

// ingress adds or removes rules on a group.
func (t *terraform) ingress(address, group string, rules []inventory.SecurityGroupRule, add bool) {
	g := find(t.s.Network.SecurityGroups, func(v inventory.SecurityGroup) bool { return v.ID == group })
	if g == nil {
		t.skip("%s: security group %q is not in the snapshot", address, group)
		return
	}
	for _, r := range rules {
		g.Ingress = drop(g.Ingress, func(have inventory.SecurityGroupRule) bool { return sameRule(have, r) })
		if add {
			g.Ingress = append(g.Ingress, r)
		}
	}
}

func sameRule(a, b inventory.SecurityGroupRule) bool {
	port := func(p *int32) int32 {
		if p == nil {
			return -1
		}
		return *p
	}
	return a.Protocol == b.Protocol && port(a.FromPort) == port(b.FromPort) && port(a.ToPort) == port(b.ToPort) &&
		a.CIDR == b.CIDR && a.IPv6CIDR == b.IPv6CIDR && a.GroupID == b.GroupID && a.PrefixListID == b.PrefixListID
}

// inlineRules turns a rule with lists of sources into one rule for each.
func inlineRules(r attrs, self string) []inventory.SecurityGroupRule {
	base := inventory.SecurityGroupRule{Protocol: r.str("protocol")}
	if from, ok := r.num("from_port"); ok {
		base.FromPort = &from
	}
	if to, ok := r.num("to_port"); ok {
		base.ToPort = &to
	}
	var out []inventory.SecurityGroupRule
	add := func(change func(*inventory.SecurityGroupRule)) {
		rule := base
		change(&rule)
		out = append(out, rule)
	}
	for _, v := range r.strings("cidr_blocks") {
		add(func(x *inventory.SecurityGroupRule) { x.CIDR = v })
	}
	for _, v := range r.strings("ipv6_cidr_blocks") {
		add(func(x *inventory.SecurityGroupRule) { x.IPv6CIDR = v })
	}
	for _, v := range r.strings("security_groups") {
		add(func(x *inventory.SecurityGroupRule) { x.GroupID = v })
	}
	if r.truth("self") {
		add(func(x *inventory.SecurityGroupRule) { x.GroupID = self })
	}
	return out
}

func route(r attrs, v4, v6 string) inventory.Route {
	out := inventory.Route{DestinationCIDR: r.str(v4), DestinationIPv6CIDR: r.str(v6), TargetType: inventory.TargetOther, State: "active"}
	switch gateway := r.str("gateway_id"); {
	case strings.HasPrefix(gateway, "igw-"):
		out.TargetType, out.TargetID = inventory.TargetInternetGateway, gateway
	case r.str("nat_gateway_id") != "":
		out.TargetType, out.TargetID = inventory.TargetNATGateway, r.str("nat_gateway_id")
	}
	return out
}

func accessBlock(a attrs) *inventory.PublicAccessBlock {
	return &inventory.PublicAccessBlock{
		BlockPublicACLs: a.truth("block_public_acls"), IgnorePublicACLs: a.truth("ignore_public_acls"),
		BlockPublicPolicy: a.truth("block_public_policy"), RestrictPublicBuckets: a.truth("restrict_public_buckets"),
	}
}

// attach adds a managed policy, getting its document if the account has not
// used it before.
func (t *terraform) attach(address string, attached *[]string, arn string) {
	if !slices.Contains(*attached, arn) {
		*attached = append(*attached, arn)
	}
	if find(t.s.IAM.Policies, func(p inventory.ManagedPolicy) bool { return p.ARN == arn }) != nil {
		return
	}
	name := last(arn)
	if document, ok := wellKnownPolicies[name]; ok && strings.HasPrefix(arn, "arn:aws:iam::aws:") {
		t.s.IAM.Policies = append(t.s.IAM.Policies, inventory.ManagedPolicy{ARN: arn, Name: name, Path: "/", Document: document})
		return
	}
	t.skip("%s: what policy %s allows is not known", address, name)
}

// inline returns the inline policies of a role or user.
func (t *terraform) inline(user bool, name string) *[]inventory.InlinePolicy {
	if user {
		if u := find(t.s.IAM.Users, func(v inventory.User) bool { return v.Name == name }); u != nil {
			return &u.InlinePolicies
		}
		return nil
	}
	if r := find(t.s.IAM.Roles, func(v inventory.Role) bool { return v.Name == name }); r != nil {
		return &r.InlinePolicies
	}
	return nil
}

func setInline(list *[]inventory.InlinePolicy, name, document string) {
	*list = drop(*list, func(p inventory.InlinePolicy) bool { return p.Name == name })
	*list = append(*list, inventory.InlinePolicy{Name: name, Document: document})
}

// defaultSubnets are the subnets of the default VPC in the plan's region.
func (t *terraform) defaultSubnets() []string {
	var out []string
	for _, vpc := range t.s.Network.VPCs {
		if !vpc.IsDefault || vpc.Region != t.region {
			continue
		}
		for _, s := range t.s.Network.Subnets {
			if s.VPCID == vpc.ID {
				out = append(out, s.ID)
			}
		}
	}
	return out
}

// defaultGroup is the default security group of the VPC of the first subnet.
func (t *terraform) defaultGroup(subnetIDs []string) []string {
	if len(subnetIDs) == 0 {
		return nil
	}
	subnet := find(t.s.Network.Subnets, func(v inventory.Subnet) bool { return v.ID == subnetIDs[0] })
	if subnet == nil {
		return nil
	}
	g := find(t.s.Network.SecurityGroups, func(v inventory.SecurityGroup) bool { return v.VPCID == subnet.VPCID && v.Name == "default" })
	if g == nil {
		return nil
	}
	return []string{g.ID}
}

func defaultPort(engine string) int32 {
	switch {
	case strings.Contains(engine, "postgres"):
		return 5432
	case strings.HasPrefix(engine, "sqlserver"):
		return 1433
	case strings.HasPrefix(engine, "oracle"):
		return 1521
	}
	return 3306
}

// addPermission appends an aws_lambda_permission to a function's policy.
func addPermission(policy string, a attrs) string {
	var doc struct {
		Version   string `json:"Version,omitempty"`
		Statement []any
	}
	_ = json.Unmarshal([]byte(policy), &doc) // none yet
	var principal any = map[string]string{"Service": a.str("principal")}
	if a.str("principal") == "*" {
		principal = "*"
	}
	statement := map[string]any{"Effect": "Allow", "Principal": principal, "Action": a.str("action")}
	if source := cmp.Or(a.str("source_arn"), a.str("source_account"), a.str("principal_org_id")); source != "" {
		statement["Condition"] = map[string]any{"StringEquals": map[string]string{"aws:SourceArn": source}}
	}
	doc.Statement = append(doc.Statement, statement)
	out, err := json.Marshal(doc)
	if err != nil {
		return policy
	}
	return string(out)
}

// ---- slices -------------------------------------------------------------------

func drop[T any](s []T, match func(T) bool) []T { return slices.DeleteFunc(s, match) }

// take removes and returns the first match, or returns the zero value.
func take[T any](s *[]T, match func(T) bool) T {
	var zero T
	i := slices.IndexFunc(*s, match)
	if i < 0 {
		return zero
	}
	v := (*s)[i]
	*s = slices.Delete(*s, i, i+1)
	return v
}

func find[T any](s []T, match func(T) bool) *T {
	if i := slices.IndexFunc(s, match); i >= 0 {
		return &s[i]
	}
	return nil
}

// either returns after, or before for a resource that is being deleted.
func either(after, before attrs) attrs {
	if after != nil {
		return after
	}
	return before
}
